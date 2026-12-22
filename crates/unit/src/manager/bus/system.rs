//! The manager's connection to the bus driver. Only the driver can vouch
//! for a sender, and a unique name is meaningful only on this connection.

use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;

use dbus::auth::{Client, External};
use dbus::Value::{Array, Bool, DictEntry, ObjectPath, String as Str, Struct, Variant, U32};
use dbus::{field, Kind, Message, Value};

use super::introspect::DBUS;
use super::path::MANAGER;
use super::properties::string;
use super::Error;
use crate::config::JobMode;
use crate::load::Files;
use crate::manager::{
    service::Phase, Action, Active, Event, Manager, Pid, Refusal, Request, State, UnitId,
};
use crate::name::Name;
use crate::value::{Usec, SEC};

const DRIVER: &str = "/org/freedesktop/DBus";
const ACTIVATOR: &str = "org.freedesktop.systemd1.Activator";
const SERVICE: &str = "org.freedesktop.systemd1";
const POLKIT: &str = "org.freedesktop.PolicyKit1";
const POLKIT_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const POLKIT_AUTHORITY: &str = "org.freedesktop.PolicyKit1.Authority";
pub const TIMEOUT: Usec = 25 * SEC;
/// The flag of a call whose sender lets polkit ask a person.
const INTERACTIVE: u8 = 4;

impl<F: Files> Manager<F> {
    /// A socket can be listening long before the first client starts the
    /// daemon. The unit index includes aliases such as dbus.service.
    pub fn bus_running(&self) -> bool {
        self.find(&Name::new("dbus.socket"))
            .is_some_and(|id| self.active(id) == Active::Active)
            && self.find(&Name::new("dbus.service")).is_some_and(|id| {
                matches!(&self.units[id].state, State::Service(s)
                    if s.phase == Phase::Running || s.active() == Active::Reloading)
            })
    }

    pub fn activation(&self, client: u64, name: &str) -> Result<Event, Refusal> {
        for unit in ["dbus.socket", "dbus.service"] {
            if self
                .find(&Name::new(unit))
                .and_then(|id| self.units[id].job)
                .and_then(|id| self.jobs.get(&id))
                .is_some_and(|job| job.kind.is_stop())
            {
                return Err(Refusal::ShuttingDown);
            }
        }
        Ok(Event::QueueJob {
            client,
            request: Request::Start,
            name: Name::parse(name).ok_or(Refusal::InvalidArgs("Invalid unit name."))?,
            mode: JobMode::Replace,
        })
    }
}

pub fn activation_failure(name: &str, error: Refusal) -> Message {
    Message::signal(1, MANAGER, ACTIVATOR, "ActivationFailure")
        .destination(DBUS)
        .body(vec![
            string(name),
            string(error.error().name()),
            string(error.to_string()),
        ])
}

fn driver_call(serial: u32, member: &str, body: Vec<Value>) -> Message {
    Message::method_call(serial, DRIVER, member)
        .interface(DBUS)
        .destination(DBUS)
        .body(body)
}

fn match_rule(interface: &str, member: &str) -> String {
    format!(
        "type='signal',sender='{DBUS}',path='{DRIVER}',interface='{interface}',member='{member}'"
    )
}

fn owner_match(serial: u32, member: &str, name: &str) -> Message {
    let rule = match_rule(DBUS, "NameOwnerChanged");
    driver_call(
        serial,
        member,
        vec![string(format!("{rule},arg0='{name}'"))],
    )
}

fn text(message: &Message, code: u8) -> &str {
    match message.header.field(code) {
        Some(Str(s)) => s,
        _ => "",
    }
}

/// Deny new operations by default. Dispatch still checks the object,
/// interface, member and signature before performing even a query.
fn unprivileged(call: &Message) -> bool {
    matches!(
        text(call, field::MEMBER),
        "Get"
            | "GetAll"
            | "Introspect"
            | "Ping"
            | "GetMachineId"
            | "GetUnit"
            | "LoadUnit"
            | "GetUnitByPID"
            | "GetJob"
            | "ListUnits"
            | "ListUnitsFiltered"
            | "ListUnitsByPatterns"
            | "ListUnitsByNames"
            | "ListJobs"
            | "GetJobAfter"
            | "GetJobBefore"
            | "GetAfter"
            | "GetBefore"
            | "Subscribe"
            | "Unsubscribe"
            | "AddMatch"
            | "RemoveMatch"
            | "GetDefaultTarget"
            | "GetUnitFileState"
            | "GetUnitFileLinks"
            | "ListUnitFiles"
            | "ListUnitFilesByPatterns"
    )
}

/// Calls that Dispatch, or polkit after it, can grant to others than root.
fn decided_later(call: &Message) -> bool {
    matches!(
        text(call, field::MEMBER),
        "AttachProcessesToUnit"
            | "EnableUnitFiles"
            | "EnableUnitFilesWithFlags"
            | "ReenableUnitFiles"
            | "LinkUnitFiles"
            | "PresetUnitFiles"
            | "PresetUnitFilesWithMode"
            | "PresetAllUnitFiles"
            | "RevertUnitFiles"
            | "AddDependencyUnitFiles"
            | "DisableUnitFiles"
            | "DisableUnitFilesWithFlags"
            | "DisableUnitFilesWithFlagsAndInstallInfo"
            | "MaskUnitFiles"
            | "UnmaskUnitFiles"
            | "SetDefaultTarget"
    )
}

fn needs_pid(call: &Message) -> bool {
    matches!(call.header.field(field::PATH), Some(ObjectPath(p)) if p == "/org/freedesktop/systemd1/unit/self")
        || matches!(
            (text(call, field::MEMBER), call.body.as_slice()),
            ("GetUnitByPID", [U32(0)])
        )
        || matches!(
            (text(call, field::MEMBER), call.body.as_slice()),
            ("AttachProcessesToUnit", [_, _, Array(_, pids)])
                if pids.contains(&U32(0))
        )
        || matches!(call.header.field(field::PATH), Some(ObjectPath(p)) if p == MANAGER)
            && matches!(call.body.first(), Some(Str(s)) if s.is_empty())
}

pub enum Delivery {
    Send(Message),
    Call {
        client: u64,
        uid: Option<u32>,
        pid: Pid,
        message: Message,
        descriptors: Vec<OwnedFd>,
    },
    Owner {
        unit: UnitId,
        owner: Option<String>,
        from_signal: bool,
    },
    OwnerPid {
        unit: UnitId,
        pid: Pid,
    },
    Activate(String),
    Left(u64),
    /// Polkit's answer to a question of [`SystemBus::ask_polkit`], with the
    /// name and the text of the error if it is no.
    Verdict {
        question: u32,
        refusal: Option<(String, String)>,
    },
}

struct Sender {
    client: u64,
    uid: Option<u32>,
    pid: Option<Pid>,
}

struct Call {
    message: Message,
    descriptors: Vec<OwnedFd>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Credential {
    Uid,
    Pid,
}

struct Lookup {
    name: String,
    credential: Credential,
    deadline: Usec,
    calls: Vec<Call>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Registration {
    Hello,
    Name,
    Activation,
    Owners,
    Ready,
}

enum Query {
    Owner,
    Pid,
}

struct NameQuery {
    unit: UnitId,
    query: Query,
    deadline: Usec,
}

pub struct SystemBus {
    registration: Registration,
    timeout: Usec,
    serial: u32,
    senders: HashMap<String, Sender>,
    subscribers: HashSet<u64>,
    lookups: HashMap<u32, Lookup>,
    watches: HashMap<UnitId, String>,
    queries: HashMap<u32, NameQuery>,
    /// Questions to polkit and the names of the senders they are about. A
    /// person may take any time to answer.
    questions: HashMap<u32, String>,
}

impl SystemBus {
    pub fn new(now: Usec) -> Self {
        Self {
            registration: Registration::Hello,
            timeout: now.saturating_add(TIMEOUT),
            // Reserve the first four serials for registration. Calls can
            // arrive as soon as the name is acquired, before both matches.
            serial: 4,
            senders: HashMap::new(),
            subscribers: HashSet::new(),
            lookups: HashMap::new(),
            watches: HashMap::new(),
            queries: HashMap::new(),
            questions: HashMap::new(),
        }
    }

    pub fn authentication() -> Client {
        Client::new(External::Initial(0), true)
    }

    pub fn hello(&self) -> Message {
        driver_call(1, "Hello", vec![])
    }

    pub fn deadline(&self) -> Option<Usec> {
        self.lookups
            .values()
            .map(|q| q.deadline)
            .chain(self.queries.values().map(|q| q.deadline))
            .chain((self.registration != Registration::Ready).then_some(self.timeout))
            .min()
    }

    fn next_serial(&mut self) -> u32 {
        loop {
            self.serial = self.serial.wrapping_add(1).max(5);
            if !self.lookups.contains_key(&self.serial)
                && !self.queries.contains_key(&self.serial)
                && !self.questions.contains_key(&self.serial)
            {
                return self.serial;
            }
        }
    }

    /// Replies and announcements share the serial space of driver calls.
    pub fn outgoing(&mut self, mut message: Message) -> Message {
        message.header.serial = self.next_serial();
        message
    }

    pub fn clients(&self) -> impl Iterator<Item = u64> + '_ {
        self.senders.values().map(|s| s.client)
    }

    /// A client such as systemd-run can hold a unit with AddRef and
    /// listen for its changes without subscribing to the whole manager.
    pub fn tracks<F: Files>(&self, manager: &Manager<F>, action: &Action) -> bool {
        let Action::UnitChanged(id) = action else {
            return false;
        };
        self.clients()
            .any(|client| manager.references.contains_key(&(*id, client)))
    }

    pub fn wants(&self, action: &Action, requester: Option<u64>) -> bool {
        !self.subscribers.is_empty()
            || match action {
                Action::JobNew { .. } => {
                    requester.is_some_and(|id| self.clients().any(|c| c == id))
                }
                Action::JobRemoved { requesters, .. } => {
                    self.clients().any(|id| requesters.contains(&id))
                }
                _ => false,
            }
    }

    /// Only a successfully dispatched manager call changes subscriptions.
    pub fn answered(&mut self, client: u64, call: &Message, reply: &Message) {
        if reply.header.kind == Kind::MethodReturn {
            match text(call, field::MEMBER) {
                "Subscribe" => {
                    self.subscribers.insert(client);
                }
                "Unsubscribe" => {
                    self.subscribers.remove(&client);
                }
                _ => {}
            }
        }
    }

    /// A malformed or refused registration leaves no usable connection.
    fn register(
        &mut self,
        now: Usec,
        serial: u32,
        message: &Message,
    ) -> Result<Vec<Delivery>, dbus::Error> {
        use Registration::*;
        if message.header.kind != Kind::MethodReturn {
            return Err(dbus::Error::Header);
        }
        let add_match = |serial, interface, member| {
            driver_call(
                serial,
                "AddMatch",
                vec![string(match_rule(interface, member))],
            )
        };
        let (next, call) = match (self.registration, serial, message.body.as_slice()) {
            (Hello, 1, [Str(name)]) if name.starts_with(':') => {
                // ALLOW_REPLACEMENT | REPLACE_EXISTING
                (
                    Name,
                    driver_call(2, "RequestName", vec![string(SERVICE), U32(3)]),
                )
            }
            (Name, 2, [U32(1 | 4)]) => (Activation, add_match(3, ACTIVATOR, "ActivationRequest")),
            (Activation, 3, []) => (Owners, add_match(4, DBUS, "NameOwnerChanged")),
            (Owners, 4, []) => {
                self.registration = Ready;
                let mut messages = Vec::new();
                for unit in self.watches.keys().copied().collect::<Vec<_>>() {
                    messages.extend(self.install(now, unit).into_iter().map(Delivery::Send));
                }
                return Ok(messages);
            }
            _ => return Err(dbus::Error::Header),
        };
        self.registration = next;
        Ok(vec![Delivery::Send(call)])
    }

    /// Before registration, remember the name for the first round of matches.
    /// Removing a watch also retires its outstanding driver call.
    pub fn watch(&mut self, now: Usec, unit: UnitId, name: Option<String>) -> Vec<Message> {
        if self.watches.get(&unit) == name.as_ref() {
            return vec![];
        }
        let mut messages = Vec::new();
        self.queries.retain(|_, q| q.unit != unit);
        if let Some(old) = self.watches.remove(&unit) {
            if self.registration == Registration::Ready {
                messages.push(owner_match(self.next_serial(), "RemoveMatch", &old));
            }
        }
        if let Some(name) = name {
            self.watches.insert(unit, name);
            if self.registration == Registration::Ready {
                messages.extend(self.install(now, unit));
            }
        }
        messages
    }

    /// The driver handles these calls in order. A name already acquired by
    /// the time the match takes effect is covered by the second call.
    fn install(&mut self, now: Usec, unit: UnitId) -> [Message; 2] {
        let serial = self.next_serial();
        let lookup = self.query(now, unit, Query::Owner);
        let name = &self.watches[&unit];
        [
            owner_match(serial, "AddMatch", name),
            driver_call(lookup, "GetNameOwner", vec![string(name)]),
        ]
    }

    fn query(&mut self, now: Usec, unit: UnitId, query: Query) -> u32 {
        let serial = self.next_serial();
        self.queries.insert(
            serial,
            NameQuery {
                unit,
                query,
                deadline: now.saturating_add(TIMEOUT),
            },
        );
        serial
    }

    pub fn owner_pid(&mut self, now: Usec, unit: UnitId, owner: &str) -> Message {
        let serial = self.query(now, unit, Query::Pid);
        driver_call(serial, "GetConnectionUnixProcessID", vec![string(owner)])
    }

    /// Asks whether the sender of a call may manage unit files.
    pub fn ask_polkit(&mut self, call: &Message) -> (u32, Message) {
        let serial = self.next_serial();
        let sender = text(call, field::SENDER);
        self.questions.insert(serial, sender.into());
        let name = DictEntry(Box::new((
            string("name"),
            Variant(Box::new(string(sender))),
        )));
        let interactive = call.header.flags & INTERACTIVE != 0;
        let message = Message::method_call(serial, POLKIT_PATH, "CheckAuthorization")
            .interface(POLKIT_AUTHORITY)
            .destination(POLKIT)
            .body(vec![
                Struct(vec![
                    string("system-bus-name"),
                    Array("{sv}".into(), vec![name]),
                ]),
                string("org.freedesktop.systemd1.manage-unit-files"),
                Array("{ss}".into(), vec![]),
                U32(interactive.into()),
                string(""),
            ]);
        (serial, message)
    }

    fn name_changed(&mut self, name: &str, old: &str, new: &str) -> Vec<Delivery> {
        let mut deliveries = Vec::new();
        if name == old && new.is_empty() {
            if let Some(sender) = self.senders.remove(name) {
                self.subscribers.remove(&sender.client);
                self.lookups.retain(|_, q| q.name != name);
                self.questions.retain(|_, asker| asker != name);
                deliveries.push(Delivery::Left(sender.client));
            }
        }
        for (&unit, watched) in &self.watches {
            if watched == name {
                // The signal supersedes a catch-up or PID lookup in flight.
                self.queries.retain(|_, q| q.unit != unit);
                deliveries.push(Delivery::Owner {
                    unit,
                    owner: (!new.is_empty()).then(|| new.to_string()),
                    from_signal: true,
                });
            }
        }
        deliveries
    }

    pub fn receive(
        &mut self,
        now: Usec,
        last_client: &mut u64,
        message: Message,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Vec<Delivery>, dbus::Error> {
        let sender = text(&message, field::SENDER);
        if message.header.kind == Kind::MethodCall && sender.starts_with(':') {
            if !self.senders.contains_key(sender) {
                if self.senders.len() >= 4096 {
                    return Ok(reject(&message, Error::LimitsExceeded));
                }
                *last_client = last_client.wrapping_add(1);
                self.senders.insert(
                    sender.into(),
                    Sender {
                        client: *last_client,
                        uid: None,
                        pid: None,
                    },
                );
            }
            return Ok(self.authorize(
                now,
                Call {
                    message,
                    descriptors,
                },
            ));
        }
        // Polkit answers under its unique name. The driver lets through only
        // replies from the one that was asked, and speaks for one it lacks.
        if let Some(&U32(question)) = message.header.field(field::REPLY_SERIAL) {
            if self.questions.remove(&question).is_some() {
                let refusal = verdict(&message).err();
                return Ok(vec![Delivery::Verdict { question, refusal }]);
            }
        }
        if sender != DBUS {
            return Ok(vec![]);
        }
        match message.header.kind {
            Kind::Signal if matches!(message.header.field(field::PATH), Some(ObjectPath(p)) if p == DRIVER) => {
                match (
                    text(&message, field::INTERFACE),
                    text(&message, field::MEMBER),
                    message.body.as_slice(),
                ) {
                    (ACTIVATOR, "ActivationRequest", [Str(name)]) => {
                        return Ok(vec![Delivery::Activate(name.clone())])
                    }
                    (DBUS, "NameOwnerChanged", [Str(name), Str(old), Str(new)])
                        if new.is_empty() || dbus::valid_bus_name(new) =>
                    {
                        return Ok(self.name_changed(name, old, new));
                    }
                    (DBUS, "NameLost", [Str(name)]) if name == SERVICE => {
                        return Err(dbus::Error::Header)
                    }
                    _ => {}
                }
            }
            Kind::MethodReturn | Kind::Error => {
                let Some(&U32(serial)) = message.header.field(field::REPLY_SERIAL) else {
                    return Ok(vec![]);
                };
                if serial <= 4 {
                    return self.register(now, serial, &message);
                }
                if let Some(query) = self.queries.remove(&serial) {
                    return Ok(query.reply(&message).into_iter().collect());
                }
                return Ok(self.credentials(now, serial, message));
            }
            _ => {}
        }
        Ok(vec![])
    }

    fn credentials(&mut self, now: Usec, serial: u32, message: Message) -> Vec<Delivery> {
        let Some(query) = self.lookups.remove(&serial) else {
            return vec![];
        };
        let Some(sender) = self.senders.get_mut(&query.name) else {
            return vec![];
        };
        let value = match (message.header.kind, message.body.as_slice()) {
            (Kind::MethodReturn, [U32(n)]) => Some(*n),
            _ => None,
        };
        match query.credential {
            Credential::Uid => {
                let Some(uid) = value.filter(|&uid| uid != u32::MAX) else {
                    return query
                        .calls
                        .iter()
                        .flat_map(|c| reject(&c.message, Error::AccessDenied))
                        .collect();
                };
                sender.uid = Some(uid);
            }
            Credential::Pid => {
                sender.pid = value.and_then(|n| Pid::try_from(n).ok()).filter(|&n| n > 0);
                if sender.pid.is_none() {
                    return query
                        .calls
                        .iter()
                        .flat_map(|c| reject(&c.message, Error::UnixProcessIdUnknown))
                        .collect();
                }
            }
        }
        query
            .calls
            .into_iter()
            .flat_map(|c| self.authorize(now, c))
            .collect()
    }

    fn authorize(&mut self, now: Usec, call: Call) -> Vec<Delivery> {
        let name = text(&call.message, field::SENDER);
        let Some(sender) = self.senders.get(name) else {
            return vec![];
        };
        // The user manager asks PID 1 to move processes across the
        // delegation boundary. Dispatch checks ownership of the whole batch.
        let credential = match sender.uid {
            Some(uid)
                if uid != 0 && !unprivileged(&call.message) && !decided_later(&call.message) =>
            {
                return reject(&call.message, Error::AccessDenied)
            }
            None if !unprivileged(&call.message) => Credential::Uid,
            _ if needs_pid(&call.message) && sender.pid.is_none() => Credential::Pid,
            _ => {
                return vec![Delivery::Call {
                    client: sender.client,
                    uid: sender.uid,
                    pid: sender.pid.unwrap_or(0),
                    message: call.message,
                    descriptors: call.descriptors,
                }]
            }
        };
        // At most 64 frames of 64 KiB each, including calls coalesced
        // behind one lookup. Keep a separate bound on open descriptors.
        let parked = self.lookups.values().flat_map(|q| &q.calls);
        if parked.clone().count() >= 64
            || parked.map(|c| c.descriptors.len()).sum::<usize>() + call.descriptors.len() > 64
        {
            return reject(&call.message, Error::LimitsExceeded);
        }
        if let Some(query) = self
            .lookups
            .values_mut()
            .find(|q| q.name == name && q.credential == credential)
        {
            query.calls.push(call);
            return vec![];
        }
        let member = match credential {
            Credential::Pid => "GetConnectionUnixProcessID",
            Credential::Uid => "GetConnectionUnixUser",
        };
        let serial = self.next_serial();
        let request = driver_call(serial, member, vec![string(name)]);
        self.lookups.insert(
            serial,
            Lookup {
                name: name.into(),
                credential,
                deadline: now.saturating_add(TIMEOUT),
                calls: vec![call],
            },
        );
        vec![Delivery::Send(request)]
    }
}

/// What polkit's answer means for the call, as systemd reads it.
fn verdict(message: &Message) -> Result<(), (String, String)> {
    let refuse = |error: Error, text: &str| Err((error.name().into(), text.into()));
    if message.header.kind == Kind::Error {
        let name = text(message, field::ERROR_NAME);
        return match name.strip_prefix(POLKIT).unwrap_or(name) {
            // Without polkit only root may.
            "org.freedesktop.DBus.Error.ServiceUnknown"
            | "org.freedesktop.systemd1.NoSuchUnit"
            | "org.freedesktop.DBus.Error.NameHasNoOwner"
            | ".Error.Failed"
            | ".Error.Cancelled"
            | ".Error.NotAuthorized" => refuse(Error::AccessDenied, "Permission denied"),
            _ => {
                let text = match message.body.first() {
                    Some(Str(text)) => text.clone(),
                    _ => String::new(),
                };
                Err((name.into(), text))
            }
        };
    }
    let answer = match message.body.as_slice() {
        [Struct(answer)] => answer.as_slice(),
        _ => &[],
    };
    match answer {
        [Bool(true), ..] => Ok(()),
        [Bool(false), Bool(true), ..] => refuse(
            Error::InteractiveAuthorizationRequired,
            "Access denied as the requested operation requires interactive authentication. \
             However, interactive authentication has not been enabled by the calling program.",
        ),
        _ => refuse(Error::AccessDenied, "Permission denied"),
    }
}

impl NameQuery {
    fn reply(self, message: &Message) -> Option<Delivery> {
        let unit = self.unit;
        match (self.query, message.header.kind, message.body.as_slice()) {
            (Query::Owner, Kind::MethodReturn, [Str(owner)]) if dbus::valid_bus_name(owner) => {
                Some(Delivery::Owner {
                    unit,
                    owner: Some(owner.clone()),
                    from_signal: false,
                })
            }
            (Query::Owner, Kind::Error, _)
                if text(message, field::ERROR_NAME)
                    == "org.freedesktop.DBus.Error.NameHasNoOwner" =>
            {
                Some(Delivery::Owner {
                    unit,
                    owner: None,
                    from_signal: false,
                })
            }
            (Query::Pid, Kind::MethodReturn, [U32(pid)]) => {
                let pid = Pid::try_from(*pid).ok()?;
                (pid > 1).then_some(Delivery::OwnerPid { unit, pid })
            }
            _ => None,
        }
    }
}

fn reject(call: &Message, error: Error) -> Vec<Delivery> {
    if call.header.flags & 1 != 0 {
        return vec![];
    }
    let reason = match error {
        Error::AccessDenied => "Only root may change units.",
        Error::LimitsExceeded => "Too many outstanding bus requests.",
        _ => "Cannot determine the caller's process ID.",
    };
    let reply = Message::error(1, call.header.serial, error.name())
        .destination(text(call, field::SENDER))
        .body(vec![string(reason)]);
    vec![Delivery::Send(reply)]
}
