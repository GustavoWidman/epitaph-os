//! The manager's connection to the bus driver. Only the driver can vouch
//! for a sender, and a unique name is meaningful only on this connection.

use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;

use dbus::auth::{Client, External};
use dbus::Value::{ObjectPath, String as Str, U32};
use dbus::{field, Kind, Message, Value};

use super::introspect::DBUS;
use super::path::MANAGER;
use super::properties::string;
use super::Error;
use crate::config::JobMode;
use crate::load::Files;
use crate::manager::{
    service::Phase, Action, Active, Event, Manager, Pid, Refusal, Request, State,
};
use crate::name::Name;
use crate::value::{Usec, SEC};

const DRIVER: &str = "/org/freedesktop/DBus";
const ACTIVATOR: &str = "org.freedesktop.systemd1.Activator";
const SERVICE: &str = "org.freedesktop.systemd1";
pub const TIMEOUT: Usec = 25 * SEC;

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
            | "Subscribe"
            | "Unsubscribe"
            | "AddMatch"
            | "RemoveMatch"
    )
}

fn needs_pid(call: &Message) -> bool {
    matches!(call.header.field(field::PATH), Some(ObjectPath(p)) if p == "/org/freedesktop/systemd1/unit/self")
        || matches!(
            (text(call, field::MEMBER), call.body.as_slice()),
            ("GetUnitByPID", [U32(0)])
        )
        || matches!(call.header.field(field::PATH), Some(ObjectPath(p)) if p == MANAGER)
            && matches!(call.body.first(), Some(Str(s)) if s.is_empty())
}

pub enum Delivery {
    Send(Message),
    Call {
        client: u64,
        pid: Pid,
        message: Message,
        descriptors: Vec<OwnedFd>,
    },
    Activate(String),
    Left(u64),
}

struct Sender {
    client: u64,
    root: Option<bool>,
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

pub struct SystemBus {
    registration: Registration,
    timeout: Usec,
    serial: u32,
    senders: HashMap<String, Sender>,
    subscribers: HashSet<u64>,
    lookups: HashMap<u32, Lookup>,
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
            .chain((self.registration != Registration::Ready).then_some(self.timeout))
            .min()
    }

    fn next_serial(&mut self) -> u32 {
        loop {
            self.serial = self.serial.wrapping_add(1).max(5);
            if !self.lookups.contains_key(&self.serial) {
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
    fn register(&mut self, serial: u32, message: &Message) -> Result<Vec<Delivery>, dbus::Error> {
        use Registration::*;
        if message.header.kind != Kind::MethodReturn {
            return Err(dbus::Error::Header);
        }
        let add_match = |serial, interface, member| {
            let rule = format!("type='signal',sender='{DBUS}',path='{DRIVER}',interface='{interface}',member='{member}'");
            driver_call(serial, "AddMatch", vec![string(rule)])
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
                return Ok(vec![]);
            }
            _ => return Err(dbus::Error::Header),
        };
        self.registration = next;
        Ok(vec![Delivery::Send(call)])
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
                        root: None,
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
                        if name == old && new.is_empty() =>
                    {
                        if let Some(sender) = self.senders.remove(name) {
                            self.subscribers.remove(&sender.client);
                            self.lookups.retain(|_, q| &q.name != name);
                            return Ok(vec![Delivery::Left(sender.client)]);
                        }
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
                    return self.register(serial, &message);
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
            Credential::Uid => sender.root = Some(value == Some(0)),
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
        let credential = match sender.root {
            Some(false) if !unprivileged(&call.message) => {
                return reject(&call.message, Error::AccessDenied)
            }
            None if !unprivileged(&call.message) => Credential::Uid,
            _ if needs_pid(&call.message) && sender.pid.is_none() => Credential::Pid,
            _ => {
                return vec![Delivery::Call {
                    client: sender.client,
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
