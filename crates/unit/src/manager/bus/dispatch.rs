//! Translate a direct peer's call into a query or one manager event. The
//! connection assigns outgoing serials and handles the no-reply flag.

use std::os::fd::OwnedFd;
use std::rc::Rc;

use dbus::Value::{Array, Bool, ObjectPath, String as Str, Struct, Variant, I32, U32, U64};
use dbus::{field, Message, Signature, Value};

use super::introspect::{
    methods, specific, DBUS, INTROSPECT, JOB, LOG_CONTROL, MANAGER, PEER, PROPERTIES, SCOPE, UNIT,
};
use super::path::{self, job_path, parse_job_path, parse_unit_path, unit_path};
use super::properties::string;
use super::transient::strings;
use super::{Error, FileCall, Inputs, Object, Property, Settings, Transient, Wanted};
use crate::config::exec::{priority, PRIORITIES};
use crate::config::JobMode;
use crate::load::Files;
use crate::manager::{
    Action, Event, JobId, KillWhom, Manager, Pid, Process, Refusal, Request, Resource, UnitId,
};
use crate::name::{normalize_path, Kind, Name};
use crate::systemctl::Usage;
use crate::words::Environment;

/// A numeric PID or an index into the call's negotiated descriptor list.
#[derive(Clone, Copy, Debug)]
pub enum ProcessId {
    Pid(Pid),
    PidFd(u32),
}

/// The connection identity and facts only the supervising program knows.
pub struct Caller<'a, F: Files> {
    pub client: u64,
    pub pid: Pid,
    /// Only read-only calls may omit the bus driver's credentials.
    pub uid: Option<u32>,
    /// The user and the group that a unit's processes run as, if it has any.
    pub owner: &'a dyn Fn(&Name) -> [Option<u32>; 2],
    pub owns: &'a dyn Fn(Pid, u32) -> Result<bool, (Error, String)>,
    /// Resolve a descriptor index and check access for input or output.
    pub stream: &'a dyn Fn(u32, bool) -> Option<Rc<OwnedFd>>,
    pub resolve: &'a dyn Fn(ProcessId) -> Result<Process, (Error, String)>,
    pub unit_of: &'a dyn Fn(&Manager<F>, Pid) -> Option<Name>,
    pub environment: &'a Environment,
    pub measure: &'a dyn Fn(&Name) -> (Usage, usize),
}

impl<F: Files> Caller<'_, F> {
    /// A non-root sender and the service's user must both own every
    /// process, either directly or through its user namespace.
    fn check_ownership(&self, target: &Name, processes: &[Process]) -> Result<(), Failure> {
        if self.uid == Some(0) {
            return Ok(());
        }
        let (Some(sender), Some(owner)) = (self.uid, (self.owner)(target)[0]) else {
            return Err((
                Error::AccessDenied,
                "Unknown sender or unit credentials.".into(),
            ));
        };
        for process in processes {
            let pid = process.pid;
            if !(self.owns)(pid, sender)? || (owner != sender && !(self.owns)(pid, owner)?) {
                return Err((
                    Error::AccessDenied,
                    format!("Process {pid} is not owned by both the sender and {target}."),
                ));
            }
        }
        Ok(())
    }
}

/// A destination checked against the unit's delegation and current state.
#[derive(Clone, Debug)]
pub struct Attachment {
    pub(in crate::manager) unit: UnitId,
    pub(in crate::manager) subgroup: Option<String>,
    pub(in crate::manager) processes: Vec<Process>,
}

pub enum Dispatch {
    Reply(Message),
    /// JobReply or Reply will answer the call. ResetFailed and DaemonReload
    /// have no such action and are answered after performing the event.
    Event(Event),
    /// To be carried out away from the manager.
    Files(FileCall),
}

pub(super) type Failure = (Error, String);

pub(super) fn failure(serial: u32, (error, text): Failure) -> Message {
    Message::error(serial, serial, error.name()).body(vec![string(text)])
}

fn refused(reason: Refusal) -> Failure {
    (reason.error(), reason.to_string())
}

/// The answer to a call when too many wait before it.
pub fn busy(serial: u32) -> Message {
    let text = "Too many outstanding bus requests.";
    failure(serial, (Error::LimitsExceeded, text.into()))
}

/// An action answering a method call, addressed to its original call serial.
pub fn reply(serial: u32, result: Result<Option<JobId>, Refusal>) -> Message {
    match result {
        Ok(job) => {
            Message::method_return(serial, serial).body(job.into_iter().map(job_path).collect())
        }
        Err(reason) => failure(serial, refused(reason)),
    }
}

fn dictionary(properties: impl IntoIterator<Item = Property>) -> Value {
    let entries = properties
        .into_iter()
        .map(|p| Value::DictEntry(Box::new((string(p.name), Variant(Box::new(p.value))))));
    Array("{sv}".into(), entries.collect())
}

pub(super) fn invalid() -> Failure {
    (Error::InvalidArgs, "Invalid method arguments.".into())
}

fn unknown() -> Failure {
    (Error::UnknownMethod, "Unknown method.".into())
}

fn check_method<'a>(
    interfaces: Vec<&'static str>,
    interface: Option<&'a str>,
    member: &str,
    args: &[Value],
) -> Result<&'a str, Failure> {
    let interface = match interface {
        Some(i) if interfaces.contains(&i) => i,
        Some(i) => return Err((Error::UnknownInterface, format!("Unknown interface {i}."))),
        None => interfaces
            .into_iter()
            .find(|i| methods(i).iter().any(|m| m.0 == member))
            .ok_or_else(unknown)?,
    };
    let (_, inputs, _) = methods(interface)
        .iter()
        .find(|m| m.0 == member)
        .ok_or_else(unknown)?;
    if Signature::of(args).map_err(|_| invalid())?.as_str() != inputs.concat() {
        return Err(invalid());
    }
    Ok(interface)
}

fn job_mode(mode: &str) -> Result<JobMode, Failure> {
    // The unit file parser approximates some modes with replace. A caller
    // needs to know when the transaction it requested cannot be made.
    match mode {
        "replace" | "replace-irreversibly" | "fail" | "isolate" | "ignore-dependencies" => {
            JobMode::parse(mode).ok_or_else(invalid)
        }
        "flush" | "ignore-requirements" | "triggering" | "restart-dependencies" => {
            Err((Error::InvalidArgs, format!("Unsupported job mode {mode}.")))
        }
        _ => Err((Error::InvalidArgs, "Invalid job mode.".into())),
    }
}

fn operation(client: u64, name: Name, member: &str, args: &[Value]) -> Result<Event, Failure> {
    let request = match (member, args) {
        ("Kill", [Str(whom), I32(signal)]) => {
            return Ok(Event::KillUnit {
                client,
                name,
                whom: KillWhom::parse(whom).map_err(refused)?,
                signal: *signal,
            })
        }
        ("QueueSignal", [Str(whom), I32(signal), I32(value)]) => {
            return Ok(Event::QueueSignal {
                client,
                name,
                whom: KillWhom::parse(whom).map_err(refused)?,
                signal: *signal,
                value: *value,
            })
        }
        ("Ref" | "Unref", []) => {
            return Ok(Event::Reference {
                client,
                name,
                add: member == "Ref",
            })
        }
        ("Clean", [words]) => {
            let mut what = Vec::new();
            for word in strings(words)? {
                what.extend(Resource::parse(word).ok_or_else(|| {
                    let text = format!("Invalid resource type: {word}");
                    (Error::InvalidArgs, text)
                })?);
            }
            return Ok(Event::Clean { client, name, what });
        }
        ("ResetFailed", []) => return Ok(Event::ResetFailed(vec![name])),
        ("Freeze" | "Thaw", []) => {
            return Ok(Event::Freeze {
                client,
                name,
                frozen: member == "Freeze",
            })
        }
        ("Start", _) => Request::Start,
        ("Stop", _) => Request::Stop,
        ("Restart", _) => Request::Restart,
        ("Reload", _) => Request::Reload,
        ("TryRestart", _) => Request::TryRestart,
        ("ReloadOrRestart", _) => Request::ReloadOrRestart,
        ("ReloadOrTryRestart", _) => Request::ReloadOrTryRestart,
        _ => return Err(unknown()),
    };
    let [Str(mode)] = args else {
        return Err(invalid());
    };
    Ok(Event::QueueJob {
        client,
        name,
        request,
        mode: job_mode(mode)?,
    })
}

impl<F: Files> Manager<F> {
    /// Release the peer's unit references and interest in jobs. The next
    /// event collects units whose last reference disappeared.
    pub fn disconnect(&mut self, client: u64) {
        let suspects = &mut self.suspects;
        self.references.retain(|&(unit, owner), _| {
            if owner == client {
                suspects.insert(unit);
            }
            owner != client
        });
        for job in self.jobs.values_mut() {
            job.requesters.retain(|id| *id != client);
        }
    }

    pub fn dispatch(&mut self, call: &Message, caller: &Caller<'_, F>) -> Dispatch {
        self.method(call, caller)
            .unwrap_or_else(|problem| Dispatch::Reply(failure(call.header.serial, problem)))
    }

    fn method(&mut self, call: &Message, caller: &Caller<'_, F>) -> Result<Dispatch, Failure> {
        let header = &call.header;
        let Some(path @ ObjectPath(text)) = header.field(field::PATH) else {
            return Err(invalid());
        };
        let Some(Str(member)) = header.field(field::MEMBER) else {
            return Err(invalid());
        };
        let interface = match header.field(field::INTERFACE) {
            Some(Str(name)) => Some(name.as_str()),
            None => None,
            _ => return Err(invalid()),
        };
        let answer =
            |body| Dispatch::Reply(Message::method_return(header.serial, header.serial).body(body));
        let args = call.body.as_slice();
        let object = if text == path::MANAGER {
            Some(Object::Manager)
        } else if text == path::LOG_CONTROL {
            Some(Object::LogControl)
        } else if text == "/org/freedesktop/systemd1/unit/self" {
            (caller.unit_of)(self, caller.pid)
                .and_then(|name| self.find(&name))
                .map(Object::Unit)
        } else if let Some(id) = parse_job_path(path) {
            self.jobs.contains_key(&id).then_some(Object::Job(id))
        } else {
            parse_unit_path(path).map(|name| Object::Unit(self.ask(&name)))
        };
        let Some(object) = object else {
            if text == "/org/freedesktop/DBus" {
                check_method(vec![DBUS], interface, member, args)?;
                return Ok(answer(vec![]));
            }
            if interface.is_none_or(|i| i == INTROSPECT) && member == "Introspect" {
                if let Some(xml) = self.children_xml(text) {
                    if !args.is_empty() {
                        return Err(invalid());
                    }
                    return Ok(answer(vec![string(xml)]));
                }
            }
            return Err((Error::UnknownObject, "Unknown object.".into()));
        };

        let interface = check_method(self.interfaces(object), interface, member, args)?;
        let client = caller.client;
        if interface == MANAGER {
            if let Some(files) = FileCall::parse(header.serial, member, args)? {
                return Ok(Dispatch::Files(files));
            }
        }
        let result = match (interface, member.as_str(), args) {
            (PEER, "Ping", _) | (MANAGER, "Subscribe" | "Unsubscribe", _) => {
                return Ok(answer(vec![]))
            }
            (PEER, "GetMachineId", _) => string(&self.loader.host().machine_id),
            (PROPERTIES, "Set", [Str(owner), Str(name), Variant(value)])
                if name == "LogLevel"
                    && matches!(
                        (object, owner.as_str()),
                        (Object::Manager, MANAGER) | (Object::LogControl, LOG_CONTROL)
                    ) =>
            {
                self.set_log_level(value)?;
                return Ok(answer(vec![]));
            }
            (PROPERTIES, "Set", _) => {
                return Err((Error::PropertyReadOnly, "Property is read-only.".into()))
            }
            (PROPERTIES | INTROSPECT, _, _) => self.describe_object(object, caller, args)?,
            (MANAGER, "GetUnitByPID", [U32(pid)]) => {
                let pid = if *pid == 0 {
                    caller.pid
                } else {
                    Pid::try_from(*pid).map_err(|_| invalid())?
                };
                let id = (caller.unit_of)(self, pid)
                    .and_then(|name| self.find(&name))
                    .ok_or_else(|| {
                        (
                            Error::NoUnitForPID,
                            format!("PID {pid} does not belong to any loaded unit."),
                        )
                    })?;
                unit_path(self.name_of(id))
            }
            (MANAGER, "GetJob", [U32(id)]) => {
                if !self.jobs.contains_key(id) {
                    return Err(refused(Refusal::NoSuchJob(*id)));
                }
                job_path(*id)
            }
            (MANAGER, "GetJobAfter" | "GetJobBefore", [U32(id)]) => {
                self.jobs_beside(*id, member == "GetJobAfter")?
            }
            (MANAGER, "CancelJob", [U32(id)]) => {
                return Ok(Dispatch::Event(Event::CancelJob { client, id: *id }))
            }
            (MANAGER, "ClearJobs", []) => return Ok(Dispatch::Event(Event::ClearJobs { client })),
            (MANAGER, "SetEnvironment", [set]) => {
                self.modify_environment(&[], &strings(set)?)?;
                return Ok(answer(vec![]));
            }
            (MANAGER, "UnsetEnvironment", [unset]) => {
                self.modify_environment(&strings(unset)?, &[])?;
                return Ok(answer(vec![]));
            }
            (MANAGER, "UnsetAndSetEnvironment", [unset, set]) => {
                self.modify_environment(&strings(unset)?, &strings(set)?)?;
                return Ok(answer(vec![]));
            }
            (MANAGER, "ListJobs", _) => self.list_jobs(),
            (MANAGER, "ListUnits", _) => self.list_units(&[], &[])?,
            (MANAGER, "ListUnitsFiltered", [Array(_, states)]) => self.list_units(states, &[])?,
            (MANAGER, "ListUnitsByPatterns", [Array(_, states), Array(_, patterns)]) => {
                self.list_units(states, patterns)?
            }
            (MANAGER, "ListUnitsByNames", [Array(_, names)]) => self.units_by_name(names)?,
            (MANAGER, "Reload" | "Reexecute", _) => {
                return Ok(Dispatch::Event(Event::DaemonReload))
            }
            (MANAGER, "ResetFailed", _) => {
                return Ok(Dispatch::Event(Event::ResetFailed(Vec::new())))
            }
            (
                MANAGER,
                "StartTransientUnit",
                [Str(name), Str(mode), Array(_, properties), Array(_, aux)],
            ) => {
                let mode = job_mode(mode)?;
                let mut units = Vec::new();
                for item in aux {
                    let Struct(pair) = item else {
                        return Err(invalid());
                    };
                    let [Str(id), Array(_, values)] = pair.as_slice() else {
                        return Err(invalid());
                    };
                    units.push(Transient::parse(id, values, self.loader.host(), caller)?);
                }
                units.push(Transient::parse(
                    name,
                    properties,
                    self.loader.host(),
                    caller,
                )?);
                return Ok(Dispatch::Event(Event::StartTransient {
                    client,
                    units,
                    mode,
                }));
            }
            (MANAGER, "AbandonScope", [Str(name)]) => {
                let name = self.bus_name(caller, name, member)?;
                return Ok(Dispatch::Event(Event::Abandon { client, name }));
            }
            (SCOPE, "Abandon", []) => {
                let Object::Unit(id) = object else {
                    return Err(unknown());
                };
                return Ok(Dispatch::Event(Event::Abandon {
                    client,
                    name: self.name(id),
                }));
            }
            (MANAGER, "AttachProcessesToUnit", [Str(name), Str(subgroup), pids]) => {
                let name = self.bus_name(caller, name, member)?;
                let unit = self.loaded(&name)?;
                let subgroup = self.attachment_path(unit, subgroup)?;
                let processes = super::transient::processes(caller, "PIDs", pids)?;
                caller.check_ownership(self.name_of(unit), &processes)?;
                if processes.is_empty() {
                    return Ok(answer(vec![]));
                }
                let target = Attachment {
                    unit,
                    subgroup,
                    processes,
                };
                return Ok(Dispatch::Event(Event::Attach { client, target }));
            }
            (MANAGER, "SetUnitProperties", [Str(name), Bool(runtime), Array(_, properties)]) => {
                let name = self.bus_name(caller, name, member)?;
                let id = self.look_up(&name);
                return self.set_properties(client, id, *runtime, properties);
            }
            (UNIT, "SetProperties", [Bool(runtime), Array(_, properties)]) => {
                let Object::Unit(id) = object else {
                    return Err(unknown());
                };
                return self.set_properties(client, id, *runtime, properties);
            }
            (MANAGER, method, [Str(name), rest @ ..]) => {
                let name = self.bus_name(caller, name, method)?;
                let id = match method {
                    "GetUnit" => self.loaded(&name)?,
                    "LoadUnit" => self.ask(&name),
                    _ => {
                        // Scopes can only be created with StartTransientUnit.
                        // A runtime may stop one after its last process left.
                        // Loading it here would put the collected name back
                        // in GetUnit and ListUnits as a missing unit.
                        let known_only = match method {
                            "KillUnit" | "QueueSignalUnit" | "ResetFailedUnit" | "UnrefUnit"
                            | "FreezeUnit" | "ThawUnit" => true,
                            "StopUnit" => name.kind() == Kind::Scope,
                            _ => false,
                        };
                        if known_only {
                            self.loaded(&name)?;
                        }
                        let op = method.strip_suffix("Unit").ok_or_else(unknown)?;
                        return operation(client, name, op, rest).map(Dispatch::Event);
                    }
                };
                unit_path(self.name_of(id))
            }
            (UNIT, method, _) => {
                let Object::Unit(id) = object else {
                    return Err(unknown());
                };
                return operation(client, self.name_of(id).clone(), method, args)
                    .map(Dispatch::Event);
            }
            (JOB, "GetAfter" | "GetBefore", _) => {
                let Object::Job(id) = object else {
                    return Err(unknown());
                };
                self.jobs_beside(id, member == "GetAfter")?
            }
            (JOB, "Cancel", _) => {
                let Object::Job(id) = object else {
                    return Err(unknown());
                };
                return Ok(Dispatch::Event(Event::CancelJob { client, id }));
            }
            _ => return Err(unknown()),
        };
        Ok(answer(vec![result]))
    }

    fn attachment_path(&self, unit: UnitId, path: &str) -> Result<Option<String>, Failure> {
        if !path.is_empty() {
            if !path.starts_with('/') {
                return Err((
                    Error::InvalidArgs,
                    format!("Control group path is not absolute: {path}"),
                ));
            }
            if path.len() >= 4096
                || path.split('/').any(|part| part.len() > 255)
                || normalize_path(path).as_deref() != Some(path)
            {
                return Err((
                    Error::InvalidArgs,
                    format!("Control group path is not normalized: {path}"),
                ));
            }
        }
        if self.config(unit).resources.delegate.is_none() {
            return Err((
                Error::InvalidArgs,
                "Process migration not available on non-delegated units.".into(),
            ));
        }
        if self.active(unit).is_down() {
            return Err((Error::InvalidArgs, "Unit is not active, refusing.".into()));
        }
        // The bus path is absolute within the unit's group. Give the
        // supervisor only the relative suffix below that directory.
        let suffix = path.trim_start_matches('/');
        Ok((!suffix.is_empty()).then(|| suffix.to_owned()))
    }

    fn set_properties(
        &self,
        client: u64,
        id: UnitId,
        runtime: bool,
        properties: &[Value],
    ) -> Result<Dispatch, Failure> {
        let settings = Settings::parse(self.config(id), runtime, properties)?;
        Ok(Dispatch::Event(Event::SetProperties { client, settings }))
    }

    fn loaded(&self, name: &Name) -> Result<UnitId, Failure> {
        self.find(name)
            .ok_or_else(|| refused(Refusal::NotLoaded(name.clone())))
    }

    fn bus_name(&self, caller: &Caller<'_, F>, name: &str, method: &str) -> Result<Name, Failure> {
        if name.is_empty() {
            let owner = (caller.unit_of)(self, caller.pid)
                .ok_or_else(|| (Error::NoSuchUnit, "Client not member of any unit.".into()))?;
            self.loaded(&owner)?;
            return Ok(owner);
        }
        let error = match method {
            "GetUnit" | "ResetFailedUnit" | "KillUnit" | "QueueSignalUnit" | "FreezeUnit"
            | "ThawUnit" => Error::NoSuchUnit,
            _ => Error::InvalidArgs,
        };
        Name::parse(name).ok_or_else(|| (error, "Invalid unit name.".into()))
    }

    pub(super) fn log_level_name(&self) -> &'static str {
        PRIORITIES[usize::from(self.log_level)]
    }

    fn set_log_level(&mut self, value: &Value) -> Result<(), Failure> {
        let Str(level) = value else {
            return Err(invalid());
        };
        self.log_level = priority(level).map_err(|_| {
            let text = format!("Invalid log level '{level}'");
            (Error::InvalidArgs, text)
        })?;
        Ok(())
    }

    fn describe_object(
        &self,
        object: Object,
        caller: &Caller<'_, F>,
        args: &[Value],
    ) -> Result<Value, Failure> {
        let wanted = match args {
            [Str(_), Str(key)] => Wanted::Named(std::slice::from_ref(key)),
            _ => Wanted::All,
        };
        let measures = match object {
            Object::Unit(id) if Property::measured(wanted) => {
                Some((caller.measure)(self.name_of(id)))
            }
            _ => None,
        };
        let owner = match object {
            Object::Unit(id) => (caller.owner)(self.name_of(id)),
            _ => [None; 2],
        };
        let inputs = Inputs {
            owner,
            environment: Some(caller.environment),
            usage: measures.as_ref().map(|(usage, _)| usage),
            stored: measures.as_ref().map(|(_, stored)| *stored),
        };
        let properties = |name: &str| {
            self.bus_properties(object, name, &inputs, wanted)
                .map_err(|error| (error, "Unknown property interface.".into()))
        };
        match args {
            [] => self
                .introspect(object, &inputs)
                .map(string)
                .map_err(|e| (e, "Unknown object.".into())),
            [Str(i)] => Ok(dictionary(properties(i)?)),
            [Str(i), Str(_)] => {
                let p = properties(i)?
                    .into_iter()
                    .next()
                    .ok_or_else(|| (Error::UnknownProperty, "Unknown property.".into()))?;
                Ok(Variant(Box::new(p.value)))
            }
            _ => Err(invalid()),
        }
    }

    fn list_jobs(&self) -> Value {
        self.job_rows(self.jobs.keys().copied())
    }

    /// The jobs that wait for job `id` to end, or without `after` those that
    /// it waits for itself.
    fn jobs_beside(&self, id: JobId, after: bool) -> Result<Value, Failure> {
        let job = self
            .jobs
            .get(&id)
            .ok_or_else(|| refused(Refusal::NoSuchJob(id)))?;
        let mut others: Vec<JobId> = match after {
            true => (self.jobs.iter())
                .filter(|(_, other)| self.blockers(other).any(|blocker| blocker == id))
                .map(|(&other, _)| other)
                .collect(),
            false => self.blockers(job).collect(),
        };
        others.sort_unstable();
        others.dedup();
        Ok(self.job_rows(others.into_iter()))
    }

    fn job_rows(&self, ids: impl Iterator<Item = JobId>) -> Value {
        let jobs = ids.map(|id| {
            let job = &self.jobs[&id];
            let unit = self.name_of(job.unit);
            Struct(vec![
                U32(id),
                string(unit.as_str()),
                string(job.kind.as_str()),
                string(job.state.as_str()),
                job_path(id),
                unit_path(unit),
            ])
        });
        Array("(usssoo)".into(), jobs.collect())
    }

    fn units_by_name(&mut self, names: &[Value]) -> Result<Value, Failure> {
        if names.len() > 4096 {
            return Err((
                Error::LimitsExceeded,
                "Too many unit names requested.".into(),
            ));
        }
        let mut units = Vec::new();
        for value in names {
            let Str(name) = value else {
                return Err(invalid());
            };
            if let Some(name) = Name::parse(name) {
                let id = self.ask(&name);
                units.push(self.unit_row(id));
            }
        }
        Ok(Array("(ssssssouso)".into(), units))
    }

    fn unit_row(&self, id: UnitId) -> Value {
        let unit = self.config(id);
        let job = self.units[id]
            .job
            .and_then(|id| self.jobs.get(&id).map(|job| (id, job)));
        let (number, kind, path) = match job {
            Some((id, job)) => (id, job.kind.as_str(), job_path(id)),
            None => (0, "", ObjectPath("/".into())),
        };
        Struct(vec![
            string(unit.name.as_str()),
            string(&unit.description),
            string(unit.load.as_str()),
            string(self.active(id).as_str()),
            string(self.sub_state(id)),
            string(""),
            unit_path(&unit.name),
            U32(number),
            string(kind),
            path,
        ])
    }

    fn list_units(&self, states: &[Value], patterns: &[Value]) -> Result<Value, Failure> {
        if states.len() > 256 || patterns.len() > 4096 {
            return Err((Error::LimitsExceeded, "Too many states or patterns.".into()));
        }
        // systemd uses fnmatch with FNM_NOESCAPE on the canonical unit name.
        let patterns: Vec<_> = patterns
            .iter()
            .map(|value| match value {
                Str(s) => Ok(s.replace('\\', "\\\\")),
                _ => Err(invalid()),
            })
            .collect::<Result<_, _>>()?;
        let mut rows = Vec::new();
        for (id, entry) in self.units.iter() {
            let name = &entry.unit.name;
            if self.find(name) != Some(id) {
                continue;
            }
            let fields = [
                entry.unit.load.as_str(),
                self.active(id).as_str(),
                self.sub_state(id),
            ];
            if !states.is_empty()
                && !states
                    .iter()
                    .any(|v| matches!(v, Str(s) if fields.contains(&s.as_str())))
            {
                continue;
            }
            if patterns.is_empty()
                || patterns
                    .iter()
                    .any(|pattern| crate::devices::fnmatch(pattern, name.as_str()))
            {
                rows.push(self.unit_row(id));
            }
        }
        Ok(Array("(ssssssouso)".into(), rows))
    }

    /// Signals for one manager action, in delivery order.
    pub fn bus_signals(&self, action: &Action) -> Vec<Message> {
        let signal = |member, body| Message::signal(1, path::MANAGER, MANAGER, member).body(body);
        match action {
            Action::UnitNew(name) | Action::UnitRemoved(name) => {
                let member = if matches!(action, Action::UnitNew(_)) {
                    "UnitNew"
                } else {
                    "UnitRemoved"
                };
                vec![signal(member, vec![string(name.as_str()), unit_path(name)])]
            }
            Action::JobNew { id, unit } | Action::JobRemoved { id, unit, .. } => {
                let Some(entry) = self.units.get(*unit) else {
                    return Vec::new();
                };
                let mut body = vec![U32(*id), job_path(*id), string(entry.unit.name.as_str())];
                if let Action::JobRemoved { result, .. } = action {
                    body.push(string(result.as_str()));
                    vec![signal("JobRemoved", body)]
                } else {
                    vec![signal("JobNew", body)]
                }
            }
            Action::Reloading(on) => vec![signal("Reloading", vec![Bool(*on)])],
            Action::UnitFilesChanged => vec![signal("UnitFilesChanged", vec![])],
            Action::StartupFinished => {
                let boot = self.boot;
                let [initrd, userspace, finish] =
                    [boot.initrd, boot.userspace, boot.finish].map(|clock| clock.monotonic);
                let kernel = if initrd > 0 { initrd } else { userspace };
                // The times of the firmware and the boot loader, which nobody
                // measures, of the kernel, the initramfs and the manager, and
                // of all of them.
                let times = [
                    0,
                    0,
                    kernel,
                    userspace.saturating_sub(kernel),
                    finish.saturating_sub(userspace),
                    finish,
                ];
                vec![signal("StartupFinished", times.map(U64).to_vec())]
            }
            Action::RequestStop { unit, controller } => {
                let Some(entry) = self.units.get(*unit) else {
                    return Vec::new();
                };
                let ObjectPath(path) = unit_path(&entry.unit.name) else {
                    return Vec::new();
                };
                vec![Message::signal(1, &path, SCOPE, "RequestStop").destination(controller)]
            }
            Action::UnitChanged(id) => {
                let Some(entry) = self.units.get(*id) else {
                    return Vec::new();
                };
                let name = &entry.unit.name;
                let ObjectPath(path) = unit_path(name) else {
                    return Vec::new();
                };
                [specific(name.kind()), UNIT]
                    .into_iter()
                    .map(|interface| {
                        Message::signal(1, &path, PROPERTIES, "PropertiesChanged").body(vec![
                            string(interface),
                            dictionary(self.changes(*id, interface)),
                            Array("s".into(), vec![]),
                        ])
                    })
                    .collect()
            }
            _ => vec![],
        }
    }
}
