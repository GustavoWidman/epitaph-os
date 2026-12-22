//! What the manager can be asked about its units, as `systemctl` shows it.

use std::net::IpAddr;
use std::rc::Rc;

use dbus::Value;

use super::bus::{Inputs, Property, Wanted, NOBODY, RECURSIVE};
use super::service::Phase;
use super::{Active, Clock, Manager, Pid, State, UnitId};
use crate::config::exec::{capability_names, Stream};
use crate::config::sandbox::{Propagation, NAMESPACES};
use crate::config::{Body, Dep};
use crate::load::Files;
use crate::name::Name;
use crate::value::{cpu_ranges, cpus_in, precise_span, signal_name, Exit, Usec, INFINITY, SEC};
use crate::zone::{Zone, Zones, WEEKDAYS};

/// One unit, in short.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitInfo {
    pub name: Name,
    pub load: &'static str,
    pub active: Active,
    pub sub: &'static str,
    pub description: String,
}

/// One job in place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobInfo {
    pub id: u32,
    pub unit: Name,
    pub kind: &'static str,
    pub running: bool,
    /// The jobs that have to end before it runs.
    pub waits_for: Vec<u32>,
}

impl<F: Files> Manager<F> {
    /// The loader, for the files behind the units.
    pub fn loader(&self) -> &crate::load::Loader<F> {
        &self.loader
    }

    pub fn name_of(&self, unit: UnitId) -> &Name {
        &self.units[unit].unit.name
    }

    /// The name of a unit that may be gone.
    pub fn known_name(&self, unit: UnitId) -> Option<&Name> {
        Some(&self.units.get(unit)?.unit.name)
    }

    /// The unit called `name`, if it is loaded.
    pub fn find(&self, name: &Name) -> Option<UnitId> {
        self.names.get(name).copied()
    }

    /// The unit called `name`, loaded if it was not.
    pub fn look_up(&mut self, name: &Name) -> UnitId {
        self.unit(name)
    }

    /// The time of the last event.
    pub fn now(&self) -> super::Clock {
        self.clock
    }

    pub fn config(&self, unit: UnitId) -> &crate::config::Unit {
        &self.units[unit].unit
    }

    pub fn state(&self, unit: UnitId) -> Active {
        self.active(unit)
    }

    pub fn main_pid(&self, unit: UnitId) -> Option<Pid> {
        match &self.units.get(unit)?.state {
            State::Service(service) => service.main,
            _ => None,
        }
    }

    /// The unit whose main or control process `pid` is.
    pub fn owner(&self, pid: Pid) -> Option<UnitId> {
        let (unit, _) = self.units.iter().find(|(_, entry)| match &entry.state {
            State::Service(service) => service.main == Some(pid) || service.control == Some(pid),
            _ => false,
        })?;
        Some(unit)
    }

    pub fn invocation(&self, unit: UnitId) -> &str {
        &self.units[unit].invocation
    }

    /// The fields that its journal entries have besides, each as `NAME=value`.
    /// They stay as they were when it started.
    /// The least important priority that `LogLevelMax=` lets the unit log.
    pub fn log_level_max(&self, unit: UnitId) -> u8 {
        let exec = self.units[unit].unit.exec();
        exec.map_or(7, |exec| exec.log_level_max)
    }

    pub fn log_fields(&self, unit: UnitId) -> &[String] {
        &self.units[unit].log_fields
    }

    /// Whether a running unit may take the console. An unknown console
    /// can be any terminal, and tty0 can be any virtual console.
    pub fn uses_console(&self, console: Option<&str>) -> bool {
        self.units.values().any(|entry| {
            let exec = match (&entry.state, &entry.unit.body) {
                (State::Service(state), Body::Service(service))
                    if !matches!(
                        state.phase,
                        Phase::Dead | Phase::Failed | Phase::Exited | Phase::AutoRestart
                    ) =>
                {
                    &service.exec
                }
                (State::Socket(state), Body::Socket(socket)) if !state.active().is_down() => {
                    &socket.exec
                }
                _ => return false,
            };
            let tty = exec.tty_path.trim_start_matches("/dev/");
            let terminal = exec.tty_reset
                || exec.tty_hangup
                || [&exec.stdin, &exec.stdout, &exec.stderr].contains(&&Stream::Tty);
            terminal
                && console.is_none_or(|name| {
                    tty == "console"
                        || tty == name
                        || name == "tty0"
                            && tty
                                .strip_prefix("tty")
                                .is_some_and(|n| n.parse::<u8>().is_ok())
                })
        })
    }

    pub fn jobs(&self) -> Vec<JobInfo> {
        self.jobs
            .iter()
            .map(|(id, job)| JobInfo {
                id: *id,
                unit: self.units[job.unit].unit.name.clone(),
                kind: job.kind.as_str(),
                running: job.state == super::JobState::Running,
                waits_for: self.blockers(job).collect(),
            })
            .collect()
    }

    /// Whether the system goes down, or is about to.
    pub(super) fn is_stopping(&self) -> bool {
        self.find(&Name::new("shutdown.target"))
            .is_some_and(|unit| self.units[unit].job.is_some() || self.active(unit).is_up())
    }

    /// `running`, `starting`, `stopping` or `degraded`.
    pub fn system_state(&self) -> &'static str {
        let failed = self
            .names
            .values()
            .any(|&unit| self.active(unit) == Active::Failed);
        if self.is_stopping() {
            "stopping"
        } else if self.boot.finish == Clock::default() && !self.jobs.is_empty() {
            // Not with a later job: whoever is told this waits for the signal
            // that the start is over, which comes once.
            "starting"
        } else if failed {
            "degraded"
        } else {
            "running"
        }
    }

    /// Every loaded unit, in name order.
    pub fn list(&self) -> Vec<UnitInfo> {
        let mut units: Vec<UnitInfo> = (self.units.iter())
            .filter(|(unit, entry)| self.find(&entry.unit.name) == Some(*unit))
            .map(|(unit, _)| self.info(unit))
            .collect();
        units.sort_by(|a, b| a.name.cmp(&b.name));
        units
    }

    pub fn info(&self, unit: UnitId) -> UnitInfo {
        let config = &self.units[unit].unit;
        UnitInfo {
            name: config.name.clone(),
            load: config.load.as_str(),
            active: self.active(unit),
            sub: self.sub_state(unit),
            description: config.description.clone(),
        }
    }

    /// The units `unit` pulls in, or with `reverse` those that pull it in.
    pub fn dependencies(&self, unit: UnitId, reverse: bool) -> Vec<UnitId> {
        let deps = [
            Dep::Requires,
            Dep::Requisite,
            Dep::Wants,
            Dep::BindsTo,
            Dep::Upholds,
        ];
        let mut units = match reverse {
            false => self.related(unit, &deps),
            true => self.related(unit, &deps.map(Dep::inverse)),
        };
        units.sort_by(|a, b| self.name_of(*a).cmp(self.name_of(*b)));
        units.dedup();
        units
    }

    /// The machine's clocks, for what is read and printed on them.
    pub fn clocks(&self) -> Rc<Zone> {
        self.zones().local().clone()
    }

    /// The zone that times are shown in.
    pub(crate) fn zone(&self) -> &Zone {
        self.zones().local()
    }

    pub fn zones(&self) -> &Zones {
        &self.loader.host().zones
    }

    /// What `systemctl show` prints of a unit before the supervisor's
    /// measurements.
    pub fn properties(&self, unit: UnitId) -> Vec<(&'static str, String)> {
        self.show_properties(unit, &Inputs::default(), Wanted::All)
            .iter()
            .flat_map(|property| property.lines(self.zone()))
            .collect()
    }
}

impl Property {
    /// The lines of `systemctl show`. A list of structures has one for each.
    pub(crate) fn lines(&self, zone: &Zone) -> Vec<(&'static str, String)> {
        let entry = |item: &Value| match item {
            Value::Struct(fields) => match (self.name, fields.as_slice()) {
                ("Listen", [Value::String(kind), Value::String(address)]) => {
                    Some(format!("{address} ({kind})"))
                }
                ("TimersMonotonic", [Value::String(base), Value::U64(span), Value::U64(next)]) => {
                    Some(format!(
                        "{{ {base}={} ; next_elapse={} }}",
                        precise_span(*span),
                        precise_span(*next)
                    ))
                }
                (
                    "TimersCalendar",
                    [Value::String(base), Value::String(text), Value::U64(next)],
                ) => {
                    let next = Some(timestamp(*next, zone)).filter(|next| !next.is_empty());
                    let next = next.as_deref().unwrap_or("n/a");
                    Some(format!("{{ {base}={text} ; next_elapse={next} }}"))
                }
                ("EnvironmentFiles", [Value::String(path), Value::Bool(optional)]) => {
                    let optional = if *optional { "yes" } else { "no" };
                    Some(format!("{path} (ignore_errors={optional})"))
                }
                ("DeviceAllow", [Value::String(device), Value::String(access)]) => {
                    Some(format!("{device} {access}"))
                }
                (name, [Value::String(path), Value::String(link), Value::U64(_)])
                    if name.ends_with("Symlink") =>
                {
                    Some(format!("{path}:{link}"))
                }
                (name, fields) if name.starts_with("Exec") => command(fields, zone),
                _ => None,
            },
            _ => None,
        };
        match &self.value {
            // systemctl has no form for these, and says so.
            Value::Array(kind, _) if kind == "(sbbsi)" => {
                vec![(self.name, "[unprintable]".to_string())]
            }
            Value::Array(kind, items) if kind.starts_with('(') && !self.is_one_line() => items
                .iter()
                .map(|item| {
                    (
                        self.name,
                        entry(item).unwrap_or_else(|| format!("{item:?}")),
                    )
                })
                .collect(),
            _ => vec![self.text(zone)],
        }
    }

    /// Whether it is a list of structures that has one line for all of them.
    fn is_one_line(&self) -> bool {
        matches!(
            self.name,
            "BindPaths"
                | "BindReadOnlyPaths"
                | "TemporaryFileSystem"
                | "IPAddressAllow"
                | "IPAddressDeny"
        )
    }

    /// Times are on the clocks of `zone`.
    pub(crate) fn text(&self, zone: &Zone) -> (&'static str, String) {
        let name = self.name;
        let text = match &self.value {
            Value::String(text) => text.clone(),
            Value::Bool(value) => if *value { "yes" } else { "no" }.into(),
            Value::I32(n) => n.to_string(),
            Value::U32(NOBODY) if matches!(name, "UID" | "GID") => "[not set]".into(),
            Value::U32(mode) if name == "UMask" || name.ends_with("Mode") => {
                format!("{mode:04o}")
            }
            Value::U32(n) => n.to_string(),
            Value::U64(n) => match name {
                "CapabilityBoundingSet" | "AmbientCapabilities" => {
                    let names: Vec<_> = capability_names(*n).collect();
                    names.join(" ").to_lowercase()
                }
                "CoredumpFilter" => format!("{n:#x}"),
                "RestrictNamespaces" => namespaces(*n),
                "MountFlags" => Propagation::ALL
                    .into_iter()
                    .find(|it| it.flag() == *n)
                    .map_or("", Propagation::as_str)
                    .into(),
                "CPUUsageNSec" | "MemoryCurrent" | "MemoryPeak" | "TasksCurrent"
                | "MemorySwapCurrent" | "MemorySwapPeak" | "MemoryZSwapCurrent"
                | "MemoryAvailable" | "IOReadBytes" | "IOReadOperations" | "IOWriteBytes"
                | "IOWriteOperations"
                    if *n == INFINITY =>
                {
                    "[not set]".into()
                }
                "IPIngressBytes" | "IPIngressPackets" | "IPEgressBytes" | "IPEgressPackets"
                    if *n == INFINITY =>
                {
                    "[no data]".into()
                }
                "ManagedOOMMemoryPressureDurationUSec" if *n == INFINITY => "[not set]".into(),
                _ if is_date(name) => timestamp(*n, zone),
                _ if name.contains("USec") => precise_span(*n),
                _ if name.starts_with("Limit") && *n == INFINITY => "infinity".into(),
                "CPUWeight" | "StartupCPUWeight" if *n == INFINITY => "[not set]".into(),
                "MemoryMin"
                | "MemoryLow"
                | "MemoryHigh"
                | "MemoryMax"
                | "MemorySwapMax"
                | "StartupMemoryLow"
                | "StartupMemoryHigh"
                | "StartupMemoryMax"
                | "StartupMemorySwapMax"
                | "TasksMax"
                    if *n == INFINITY =>
                {
                    "infinity".into()
                }
                _ => n.to_string(),
            },
            Value::Bytes(bytes) if name == "StandardInputData" => base64(bytes),
            // The Startup forms are bytes to systemctl, as any other array.
            Value::Bytes(mask)
                if matches!(
                    name,
                    "AllowedCPUs" | "AllowedMemoryNodes" | "EffectiveCPUs" | "EffectiveMemoryNodes"
                ) =>
            {
                cpu_ranges(cpus_in(mask))
            }
            Value::Bytes(bytes) => bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
            Value::Array(_, items) => items
                .iter()
                .map(|item| match item {
                    Value::String(text) => quote(text),
                    Value::Bytes(field) if name == "LogExtraFields" => {
                        String::from_utf8_lossy(field).into_owned()
                    }
                    Value::Struct(fields) => entry(fields).unwrap_or_else(|| format!("{item:?}")),
                    _ => format!("{item:?}"),
                })
                .collect::<Vec<_>>()
                .join(" "),
            Value::Struct(fields) => match fields.as_slice() {
                [Value::U32(id), Value::ObjectPath(_)] => id.to_string(),
                [Value::Bool(allows), Value::Array(_, names)] => {
                    let mark = if *allows { "" } else { "~" };
                    format!("{mark}{}", words(names))
                }
                [Value::String(kind), Value::String(name)] if self.name == "ProtectHostnameEx" => {
                    match name.is_empty() {
                        true => kind.clone(),
                        false => format!("{kind}:{name}"),
                    }
                }
                [Value::String(_), Value::String(problem)] => problem.clone(),
                [Value::Array(_, statuses), Value::Array(_, signals)]
                    if self.name.ends_with("ExitStatus") =>
                {
                    let number = |value: &Value| match value {
                        Value::I32(n) => Some(*n),
                        _ => None,
                    };
                    let statuses = statuses.iter().filter_map(number).map(|n| n.to_string());
                    let signals = signals.iter().filter_map(number).map(|signal| {
                        let name = signal_name(signal);
                        name.strip_prefix("SIG").unwrap_or(&name).to_string()
                    });
                    statuses.chain(signals).collect::<Vec<_>>().join(" ")
                }
                _ => format!("{:?}", self.value),
            },
            other => format!("{other:?}"),
        };
        (name, text)
    }
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let padded = [0, 1, 2].map(|at| u32::from(group.get(at).copied().unwrap_or(0)));
        let bits = padded[0] << 16 | padded[1] << 8 | padded[2];
        for digit in 0..4 {
            match digit <= group.len() {
                true => text.push(DIGITS[(bits >> (18 - 6 * digit) & 63) as usize].into()),
                false => text.push('='),
            }
        }
    }
    text
}

fn words(values: &[Value]) -> String {
    let words = values.iter().filter_map(|value| match value {
        Value::String(word) => Some(word.as_str()),
        _ => None,
    });
    words.collect::<Vec<_>>().join(" ")
}

/// A word of a list as a shell reads it back.
fn quote(word: &str) -> String {
    let escaped = |c: char| "\"\\`$".contains(c);
    let quoted = |c: char| c.is_ascii_control() || " *?['()<>|&;!".contains(c);
    if !word.contains(|c| escaped(c) || quoted(c)) {
        return word.to_string();
    }
    let mut text = String::from("\"");
    for c in word.chars() {
        if escaped(c) {
            text.push('\\');
        }
        text.push(c);
    }
    text + "\""
}

/// The kinds a unit may still make, in the words of the setting.
fn namespaces(retained: u64) -> String {
    let names = NAMESPACES
        .iter()
        .filter(|(_, bit)| retained & u64::from(*bit) != 0);
    let names: Vec<_> = names.map(|(name, _)| *name).collect();
    match names.len() {
        0 => "yes".into(),
        n if n == NAMESPACES.len() => "no".into(),
        _ => names.join(" "),
    }
}

/// A structure of a list that has one line.
fn entry(fields: &[Value]) -> Option<String> {
    Some(match fields {
        [Value::String(path), Value::String(options)] => match options.is_empty() {
            true => path.clone(),
            false => format!("{path}:{options}"),
        },
        [Value::String(source), Value::String(place), Value::Bool(optional), Value::U64(flags)] => {
            let mark = if *optional { "-" } else { "" };
            let below = if *flags == RECURSIVE { ":rbind" } else { "" };
            format!("{mark}{source}:{place}{below}")
        }
        [Value::I32(_), Value::Bytes(address), Value::U32(length)] => {
            let address = match <[u8; 4]>::try_from(address.as_slice()) {
                Ok(address) => IpAddr::from(address),
                Err(_) => IpAddr::from(<[u8; 16]>::try_from(address.as_slice()).ok()?),
            };
            format!("{address}/{length}")
        }
        _ => return None,
    })
}

/// A command as `systemctl show` prints it.
fn command(fields: &[Value], zone: &Zone) -> Option<String> {
    let [Value::String(path), Value::Array(_, arguments), prefixes, Value::U64(started), _, Value::U64(exited), _, Value::U32(pid), Value::I32(code), Value::I32(status)] =
        fields
    else {
        return None;
    };
    let prefixes = match prefixes {
        Value::Bool(ignored) => {
            format!("ignore_errors={}", if *ignored { "yes" } else { "no" })
        }
        Value::Array(_, prefixes) => format!("flags={}", words(prefixes)),
        _ => return None,
    };
    let at = |realtime| match timestamp(realtime, zone) {
        none if none.is_empty() => "n/a".into(),
        time => time,
    };
    let signal = |core| Exit::Signal {
        signal: *status,
        core,
    };
    let (code, status) = match code {
        // As systemctl prints it of a command that has not ended.
        0 => ("(null)", "0/0".into()),
        1 => ("exited", status.to_string()),
        code => (
            signal(*code == 3).code(),
            format!("{status}/{}", signal(false).status()),
        ),
    };
    Some(format!(
        "{{ path={path} ; argv[]={} ; {prefixes} ; start_time=[{}] ; stop_time=[{}] ; \
         pid={pid} ; code={code} ; status={status} }}",
        words(arguments),
        at(*started),
        at(*exited),
    ))
}

/// Whether a number of microseconds is a time since the epoch.
fn is_date(name: &str) -> bool {
    name.ends_with("Timestamp") || matches!(name, "NextElapseUSecRealtime" | "LastTriggerUSec")
}

/// `Fri 2027-01-15 08:00:00 UTC`
fn timestamp(realtime: Usec, zone: &Zone) -> String {
    /// systemd writes no later date than `9999-12-30 23:59:59 UTC`.
    const LAST: Usec = 253_402_214_399 * SEC;
    match realtime {
        0 | INFINITY => String::new(),
        realtime if realtime > LAST => "--- XXXX-XX-XX XX:XX:XX".into(),
        realtime => {
            let instant = (realtime / SEC) as i64;
            let weekday = WEEKDAYS[zone.reading(instant).weekday()];
            format!("{weekday} {}", zone.timestamp(instant))
        }
    }
}

#[test]
fn unexpected_property_shapes_still_have_text() {
    for value in [
        Value::Array("(ss)".into(), vec![Value::Struct(Vec::new())]),
        Value::Array("u".into(), vec![Value::U32(7)]),
        Value::Struct(vec![Value::Bool(true)]),
        Value::I64(-1),
    ] {
        let property = Property {
            name: "Other",
            kind: "",
            value,
        };
        assert!(!property.text(&Zone::utc()).1.is_empty());
    }
}
