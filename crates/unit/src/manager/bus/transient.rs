//! Translate D-Bus properties to the unit file syntax used by systemd.
//! Validate the whole call before making any of its files visible.

use std::collections::HashSet;

use dbus::Value;
use dbus::Value::{Array, Bool, Bytes, String as Str, Struct, Variant, I32, U32, U64};

use super::dispatch::{invalid, Failure};
use super::{Caller, Error, ProcessId};
use crate::config::resources::{
    valid_oom_rule, Controller, DeviceAccess, DeviceRule, DeviceTarget, PressureWatch, Resources,
};
use crate::config::{own_section, Source, Unit};
use crate::load::{Files, PERSISTENT_CONTROL, RUNTIME_CONTROL, TRANSIENT};
use crate::manager::{Pid, Process, StandardStreams};
use crate::name::{normalize_path, Kind, Name};
use crate::value::{precise_span, scale_to_permyriad, signal_name, INFINITY, SEC, SIGRTMAX};
use crate::words;

const HEADER: &str =
    "# This is a transient unit file, created programmatically via the systemd API. Do not edit.\n";
const DROP_IN: &str = "# This is a drop-in unit file extension, created via \"systemctl set-property\"\n# or an equivalent operation. Do not edit.\n";

#[derive(Clone, Debug)]
pub struct Transient {
    pub(in crate::manager) name: Name,
    pub(in crate::manager) file: Source,
    pub(in crate::manager) add_ref: bool,
    pub(in crate::manager) streams: StandardStreams,
    pub(in crate::manager) processes: Vec<Process>,
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub(in crate::manager) name: Name,
    pub(in crate::manager) files: Vec<Source>,
}

fn property(value: &Value) -> Result<(&str, &Value), Failure> {
    let Struct(pair) = value else {
        return Err(invalid());
    };
    let [Str(key), Variant(value)] = pair.as_slice() else {
        return Err(invalid());
    };
    Ok((key, value))
}

fn read_only(key: &str) -> Failure {
    (
        Error::PropertyReadOnly,
        format!("Cannot set property {key}, or unknown property."),
    )
}

fn string(value: &Value) -> Result<&str, Failure> {
    let Str(s) = value else { return Err(invalid()) };
    Ok(s)
}

pub(super) fn strings(value: &Value) -> Result<Vec<&str>, Failure> {
    let Array(sig, values) = value else {
        return Err(invalid());
    };
    if sig != "s" {
        return Err(invalid());
    }
    values.iter().map(string).collect()
}

fn boolean(value: &Value) -> Result<bool, Failure> {
    let Bool(b) = value else {
        return Err(invalid());
    };
    Ok(*b)
}

fn yes_no(value: &Value) -> Result<&'static str, Failure> {
    Ok(if boolean(value)? { "yes" } else { "no" })
}

/// Unquoted settings must neither introduce nor continue a line.
fn plain(s: &str) -> Result<&str, Failure> {
    if s.contains(['\n', '\r', '\0']) || s.ends_with('\\') {
        return Err(invalid());
    }
    Ok(s)
}

fn choice<'a>(value: &'a Value, options: &[&str]) -> Result<&'a str, Failure> {
    let s = string(value)?;
    options.contains(&s).then_some(s).ok_or_else(invalid)
}

fn slice(s: &str) -> bool {
    Name::parse(s).is_some_and(|name| {
        name.kind() == Kind::Slice
            && !s.contains('@')
            && (name.stem() == "-" || name.stem().split('-').all(|part| !part.is_empty()))
    })
}

pub(super) fn processes<F: Files>(
    caller: &Caller<'_, F>,
    key: &str,
    value: &Value,
) -> Result<Vec<Process>, Failure> {
    let Array(sig, values) = value else {
        return Err(invalid());
    };
    if sig != if key == "PIDs" { "u" } else { "h" } {
        return Err(invalid());
    }
    let mut processes = Vec::new();
    let mut seen = HashSet::new();
    for item in values {
        let id = match (key, item) {
            ("PIDs", Value::U32(0)) => ProcessId::Pid(caller.pid),
            ("PIDs", Value::U32(pid)) => {
                ProcessId::Pid(Pid::try_from(*pid).map_err(|_| invalid())?)
            }
            ("PIDFDs", Value::UnixFd(index)) => ProcessId::PidFd(*index),
            _ => return Err(invalid()),
        };
        let process = (caller.resolve)(id)?;
        match process.pid {
            1 => {
                return Err((
                    Error::InvalidArgs,
                    "Process 1 is a manager process, refusing.".into(),
                ))
            }
            ..=0 => {
                return Err((
                    Error::InvalidArgs,
                    "Process identifier is not valid.".into(),
                ))
            }
            pid if seen.insert(pid) => processes.push(process),
            _ => {}
        }
    }
    Ok(processes)
}

impl Transient {
    pub(super) fn parse<F: Files>(
        id: &str,
        properties: &[Value],
        caller: &Caller<'_, F>,
    ) -> Result<Self, Failure> {
        let name = Name::parse(id)
            .filter(|name| !name.is_template())
            .ok_or_else(invalid)?;
        let kind = name.kind();
        match kind {
            Kind::Service | Kind::Scope => {}
            Kind::Slice if slice(id) => {}
            Kind::Slice => return Err(invalid()),
            _ => {
                return Err((
                    Error::InvalidArgs,
                    format!(
                        "Unit type {} does not support transient units.",
                        kind.suffix()
                    ),
                ))
            }
        }
        // Process references belong to the start job, never to a fragment
        // that could be read again after those PIDs have been reused.
        let mut streams = StandardStreams::default();
        let mut members = Vec::new();
        if kind == Kind::Scope {
            for item in properties {
                let (key, value) = property(item)?;
                if matches!(key, "PIDs" | "PIDFDs") {
                    members.extend(processes(caller, key, value)?);
                }
            }
            if members.is_empty() {
                return Err((Error::InvalidArgs, "Scope has no PIDs. Refusing.".into()));
            }
        }
        let private = own_section(kind).ok_or_else(invalid)?;
        let mut add_ref = false;
        let mut exec_reset = HashSet::new();
        let mut devices = Vec::new();
        let mut device_slot: Option<usize> = None;
        let mut lines: Vec<(&'static str, Option<String>)> = Vec::new();
        for item in properties {
            let (key, value) = property(item)?;
            let mut next = "Unit";
            let line = match key {
                "Slice" if kind == Kind::Slice => {
                    return Err((
                        Error::InvalidArgs,
                        "Slice may not be set for slice units.".into(),
                    ))
                }
                "PIDs" | "PIDFDs" if kind == Kind::Scope => continue,
                "StandardInputFileDescriptor"
                | "StandardOutputFileDescriptor"
                | "StandardErrorFileDescriptor"
                    if kind == Kind::Service =>
                {
                    let Value::UnixFd(index) = value else {
                        return Err(invalid());
                    };
                    let target = match key {
                        "StandardInputFileDescriptor" => 0,
                        "StandardOutputFileDescriptor" => 1,
                        _ => 2,
                    };
                    let fd = (caller.stream)(*index, target != 0).ok_or_else(|| {
                        (Error::InvalidArgs, format!("Invalid descriptor for {key}."))
                    })?;
                    streams[target] = Some(fd);
                    continue;
                }
                "AddRef" => {
                    add_ref = boolean(value)?;
                    continue;
                }
                "Description" => format!("{key}={}", plain(string(value)?)?.replace('%', "%%")),
                "DefaultDependencies" => format!("{key}={}", yes_no(value)?),
                "CollectMode" => format!(
                    "{key}={}",
                    choice(value, &["inactive", "inactive-or-failed"])?
                ),
                "Requires" | "Wants" | "After" | "Before" | "RequiresMountsFor" => {
                    let mut dep_lines = Vec::new();
                    for item in strings(value)? {
                        if key == "RequiresMountsFor" {
                            let path = normalize_path(plain(item)?).ok_or_else(invalid)?;
                            dep_lines.push(format!("{key}={path}"));
                        } else {
                            let dep = Name::parse(item).ok_or_else(invalid)?;
                            dep_lines.push(format!("{key}={dep}"));
                        }
                    }
                    if dep_lines.is_empty() {
                        continue;
                    }
                    dep_lines.join("\n")
                }
                "DeviceAllow" => {
                    update_device_allow(value, &mut devices)?;
                    if let Some(prev) = device_slot {
                        lines[prev].1 = None;
                    }
                    device_slot = Some(lines.len());
                    lines.push((private, None));
                    continue;
                }
                _ => {
                    next = private;
                    if let Some(line) = resource(key, value)? {
                        if line.is_empty() {
                            continue;
                        }
                        line
                    } else if matches!(kind, Kind::Service | Kind::Scope) {
                        process_setting(kind, key, value, &mut exec_reset)?
                    } else {
                        return Err(read_only(key));
                    }
                }
            };
            lines.push((next, Some(line)));
        }
        if let Some(slot) = device_slot {
            lines[slot].1 = Some(format_device_allow(&devices)?);
        }
        let mut text = HEADER.to_string();
        let mut section = "";
        for (next, line) in lines {
            let Some(line) = line else {
                continue;
            };
            if next != section {
                if !section.is_empty() {
                    text.push('\n');
                }
                text.push_str(&format!("[{next}]\n"));
                section = next;
            }
            text.push_str(&line);
            if !text.ends_with('\n') {
                text.push('\n');
            }
        }
        let file = Source {
            path: format!("{TRANSIENT}/{name}"),
            text,
        };
        Ok(Self {
            name,
            file,
            add_ref,
            processes: members,
            streams,
        })
    }
}

impl Settings {
    pub(super) fn parse(unit: &Unit, runtime: bool, properties: &[Value]) -> Result<Self, Failure> {
        let name = unit.name.clone();
        // Leave room for ".d" in the directory component.
        if name.is_template()
            || name.as_str().len() + 2 > 255
            || !(matches!(name.kind(), Kind::Service | Kind::Scope) || slice(name.as_str()))
        {
            return Err(invalid());
        }
        let dir = if unit.transient {
            TRANSIENT
        } else if runtime {
            RUNTIME_CONTROL
        } else {
            PERSISTENT_CONTROL
        };
        let section = own_section(name.kind()).ok_or_else(invalid)?;
        let mut files: Vec<Source> = Vec::new();
        let mut devices = unit.resources.devices.allow.clone();
        let mut device_changed = false;
        for item in properties {
            let (key, value) = property(item)?;
            if key == "DeviceAllow" {
                update_device_allow(value, &mut devices)?;
                device_changed = true;
                continue;
            }
            let line = resource(key, value)?.ok_or_else(|| read_only(key))?;
            if line.is_empty() {
                continue;
            }
            // Only the canonical directive, chosen by resource(), can
            // become part of a file name.
            let (label, _) = line.split_once('=').ok_or_else(invalid)?;
            let path = format!("{dir}/{name}.d/50-{label}.conf");
            let text = format!("{DROP_IN}[{section}]\n{line}\n");
            if let Some(existing) = files.iter_mut().find(|file| file.path == path) {
                existing.text = text;
            } else {
                files.push(Source { path, text });
            }
        }
        if device_changed {
            let line = format_device_allow(&devices)?;
            files.push(Source {
                path: format!("{dir}/{name}.d/50-DeviceAllow.conf"),
                text: format!("{DROP_IN}[{section}]\n{line}\n"),
            });
        }
        Ok(Self { name, files })
    }
}

fn process_setting<'a>(
    kind: Kind,
    key: &'a str,
    value: &Value,
    exec_reset: &mut HashSet<&'a str>,
) -> Result<String, Failure> {
    let directive = key.strip_suffix("Ex").unwrap_or(key);
    let setting = match key {
        "Slice" => {
            let name = string(value)?;
            if !slice(name) {
                return Err(invalid());
            }
            name
        }
        "KillMode" => choice(value, &["control-group", "mixed", "process", "none"])?,
        "KillSignal" => {
            let I32(n @ 1..=SIGRTMAX) = value else {
                return Err(invalid());
            };
            return Ok(format!(
                "{key}={}",
                signal_name(*n).trim_start_matches("SIG")
            ));
        }
        "SendSIGHUP" => yes_no(value)?,
        "RuntimeMaxUSec" | "TimeoutStopUSec" if kind == Kind::Scope => {
            let U64(n) = value else { return Err(invalid()) };
            let setting = if key == "RuntimeMaxUSec" {
                "RuntimeMaxSec"
            } else {
                "TimeoutStopSec"
            };
            return Ok(format!("{setting}={}", precise_span(*n)));
        }
        "OOMPolicy" => choice(value, &["continue", "stop", "kill"])?,
        _ if kind == Kind::Scope => return Err(read_only(key)),
        "RemainAfterExit" => yes_no(value)?,
        "Restart" => choice(
            value,
            &[
                "no",
                "always",
                "on-success",
                "on-failure",
                "on-abnormal",
                "on-abort",
                "on-watchdog",
            ],
        )?,
        "RestartUSec" => {
            let U64(delay) = value else {
                return Err(invalid());
            };
            return Ok(format!("RestartSec={}", precise_span(*delay)));
        }
        "Type" => choice(
            value,
            &[
                "simple",
                "exec",
                "forking",
                "oneshot",
                "dbus",
                "notify",
                "notify-reload",
                "idle",
            ],
        )?,
        "BusName" => {
            let name = string(value)?;
            if !dbus::valid_bus_name(name) {
                return Err(invalid());
            }
            name
        }
        "User" | "Group" => {
            let s = plain(string(value)?)?;
            if s.contains(['/', ':']) || s.contains(char::is_whitespace) {
                return Err(invalid());
            }
            return Ok(format!("{key}={}", s.replace('%', "%%")));
        }
        "PAMName" => {
            let s = plain(string(value)?)?;
            return Ok(format!("{key}={}", s.replace('%', "%%")));
        }
        "WorkingDirectory" => {
            let path = plain(string(value)?)?;
            let dir = path.strip_prefix('-').unwrap_or(path);
            if !matches!(dir, "" | "~") && normalize_path(dir).is_none() {
                return Err(invalid());
            }
            return Ok(format!("{key}={}", path.replace('%', "%%")));
        }
        "Environment" => {
            let vars = strings(value)?;
            if vars.iter().any(|s| words::variable(s).is_none()) {
                return Err(invalid());
            }
            return Ok(format!("{key}={}", quoted(&vars, false, true)));
        }
        _ if matches!(
            directive,
            "ExecCondition"
                | "ExecStartPre"
                | "ExecStart"
                | "ExecStartPost"
                | "ExecReload"
                | "ExecStop"
                | "ExecStopPost"
        ) =>
        {
            let Array(sig, entries) = value else {
                return Err(invalid());
            };
            let extended = key != directive;
            if sig != if extended { "(sasas)" } else { "(sasb)" } {
                return Err(invalid());
            }
            let mut text = String::new();
            if exec_reset.insert(directive) || entries.is_empty() {
                text.push_str(&format!("{directive}=\n"));
            }
            for entry in entries {
                text.push_str(&command(directive, entry, extended)?);
            }
            return Ok(text);
        }
        _ => return Err(read_only(key)),
    };
    Ok(format!("{key}={setting}"))
}

// The file parser expands specifiers even in quotes. Commands additionally
// expand dollars unless ':' was requested. Environment uses C escaping.
fn escape(text: &str, dollars: bool, environment: bool) -> String {
    let mut result = String::new();
    for c in text.chars() {
        match c {
            '%' => result.push_str("%%"),
            '$' if dollars => result.push_str("$$"),
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '\'' if environment => result.push_str("\\'"),
            '\x07' => result.push_str("\\a"),
            '\x08' => result.push_str("\\b"),
            '\x0b' => result.push_str("\\v"),
            '\x0c' => result.push_str("\\f"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            c if c.is_ascii_control() || environment && !c.is_ascii() => {
                for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                    result.push_str(&format!("\\{byte:03o}"));
                }
            }
            _ => result.push(c),
        }
    }
    result
}

fn quoted(args: &[&str], dollars: bool, environment: bool) -> String {
    args.iter()
        .map(|s| format!("\"{}\"", escape(s, dollars, environment)))
        .collect::<Vec<_>>()
        .join(" ")
}

fn command(directive: &str, entry: &Value, extended: bool) -> Result<String, Failure> {
    let Struct(fields) = entry else {
        return Err(invalid());
    };
    let [Str(path), argv, options] = fields.as_slice() else {
        return Err(invalid());
    };
    let args = strings(argv)?;
    let flags = if extended {
        strings(options)?
    } else if boolean(options)? {
        vec!["ignore-failure"]
    } else {
        Vec::new()
    };
    let mut prefix = String::new();
    let mut known = 0;
    for (flag, c) in [
        ("ignore-failure", '-'),
        ("no-env-expand", ':'),
        ("privileged", '+'),
        ("no-setuid", '!'),
        ("via-shell", '|'),
    ] {
        if flags.contains(&flag) {
            prefix.push(c);
            known += 1;
        }
    }
    if known != flags.len() {
        return Err(invalid());
    }
    let dollars = !prefix.contains(':');
    let mut args = args.as_slice();
    if prefix.contains('|') {
        if let Some((first, rest)) = args.split_first() {
            if first.starts_with('-') {
                prefix.push('@');
            }
            args = rest;
        }
    } else {
        let Some(first) = args.first() else {
            return Err(invalid());
        };
        if matches!(path.as_str(), "" | "." | "..")
            || path.ends_with('/')
            || (!path.starts_with('/') && path.contains('/'))
            || path.starts_with(['-', '@', ':', '+', '!', '|'])
        {
            return Err(invalid());
        }
        if path != first {
            if path.contains(char::is_whitespace) || path.contains([';', '\'']) {
                return Err(invalid());
            }
            prefix.push_str(&format!("@{} ", escape(path, dollars, false)));
        }
    }
    Ok(format!(
        "{directive}={prefix}{}\n",
        quoted(args, dollars, false)
    ))
}

// None means this isn't a resource property. Some deprecated accounting
// switches are accepted by systemd without writing a setting.
fn resource(key: &str, value: &Value) -> Result<Option<String>, Failure> {
    let line = match key {
        "MemoryPressureWatch" | "CPUPressureWatch" | "IOPressureWatch" => {
            let watch = PressureWatch::parse(string(value)?).ok_or_else(invalid)?;
            format!("{key}={}", watch.as_str())
        }
        "MemoryPressureThresholdUSec" | "CPUPressureThresholdUSec" | "IOPressureThresholdUSec" => {
            let U64(threshold) = value else {
                return Err(invalid());
            };
            let resource = key.trim_end_matches("USec");
            format!("{resource}Sec={}", precise_span(*threshold))
        }
        "Delegate" | "MemoryAccounting" | "TasksAccounting" | "IOAccounting" | "IPAccounting" => {
            format!("{key}={}", yes_no(value)?)
        }
        "DelegateControllers" => {
            let names = strings(value)?;
            if !names
                .iter()
                .all(|name| Controller::ALL.iter().any(|c| c.as_str() == *name))
            {
                return Err(invalid());
            }
            format!("Delegate={}", names.join(" "))
        }
        "DelegateSubgroup" => {
            let name = plain(string(value)?)?;
            if !Resources::valid_subgroup(name) || name.trim() != name {
                return Err(invalid());
            }
            format!("DelegateSubgroup={name}")
        }
        "CPUAccounting" | "BlockIOAccounting" => {
            boolean(value)?;
            String::new()
        }
        "MemoryMax"
        | "MemoryHigh"
        | "MemoryLow"
        | "MemoryMin"
        | "MemorySwapMax"
        | "MemoryZSwapMax"
        | "TasksMax"
        | "StartupMemoryMax"
        | "StartupMemoryHigh"
        | "StartupMemoryLow"
        | "StartupMemorySwapMax"
        | "StartupMemoryZSwapMax" => {
            let U64(n) = value else { return Err(invalid()) };
            match *n {
                0 if matches!(
                    key,
                    "TasksMax"
                        | "MemoryMax"
                        | "MemoryHigh"
                        | "StartupMemoryMax"
                        | "StartupMemoryHigh"
                ) =>
                {
                    return Err(invalid())
                }
                INFINITY => format!("{key}=infinity"),
                n => format!("{key}={n}"),
            }
        }
        "CPUWeight" | "IOWeight" | "StartupCPUWeight" | "StartupIOWeight" => match value {
            U64(INFINITY) => format!("{key}="),
            U64(0) if key.ends_with("CPUWeight") => format!("{key}=idle"),
            U64(n @ 1..=10_000) => format!("{key}={n}"),
            _ => return Err(invalid()),
        },
        "CPUQuotaPerSecUSec" => match value {
            U64(INFINITY) => "CPUQuota=".into(),
            U64(n) if *n > 0 => format!("CPUQuota={}.{:02}%", n / 10000, n % 10000 / 100),
            _ => return Err(invalid()),
        },
        "CPUQuotaPeriodUSec" => match value {
            U64(INFINITY) => "CPUQuotaPeriodSec=".into(),
            U64(n) => format!("CPUQuotaPeriodSec={}", precise_span(*n)),
            _ => return Err(invalid()),
        },
        "AllowedCPUs"
        | "AllowedMemoryNodes"
        | "StartupAllowedCPUs"
        | "StartupAllowedMemoryNodes" => {
            let Bytes(mask) = value else {
                return Err(invalid());
            };
            format!("{key}=\n{key}={}", ranges(mask))
        }
        "DevicePolicy" => format!("{key}={}", choice(value, &["auto", "closed", "strict"])?),
        "ManagedOOMSwap" | "ManagedOOMMemoryPressure" => {
            format!("{key}={}", choice(value, &["auto", "kill"])?)
        }
        "ManagedOOMMemoryPressureLimit" => {
            let U32(v) = value else { return Err(invalid()) };
            let permyriad = scale_to_permyriad(*v);
            format!(
                "ManagedOOMMemoryPressureLimit={}.{:02}%",
                permyriad / 100,
                permyriad % 100
            )
        }
        "ManagedOOMMemoryPressureDurationUSec" => match value {
            U64(INFINITY) => "ManagedOOMMemoryPressureDurationSec=".into(),
            U64(n) if *n >= SEC => {
                format!("ManagedOOMMemoryPressureDurationSec={}", precise_span(*n))
            }
            _ => return Err(invalid()),
        },
        "ManagedOOMPreference" => format!("{key}={}", choice(value, &["none", "avoid", "omit"])?),
        "OOMRules" => {
            let names = strings(value)?;
            let mut deduped = Vec::with_capacity(names.len());
            for name in names {
                if !valid_oom_rule(name) {
                    return Err(invalid());
                }
                if !deduped.contains(&name) {
                    deduped.push(name);
                }
            }
            let joined = deduped
                .into_iter()
                .map(|name| {
                    if name.chars().any(char::is_whitespace) {
                        format!("\"{name}\"")
                    } else {
                        name.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            format!("OOMRules=\nOOMRules={joined}")
        }
        _ => return Ok(None),
    };
    Ok(Some(line))
}

fn ranges(mask: &[u8]) -> String {
    let mut bits = (0..mask.len() * 8)
        .filter(|bit| mask[bit / 8] & (1 << (bit % 8)) != 0)
        .peekable();
    let mut ranges = Vec::new();
    while let Some(start) = bits.next() {
        let mut end = start;
        while bits.next_if_eq(&(end + 1)).is_some() {
            end += 1;
        }
        ranges.push(if start == end {
            start.to_string()
        } else {
            format!("{start}-{end}")
        });
    }
    ranges.join(" ")
}

fn update_device_allow(value: &Value, devices: &mut Vec<DeviceRule>) -> Result<(), Failure> {
    let Array(sig, entries) = value else {
        return Err(invalid());
    };
    if sig != "(ss)" {
        return Err(invalid());
    }
    if entries.is_empty() {
        devices.clear();
    }
    for entry in entries {
        let Struct(fields) = entry else {
            return Err(invalid());
        };
        let [Str(path), Str(rights)] = fields.as_slice() else {
            return Err(invalid());
        };
        let access = DeviceAccess::parse(rights).ok_or_else(invalid)?;
        let path = plain(path)?;
        if path.contains(char::is_whitespace) || path.contains(['%', '\\', '"', '\'']) {
            return Err(invalid());
        }
        let target = if let Some(pattern) = path.strip_prefix("char-") {
            DeviceTarget::Char(pattern.into())
        } else if let Some(pattern) = path.strip_prefix("block-") {
            DeviceTarget::Block(pattern.into())
        } else {
            DeviceTarget::Path(
                normalize_path(path)
                    .filter(|s| {
                        s.starts_with("/dev/") || s.starts_with("/run/systemd/inaccessible/")
                    })
                    .ok_or_else(invalid)?,
            )
        };
        if let Some(rule) = devices.iter_mut().find(|r| r.target == target) {
            rule.access = access;
        } else {
            devices.push(DeviceRule { target, access });
        }
    }
    Ok(())
}

fn format_device_allow(devices: &[DeviceRule]) -> Result<String, Failure> {
    let mut text = String::from("DeviceAllow=\n");
    for rule in devices.iter().rev() {
        let path = match &rule.target {
            DeviceTarget::Char(pattern) => format!("char-{pattern}"),
            DeviceTarget::Block(pattern) => format!("block-{pattern}"),
            DeviceTarget::Path(path) => path.clone(),
        };
        text.push_str(&format!("DeviceAllow={} ", plain(&path)?));
        for (bit, c) in [
            (DeviceAccess::READ, 'r'),
            (DeviceAccess::WRITE, 'w'),
            (DeviceAccess::MKNOD, 'm'),
        ] {
            if rule.access.bits() & bit != 0 {
                text.push(c);
            }
        }
        text.push('\n');
    }
    Ok(text)
}
