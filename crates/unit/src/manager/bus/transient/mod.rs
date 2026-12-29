//! Translate D-Bus properties to the unit file syntax used by systemd.
//! Validate the whole call before making any of its files visible.

mod credentials;
mod exec;
mod kinds;
mod process;
mod resources;
mod sandbox;
mod unit;

use process::process_setting;
use resources::{format_device_allow, resource, update_device_allow, Lists};
use std::collections::HashSet;

use dbus::Value;
use dbus::Value::{Array, Bool, Bytes, String as Str, Struct, Variant, I32, U16, U32, U64};

use super::dispatch::{invalid, Failure};
use super::{Caller, Error, ProcessId};
use crate::config::resources::{
    valid_oom_rule, Controller, DeviceAccess, DeviceRule, DeviceTarget, PressureWatch,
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
    pub(in crate::manager) controller: Option<String>,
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
        host: &crate::specifier::Host,
        caller: &Caller<'_, F>,
    ) -> Result<Self, Failure> {
        let name = Name::parse(id)
            .filter(|name| !name.is_template())
            .ok_or_else(invalid)?;
        let kind = name.kind();
        match kind {
            Kind::Service | Kind::Scope | Kind::Socket | Kind::Mount | Kind::Path | Kind::Timer => {
            }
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
        let cgroup = matches!(
            kind,
            Kind::Service | Kind::Scope | Kind::Socket | Kind::Slice
        );
        let private = own_section(kind).ok_or_else(invalid)?;
        let mut add_ref = false;
        let mut controller = None;
        let mut exec_reset = HashSet::new();
        let mut context = exec::Context::default();
        let mut credential_slots: [Vec<usize>; 2] = Default::default();
        let mut lists = Lists::default();
        let mut list_slots = std::collections::BTreeMap::new();
        let mut devices = Vec::new();
        let mut device_slot: Option<usize> = None;
        let mut lines: Vec<(&'static str, Option<String>)> = Vec::new();
        for item in properties {
            let (key, value) = property(item)?;
            let line = match key {
                "Slice" if kind == Kind::Slice => {
                    return Err((
                        Error::InvalidArgs,
                        "Slice may not be set for slice units.".into(),
                    ))
                }
                "PIDs" | "PIDFDs" if kind == Kind::Scope => continue,
                "Controller" if kind == Kind::Scope => {
                    let name = string(value)?;
                    if !name.is_empty() && !dbus::valid_bus_name(name) {
                        return Err(bad(format!("Controller '{name}' is not a valid bus name.")));
                    }
                    controller = Some(name.to_string()).filter(|name| !name.is_empty());
                    continue;
                }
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
                "LoadCredential" | "SetCredential"
                    if matches!(kind, Kind::Service | Kind::Socket | Kind::Mount) =>
                {
                    let line = credentials::setting(key, value)?;
                    let index = usize::from(key == "SetCredential");
                    // The file reader clears both lists for an empty assignment.
                    // Drop just this list's previous lines on a mixed reset.
                    if matches!(value, Array(_, items) if items.is_empty()) {
                        for slot in credential_slots[index].drain(..) {
                            lines[slot].1 = None;
                        }
                        if !credential_slots[1 - index].is_empty() {
                            continue;
                        }
                    }
                    credential_slots[index].push(lines.len());
                    lines.push((private, Some(line)));
                    continue;
                }
                _ if cgroup && Lists::has(key) => {
                    lists.update(key, value)?;
                    list_slots.insert(key, lines.len());
                    lines.push((private, None));
                    continue;
                }
                "DeviceAllow" if cgroup => {
                    update_device_allow(value, &mut devices)?;
                    if let Some(prev) = device_slot {
                        lines[prev].1 = None;
                    }
                    device_slot = Some(lines.len());
                    lines.push((private, None));
                    continue;
                }
                _ => {
                    if let Some(line) = unit::setting(key, value)? {
                        if !line.is_empty() {
                            lines.push(("Unit", Some(line)));
                        }
                        continue;
                    }
                    if let Some(line) = kinds::setting(kind, key, value, &host.zones)? {
                        line
                    } else if matches!(kind, Kind::Timer | Kind::Path) {
                        if key == "ExecStart" {
                            return Err(invalid());
                        }
                        return Err(read_only(key));
                    } else if let Some(line) = resource(kind, key, value)? {
                        if line.is_empty() {
                            continue;
                        }
                        line
                    } else if matches!(
                        kind,
                        Kind::Service | Kind::Scope | Kind::Socket | Kind::Mount
                    ) {
                        process_setting(kind, key, value, &mut exec_reset, &mut context)?
                    } else {
                        return Err(read_only(key));
                    }
                }
            };
            if !line.is_empty() {
                lines.push((private, Some(line)));
            }
        }
        for (key, slot) in list_slots {
            lines[slot].1 = Some(lists.text(key));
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
        // Unit files normally skip malformed assignments. A bus setter must
        // report them before any fragment or auxiliary unit becomes visible.
        for notice in Unit::parse(name.clone(), Some(&file), &[], host).notices {
            match notice.kind {
                crate::config::NoticeKind::NotApplied => continue,
                crate::config::NoticeKind::Unknown
                    if notice.key.starts_with("Condition") || notice.key.starts_with("Assert") =>
                {
                    return Err(bad(format!("Invalid condition type: {}", notice.key)))
                }
                _ => return Err(invalid()),
            }
        }
        Ok(Self {
            name,
            file,
            add_ref,
            controller,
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
            || !(matches!(name.kind(), Kind::Service | Kind::Scope | Kind::Socket)
                || slice(name.as_str()))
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
        let mut lists = Lists::of(&unit.resources);
        let mut lists_changed = std::collections::BTreeSet::new();
        for item in properties {
            let (key, value) = property(item)?;
            if Lists::has(key) {
                lists.update(key, value)?;
                lists_changed.insert(key);
                continue;
            }
            if key == "DeviceAllow" {
                update_device_allow(value, &mut devices)?;
                device_changed = true;
                continue;
            }
            let line = resource(name.kind(), key, value)?.ok_or_else(|| read_only(key))?;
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
        for key in lists_changed {
            let line = lists.text(key);
            files.push(Source {
                path: format!("{dir}/{name}.d/50-{key}.conf"),
                text: format!("{DROP_IN}[{section}]\n{line}\n"),
            });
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

fn bad(text: impl Into<String>) -> Failure {
    (Error::InvalidArgs, text.into())
}

fn array<'a>(value: &'a Value, expected: &str) -> Result<&'a [Value], Failure> {
    match value {
        Array(sig, values) if sig == expected => Ok(values),
        _ => Err(invalid()),
    }
}

fn fields(value: &Value) -> Result<&[Value], Failure> {
    match value {
        Struct(items) => Ok(items),
        _ => Err(invalid()),
    }
}

fn pairs(value: &Value) -> Result<Vec<(&str, &str)>, Failure> {
    array(value, "(ss)")?
        .iter()
        .map(|item| match fields(item)? {
            [Str(a), Str(b)] => Ok((a.as_str(), b.as_str())),
            _ => Err(invalid()),
        })
        .collect()
}

fn lines_or_reset(key: &str, lines: Vec<String>) -> String {
    if lines.is_empty() {
        format!("{key}=")
    } else {
        lines.join("\n")
    }
}

fn literal(text: &str) -> Result<String, Failure> {
    Ok(plain(text)?.replace('%', "%%"))
}

fn absolute(path: &str) -> Result<String, Failure> {
    if !path.starts_with('/') {
        return Err(bad(format!("Path {path} is not absolute")));
    }
    if path.contains("//")
        || normalize_path(path).is_none()
        || path.split('/').any(|part| part == ".")
        || path.len() >= 4096
        || path.split('/').any(|p| p.len() > 255)
    {
        return Err(bad(format!("Path {path} is not normalized")));
    }
    literal(path)
}

fn path_setting(key: &str, value: &Value) -> Result<String, Failure> {
    let s = string(value)?;
    if !s.is_empty() && !s.starts_with('/') {
        return Err(bad(format!("Invalid {key} setting: {s}")));
    }
    Ok(format!("{key}={}", literal(s)?))
}

fn unsigned(key: &str, value: &Value) -> Result<String, Failure> {
    let U32(n) = value else { return Err(invalid()) };
    Ok(format!("{key}={n}"))
}

fn mode(key: &str, value: &Value) -> Result<String, Failure> {
    let U32(n @ 0..=0o7777) = value else {
        return Err(invalid());
    };
    Ok(format!("{key}={n:04o}"))
}

fn duration(key: &str, value: &Value) -> Result<String, Failure> {
    let U64(n) = value else { return Err(invalid()) };
    Ok(format!(
        "{}Sec={}",
        key.trim_end_matches("USec"),
        precise_span(*n)
    ))
}

fn option<'a>(key: &str, value: &'a Value, options: &[&str]) -> Result<&'a str, Failure> {
    let s = string(value)?;
    options
        .contains(&s)
        .then_some(s)
        .ok_or_else(|| bad(format!("Invalid {key} setting: {s}")))
}
