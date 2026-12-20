//! Translate D-Bus properties to the unit file syntax used by systemd.
//! Validate the whole call before making any of its files visible.

mod process;
mod resources;

use process::process_setting;
use resources::{format_device_allow, resource, update_device_allow};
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
