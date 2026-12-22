//! Calls about unit files. They read and change directories that can be
//! slow or gone, so a [`FileCall`] holds all it needs to be carried out
//! away from the manager, which passes the answer on.

use std::collections::BTreeMap;

use abi::Errno;
use dbus::Value::{Array, Bool, String as Str, Struct, U64};
use dbus::{Message, Value};

use super::dispatch::{failure, Failure};
use super::error::system;
use super::properties::string;
use super::transient;
use super::Error;
use crate::devices::fnmatch;
use crate::install::{Change, Disk, Done, Flags, Installer, Outcome, PresetMode, Stat};
use crate::load::{Files, Loader};
use crate::manager::Manager;
use crate::name::Name;

/// The bits of the calls that take flags as a number.
const RUNTIME: u64 = 1;
const FORCE: u64 = 2;
const PORTABLE: u64 = 4;

const STATES_MAX: usize = 256;
const PATTERNS_MAX: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Work {
    Enable(Flags, Vec<String>),
    Reenable(Flags, Vec<String>),
    Disable(Flags, Vec<String>),
    Link(Flags, Vec<String>),
    Preset(Flags, PresetMode, Vec<String>),
    PresetAll(Flags, PresetMode),
    Revert(Vec<String>),
    AddDependency {
        flags: Flags,
        names: Vec<String>,
        target: String,
        kind: String,
    },
    Mask(Flags, Vec<String>),
    Unmask(Flags, Vec<String>),
    SetDefault {
        name: String,
        force: bool,
    },
    GetDefault,
    State(String),
    /// The links that disabling a unit would remove.
    Links(Flags, Vec<String>),
    /// Without states or patterns every one matches.
    List {
        states: Vec<String>,
        patterns: Vec<String>,
    },
}

/// One call, checked but not carried out.
#[derive(Clone, Debug)]
pub struct FileCall {
    serial: u32,
    work: Work,
    /// Whether the answer says if the units have an `[Install]` section.
    tells_info: bool,
}

/// The reply to a call, and whether unit files are others than before.
pub struct Answer {
    pub message: Message,
    pub changed: bool,
}

fn names(value: &Value) -> Result<Vec<String>, Failure> {
    let names = transient::strings(value)?;
    Ok(names.into_iter().map(str::to_owned).collect())
}

fn preset_mode(mode: &str) -> Result<PresetMode, Failure> {
    PresetMode::parse(mode).ok_or_else(|| system(Errno::EINVAL))
}

fn flags(bits: u64, allowed: u64) -> Result<Flags, Failure> {
    if bits & !allowed != 0 {
        return Err(system(Errno::EINVAL));
    }
    Ok(Flags {
        runtime: bits & RUNTIME != 0,
        force: bits & FORCE != 0,
        portable: bits & PORTABLE != 0,
        dry_run: false,
    })
}

impl FileCall {
    /// `None` for a method that is not about unit files.
    pub(super) fn parse(
        serial: u32,
        member: &str,
        args: &[Value],
    ) -> Result<Option<Self>, Failure> {
        let plain = |runtime: bool, force: bool| Flags {
            runtime,
            force,
            ..Flags::default()
        };
        let work = match (member, args) {
            ("EnableUnitFiles", [files, Bool(runtime), Bool(force)]) => {
                Work::Enable(plain(*runtime, *force), names(files)?)
            }
            ("EnableUnitFilesWithFlags", [files, U64(bits)]) => {
                Work::Enable(flags(*bits, RUNTIME | FORCE | PORTABLE)?, names(files)?)
            }
            ("ReenableUnitFiles", [files, Bool(runtime), Bool(force)]) => {
                Work::Reenable(plain(*runtime, *force), names(files)?)
            }
            ("LinkUnitFiles", [files, Bool(runtime), Bool(force)]) => {
                Work::Link(plain(*runtime, *force), names(files)?)
            }
            ("PresetUnitFiles", [files, Bool(runtime), Bool(force)]) => {
                Work::Preset(plain(*runtime, *force), PresetMode::Full, names(files)?)
            }
            ("PresetUnitFilesWithMode", [files, Str(mode), Bool(runtime), Bool(force)]) => {
                let mode = preset_mode(mode)?;
                Work::Preset(plain(*runtime, *force), mode, names(files)?)
            }
            ("PresetAllUnitFiles", [Str(mode), Bool(runtime), Bool(force)]) => {
                Work::PresetAll(plain(*runtime, *force), preset_mode(mode)?)
            }
            ("RevertUnitFiles", [files]) => Work::Revert(names(files)?),
            (
                "AddDependencyUnitFiles",
                [files, Str(target), Str(kind), Bool(runtime), Bool(force)],
            ) => Work::AddDependency {
                flags: plain(*runtime, *force),
                names: names(files)?,
                target: target.clone(),
                kind: kind.clone(),
            },
            ("GetUnitFileLinks", [Str(name), Bool(runtime)]) => {
                let flags = Flags {
                    dry_run: true,
                    ..plain(*runtime, false)
                };
                Work::Links(flags, vec![name.clone()])
            }
            ("DisableUnitFiles", [files, Bool(runtime)]) => {
                Work::Disable(plain(*runtime, false), names(files)?)
            }
            (
                "DisableUnitFilesWithFlags" | "DisableUnitFilesWithFlagsAndInstallInfo",
                [files, U64(bits)],
            ) => Work::Disable(flags(*bits, RUNTIME | PORTABLE)?, names(files)?),
            ("MaskUnitFiles", [files, Bool(runtime), Bool(force)]) => {
                Work::Mask(plain(*runtime, *force), names(files)?)
            }
            ("UnmaskUnitFiles", [files, Bool(runtime)]) => {
                Work::Unmask(plain(*runtime, false), names(files)?)
            }
            ("SetDefaultTarget", [Str(name), Bool(force)]) => Work::SetDefault {
                name: name.clone(),
                force: *force,
            },
            ("GetDefaultTarget", []) => Work::GetDefault,
            ("GetUnitFileState", [Str(name)]) => Work::State(name.clone()),
            ("ListUnitFiles", []) => Work::List {
                states: Vec::new(),
                patterns: Vec::new(),
            },
            ("ListUnitFilesByPatterns", [states, patterns]) => {
                let (states, patterns) = (names(states)?, names(patterns)?);
                let too_many = |what| {
                    let text = format!("Too many {what} in a single query.");
                    Err((Error::LimitsExceeded, text))
                };
                if states.len() > STATES_MAX {
                    return too_many("states");
                }
                if patterns.len() > PATTERNS_MAX {
                    return too_many("patterns");
                }
                Work::List { states, patterns }
            }
            _ => return Ok(None),
        };
        let tells_info = matches!(
            work,
            Work::Enable(..) | Work::Reenable(..) | Work::Preset(..)
        ) || member.ends_with("AndInstallInfo");
        Ok(Some(Self {
            serial,
            work,
            tells_info,
        }))
    }

    /// Whether only somebody who may manage unit files can have it done.
    pub fn privileged(&self) -> bool {
        !matches!(
            self.work,
            Work::GetDefault | Work::State(_) | Work::Links(..) | Work::List { .. }
        )
    }

    /// The answer when the call is not carried out.
    pub fn refuse(&self, error: &str, text: &str) -> Message {
        Message::error(self.serial, self.serial, error).body(vec![string(text)])
    }

    fn run<F: Files>(&self, disk: &impl Disk, loader: &mut Loader<F>) -> Answer {
        loader.refresh();
        let (host, search) = (loader.host(), loader.paths());
        let mut installer = Installer::new(disk, host, search);
        let outcome = match &self.work {
            Work::Enable(flags, names) => installer.enable(*flags, names),
            Work::Disable(flags, names) => installer.disable(*flags, names),
            Work::Reenable(flags, names) => installer.reenable(*flags, names),
            Work::Link(flags, names) => installer.link(*flags, names),
            Work::Preset(flags, mode, names) => installer.preset(*flags, *mode, names),
            Work::PresetAll(flags, mode) => installer.preset_all(*flags, *mode),
            Work::Revert(names) => installer.revert(names),
            Work::AddDependency {
                flags,
                names,
                target,
                kind,
            } => match kind.as_str() {
                "Wants" => installer.add_dependency(*flags, names, target, false),
                "Requires" => installer.add_dependency(*flags, names, target, true),
                _ => Err(Errno::EINVAL),
            },
            Work::Links(flags, names) => {
                let links = installer.disable(*flags, names).map(|_| {
                    let links = installer.changes.iter();
                    let links = links.filter(|link| link.what == Ok(Done::Unlink));
                    links.map(|link| string(&link.path)).collect()
                });
                let body = links.map(|links| vec![Array("s".into(), links)]);
                return self.answer(body.map_err(system), false);
            }
            Work::Mask(flags, names) => installer.mask(*flags, names),
            Work::Unmask(flags, names) => installer.unmask(*flags, names),
            Work::SetDefault { name, force } => installer.set_default(*force, name),
            Work::GetDefault => {
                let body = match installer.default_target() {
                    Ok(name) => Ok(vec![string(name.as_str())]),
                    Err(Errno::ERFKILL) => Err((
                        Error::UnitMasked,
                        "Default target unit file is masked.".into(),
                    )),
                    Err(error) => Err(system(error)),
                };
                return self.answer(body, false);
            }
            Work::State(name) => {
                let state = match Name::parse(name) {
                    Some(name) => loader.file_state(&name).ok_or(Errno::ENOENT),
                    None => Err(Errno::EINVAL),
                };
                let body = state.and_then(|state| match state {
                    "bad" => Err(Errno::EINVAL),
                    state => Ok(vec![string(state)]),
                });
                return self.answer(body.map_err(system), false);
            }
            Work::List { states, patterns } => {
                let files = list(disk, loader, states, patterns);
                let body = files.map(|files| vec![Array("(ss)".into(), files)]);
                return self.answer(body.map_err(system), false);
            }
        };
        let changed = installer.changed();
        self.answer(self.changes(outcome, &installer.changes), changed)
    }

    fn answer(&self, body: Result<Vec<Value>, Failure>, changed: bool) -> Answer {
        let message = match body {
            Ok(body) => Message::method_return(self.serial, self.serial).body(body),
            Err(problem) => failure(self.serial, problem),
        };
        Answer { message, changed }
    }

    /// A step that failed is told only when no other step had an effect.
    fn changes(&self, outcome: Outcome, changes: &[Change]) -> Result<Vec<Value>, Failure> {
        let first = changes
            .iter()
            .find_map(|change| Some((change, change.what.err()?)));
        let info = outcome.map_err(|error| match first {
            Some((change, step)) => step_failure(change, step),
            None => system(error),
        })?;
        let done: Vec<_> = changes
            .iter()
            .filter_map(|change| {
                Some(Struct(vec![
                    string(change.what.ok()?.as_str()),
                    string(&change.path),
                    string(change.source.as_deref().unwrap_or_default()),
                ]))
            })
            .collect();
        if let (Some((change, step)), true) = (first, done.is_empty()) {
            return Err(step_failure(change, step));
        }
        let mut body = Vec::new();
        if self.tells_info {
            body.push(Bool(info));
        }
        body.push(Array("(sss)".into(), done));
        Ok(body)
    }
}

/// The path and the state of each unit file, the first of a name.
fn list<F: Files>(
    disk: &impl Disk,
    loader: &Loader<F>,
    states: &[String],
    patterns: &[String],
) -> Result<Vec<Value>, Errno> {
    let mut found = BTreeMap::new();
    for directory in loader.paths() {
        let entries = match disk.list(directory) {
            Err(Errno::ENOENT) => continue,
            entries => entries?,
        };
        for (name, stat) in entries {
            if matches!(stat, Stat::File | Stat::Empty | Stat::Link) {
                found
                    .entry(name)
                    .or_insert_with_key(|name| format!("{directory}/{name}"));
            }
        }
    }
    let matches = |name: &str| {
        let any = |pattern: &String| fnmatch(&pattern.replace('\\', "\\\\"), name);
        patterns.is_empty() || patterns.iter().any(any)
    };
    let mut files = Vec::new();
    for (name, path) in found {
        let Some(unit) = Name::parse(&name).filter(|_| matches(&name)) else {
            continue;
        };
        let state = loader.file_state(&unit).unwrap_or("bad");
        if states.is_empty() || states.iter().any(|wanted| wanted == state) {
            files.push(Struct(vec![string(path), string(state)]));
        }
    }
    Ok(files)
}

impl<F: Files> Manager<F> {
    /// Carries a call out, which can take as long as the disk does. The
    /// manager stays as it is but for what it knows of the directories, so
    /// a copy of it can do this.
    pub fn work(&mut self, call: &FileCall, disk: &impl Disk) -> Answer {
        call.run(disk, &mut self.loader)
    }
}

/// The words systemd has for a step that failed.
fn step_failure(change: &Change, error: Errno) -> Failure {
    let path = &change.path;
    let source = change.source.as_deref();
    match error {
        Errno::EEXIST => {
            let link = source.map(|source| format!(" and is a symlink to {source}"));
            let text = format!("File '{path}' already exists{}", link.unwrap_or_default());
            (Error::UnitExists, text)
        }
        Errno::ERFKILL => (Error::UnitMasked, format!("Unit {path} is masked")),
        Errno::EADDRNOTAVAIL => {
            let text = format!("Unit {path} is transient or generated");
            (Error::UnitGenerated, text)
        }
        Errno::ETXTBSY => {
            let text = format!("File '{path}' is under the systemd unit hierarchy already");
            (Error::UnitBadPath, text)
        }
        Errno::EBADSLT => {
            let text = format!("Invalid specifier in unit {path}");
            (Error::BadUnitSetting, text)
        }
        Errno::EIDRM => {
            let text = format!(
                "Refusing to operate on template unit {} when destination unit {path} is a \
                 non-template unit",
                source.unwrap_or_default()
            );
            (Error::BadUnitSetting, text)
        }
        Errno::EUCLEAN => (Error::BadUnitSetting, format!("Invalid unit name {path}")),
        Errno::ELOOP => {
            let text = format!("Refusing to operate on linked unit file {path}");
            (Error::UnitLinked, text)
        }
        Errno::EXDEV => {
            let text = match source {
                Some(source) => format!("Cannot alias {source} as {path}"),
                None => format!("Invalid unit reference {path}"),
            };
            (Error::BadUnitSetting, text)
        }
        Errno::ENOENT => (Error::NoSuchUnit, format!("Unit {path} does not exist")),
        Errno::ENOLINK => {
            let text = format!("Unit {path} is an unresolvable alias");
            (Error::NoSuchUnit, text)
        }
        Errno::EUNATCH => {
            let text = format!("Cannot resolve specifiers in unit {path}");
            (Error::BadUnitSetting, text)
        }
        _ => {
            let (name, text) = system(error);
            (name, format!("File {path}: {text}"))
        }
    }
}
