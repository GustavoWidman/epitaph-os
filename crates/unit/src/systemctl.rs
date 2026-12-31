//! What `systemctl` is asked and what it answers. The program sends its
//! arguments to the manager, which plans the jobs they ask for or answers
//! from what it knows.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt::Write as _;

use dbus::Value;

use crate::bus::{Inputs, Property, Wanted};
use crate::config::resources::Resources;
use crate::config::{EmergencyAction, JobMode, Load};
use crate::journal::{matches, Filter, Identity, Journal, Output, Style};
use crate::load::Files;
use crate::manager::{Active, JobResult, Manager, Pid, Request, UnitId, UnitInfo};
use crate::name::{Kind, Name};
use crate::value::{boolean, format_size, format_span, Exit, Usec, INFINITY, MSEC, SEC};

/// What a tool prints and the status it ends with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub out: String,
    pub err: String,
    pub status: i32,
}

impl Reply {
    pub fn refused(problem: impl Into<String>) -> Reply {
        Reply {
            out: String::new(),
            err: problem.into() + "\n",
            status: 1,
        }
    }
}

/// What a command line asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    Jobs {
        request: Request,
        units: Vec<Name>,
        mode: JobMode,
        /// Answer when the jobs have ended, rather than at once.
        wait: bool,
        quiet: bool,
    },
    ResetFailed(Vec<Name>),
    DaemonReload,
    Environment {
        unset: bool,
        items: Vec<String>,
    },
    /// Ends the system without stopping its units.
    System(EmergencyAction),
    Query(Query),
    /// A request whose words have patterns among them.
    Matching(Matching),
}

/// A request and the patterns whose units it is for too, besides those it
/// names. Only the manager knows which units there are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matching {
    call: Box<Call>,
    patterns: Vec<String>,
    options: Options,
}

impl Matching {
    /// The request for the units there are. A pattern stands for the loaded
    /// units that `list-units` would show with the same options, so without
    /// `--all` for none that rests. `None` leaves nothing to ask for.
    pub fn expand<F: Files>(self, manager: &Manager<F>) -> Option<Call> {
        let mut call = *self.call;
        let (Call::Jobs { units, .. } | Call::ResetFailed(units)) = &mut call else {
            return Some(call);
        };
        for unit in self.options.listed(manager, &self.patterns) {
            if !units.contains(&unit.name) {
                units.push(unit.name);
            }
        }
        (!units.is_empty()).then_some(call)
    }
}

/// Whether a word of a command line is a pattern.
fn is_pattern(word: &str) -> bool {
    word.contains(['*', '?', '['])
}

impl Call {
    /// Whether only root may ask for it.
    pub fn changes_state(&self) -> bool {
        !matches!(self, Call::Query(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    kind: QueryKind,
    patterns: Vec<String>,
    options: Options,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueryKind {
    Status,
    Show,
    Cat,
    ListUnits,
    ListJobs,
    ListDependencies,
    IsActive,
    IsFailed,
    IsSystemRunning,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Options {
    all: bool,
    quiet: bool,
    no_block: bool,
    /// What `--legend=` says. Without it `--quiet` leaves the legend out.
    legend: Option<bool>,
    plain: bool,
    reverse: bool,
    value: bool,
    force: u32,
    lines: Option<usize>,
    mode: Option<JobMode>,
    properties: Vec<String>,
    states: Vec<String>,
    types: Vec<String>,
}

impl Options {
    /// The loaded units that `list-units` shows: those of the types and in
    /// the states asked for, and with `patterns` those that one of them
    /// matches.
    fn listed<F: Files>(&self, manager: &Manager<F>, patterns: &[String]) -> Vec<UnitInfo> {
        let with_jobs: HashSet<Name> = manager.jobs().into_iter().map(|job| job.unit).collect();
        let mut units = manager.list();
        units.retain(|unit| {
            let states = [unit.load, unit.active.as_str(), unit.sub];
            let shown = match self.states.is_empty() {
                true => {
                    self.all || unit.active != Active::Inactive || with_jobs.contains(&unit.name)
                }
                false => self
                    .states
                    .iter()
                    .any(|want| states.contains(&want.as_str())),
            };
            let kind = unit.name.kind().suffix();
            let mut globs = patterns.iter();
            shown
                && (self.types.is_empty() || self.types.iter().any(|want| want == kind))
                && (patterns.is_empty() || globs.any(|glob| matches(glob, unit.name.as_str())))
        });
        units
    }

    /// Takes the unit types of `--type=`, and the load states that systemd
    /// lets it name as well.
    fn types_of(&mut self, list: &str) -> Result<(), String> {
        const LOAD_STATES: [&str; 7] = [
            "stub",
            "loaded",
            "not-found",
            "bad-setting",
            "error",
            "merged",
            "masked",
        ];
        if list.is_empty() {
            self.types.clear();
        }
        for name in list.split(',').filter(|name| !name.is_empty()) {
            if Kind::ALL.iter().any(|kind| kind.suffix() == name) {
                self.types.push(name.to_string());
            } else if LOAD_STATES.contains(&name) {
                self.states.push(name.to_string());
            } else if name == "help" {
                // systemd's client has the list to print.
                return Err(format!("{UNKNOWN_OPTION} '--type=help'"));
            } else {
                return Err(format!(
                    "Unknown unit type or load state '{name}'.\n\
                     Use -t help to see a list of allowed values."
                ));
            }
        }
        Ok(())
    }

    /// Whether a list has its column headers and the count below.
    fn legend(&self) -> bool {
        self.legend.unwrap_or(!self.quiet)
    }
}

/// What the cgroup of a unit counted, where the kernel counts it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub cpu: Option<Usec>,
    /// The CPUs and the memory nodes it has, in order, if the kernel says.
    pub cpus: Vec<u32>,
    pub nodes: Vec<u32>,
    pub memory: Option<u64>,
    pub memory_peak: Option<u64>,
    pub tasks: Option<u64>,
    pub swap: Option<u64>,
    pub swap_peak: Option<u64>,
    pub disks: Option<DiskUse>,
    /// How much more the unit may take before it meets a limit of its own or
    /// of a slice above it.
    pub available: Option<u64>,
    /// The processes the kernel ended for lack of memory.
    pub oom_kills: Option<u64>,
    /// How often `systemd-oomd` ended the processes.
    pub managed_oom_kills: Option<u64>,
}

/// What a unit read from disks and wrote to them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskUse {
    pub read_bytes: u64,
    pub reads: u64,
    pub written_bytes: u64,
    pub writes: u64,
}

impl DiskUse {
    /// The sums of an `io.stat`, which has a line for each disk.
    pub fn of(stat: &str) -> DiskUse {
        let sum = |name: &str| {
            let words = stat.split_ascii_whitespace();
            let values = words.filter_map(|word| word.strip_prefix(name)?.strip_prefix('='));
            values.filter_map(|value| value.parse::<u64>().ok()).sum()
        };
        DiskUse {
            read_bytes: sum("rbytes"),
            reads: sum("rios"),
            written_bytes: sum("wbytes"),
            writes: sum("wios"),
        }
    }
}

/// The scope that systemd puts itself in.
const INIT: &str = "init.scope";

/// What the manager's machine knows that its units do not say.
pub trait System {
    fn usage(&self, unit: &Name) -> Usage;
    /// The processes of a unit with their command lines, in order.
    fn processes(&self, unit: &Name) -> Vec<(Pid, String)>;
    /// The name of the program a process runs.
    fn program(&self, pid: Pid) -> Option<String>;
    /// How many descriptors are held for a unit.
    fn stored(&self, unit: &Name) -> usize;
    /// The user and the group its processes run as.
    fn owner(&self, unit: &Name) -> [Option<u32>; 2];
    fn journal(&self) -> Option<&Journal>;
    fn identity(&self) -> &Identity;
    /// The unit whose control group a process is in.
    fn unit_of(&self, pid: Pid) -> Option<Name> {
        let _ = pid;
        None
    }
}

/// The local socket only reaches PID 1. Leave calls to another manager
/// to systemd's client, including options the local parser need not know.
pub fn other_manager(arguments: &[String]) -> bool {
    let mut rest = arguments.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--" => break,
            "--user" | "--machine" => return true,
            "--property" | "--type" | "--state" | "--lines" | "--job-mode" | "--legend" => {
                rest.next();
            }
            _ if arg.starts_with("--machine=") => return true,
            _ if arg.starts_with('-') && !arg.starts_with("--") => {
                // In -qMbox, M names a machine. In -pMainPID it is data.
                let mut flags = arg[1..].chars();
                while let Some(flag) = flags.next() {
                    if flag == 'M' {
                        return true;
                    }
                    if "CHtpPsno".contains(flag) {
                        if flags.as_str().is_empty() {
                            rest.next();
                        }
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

const UNKNOWN_VERB: &str = "Unknown command verb";
const UNKNOWN_OPTION: &str = "unrecognized option";

/// Whether the command line has a verb or an option the manager does not
/// answer itself. systemd's `systemctl` does, on the unit files or over the
/// manager's D-Bus socket.
pub fn lacks(arguments: &[String]) -> bool {
    parse(arguments, true).is_err_and(|problem| {
        problem.starts_with(UNKNOWN_VERB) || problem.starts_with(UNKNOWN_OPTION)
    })
}

/// The words that are neither options nor their values, the verb first.
fn words(arguments: &[String]) -> impl Iterator<Item = &str> {
    const VALUED: [&str; 17] = [
        "--kill-value",
        "--kill-subgroup",
        "--type",
        "--state",
        "--property",
        "--output",
        "--lines",
        "--signal",
        "--kill-whom",
        "--job-mode",
        "--legend",
        "--root",
        "--image",
        "--preset-mode",
        "--what",
        "--message",
        "--drop-in",
    ];
    let mut rest = arguments.iter().map(String::as_str);
    std::iter::from_fn(move || loop {
        let argument = rest.next()?;
        if !argument.starts_with('-') {
            return Some(argument);
        }
        let takes_next = match argument.strip_prefix("--") {
            Some(_) => VALUED.contains(&argument),
            // The last of `-qt` takes what follows, `-tservice` has it.
            None => argument[1..]
                .find(['t', 'p', 'P', 'o', 'n', 's'])
                .is_some_and(|at| at + 2 == argument.len()),
        };
        if takes_next {
            rest.next();
        }
    })
}

/// What a command line asks for that systemd has and this manager does not.
/// Its client would only report that the manager lacks a D-Bus method.
fn absent(arguments: &[String]) -> Option<&'static str> {
    let given = |option: &str| {
        let mut options = arguments.iter().take_while(|argument| *argument != "--");
        options.any(|argument| argument.split('=').next() == Some(option))
    };
    Some(match words(arguments).next()? {
        "bind" | "mount-image" => "mounts into a running unit",
        "log-target" => "log target to read or set",
        "service-watchdogs" => "switch for the watchdogs of services",
        "enqueue-marked" => "units marked for a restart",
        "kill" if given("--kill-subgroup") => "way to signal a part of a unit",
        _ => return None,
    })
}

/// Whether systemd's `systemctl` has the manager read the unit files again
/// once it has done this. Working on the files itself it leaves that out.
pub fn reloads(arguments: &[String]) -> bool {
    let elsewhere = |argument: &String| {
        argument == "--global" || argument.starts_with("--root") || argument.starts_with("--image")
    };
    let kept = |argument: &String| argument == "--no-reload" || elsewhere(argument);
    !arguments.iter().any(kept)
        && matches!(
            words(arguments).next(),
            Some(
                "enable"
                    | "disable"
                    | "reenable"
                    | "preset"
                    | "preset-all"
                    | "mask"
                    | "unmask"
                    | "link"
                    | "revert"
                    | "add-wants"
                    | "add-requires"
                    | "set-default"
                    | "edit"
            )
        )
}

/// `enable --now` and its like: the command line without `--now` for
/// systemd's client, which changes the unit files, and then what to ask the
/// manager. There is no systemd for the client to ask.
pub fn now(arguments: &[String]) -> Option<(Vec<String>, Vec<String>)> {
    let elsewhere = |argument: &String| {
        argument == "--global" || argument.starts_with("--root") || argument.starts_with("--image")
    };
    if !arguments.iter().any(|argument| argument == "--now") || arguments.iter().any(elsewhere) {
        return None;
    }
    let files: Vec<String> = arguments
        .iter()
        .filter(|argument| *argument != "--now")
        .cloned()
        .collect();
    let mut words = words(&files);
    let verb = match words.next()? {
        "enable" | "reenable" => "start",
        "disable" | "mask" => "stop",
        _ => return None,
    };
    // A unit may be named by the file it is linked from, and a template has
    // nothing to start.
    let units = words
        .map(|unit| unit.rsplit('/').next().unwrap_or(unit))
        .filter(|unit| !unit.contains("@."));
    let flags = files
        .iter()
        .filter(|argument| matches!(argument.as_str(), "--no-block" | "-q" | "--quiet"));
    let job: Vec<String> = [verb]
        .into_iter()
        .chain(units)
        .map(str::to_string)
        .chain(flags.cloned())
        .collect();
    Some((files, job))
}

/// What `halt`, `poweroff` and `reboot` are asked, whose options are their
/// own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Compat {
    /// `halt`, `poweroff` or `reboot`.
    pub verb: &'static str,
    /// Without the manager, as `systemctl` does it when forced twice.
    pub force: bool,
    pub no_sync: bool,
    /// Only to write a record of it, of which there is none here.
    pub wtmp_only: bool,
    /// The word for the kernel that `reboot` may be given.
    pub parameter: Option<String>,
}

/// Reads the arguments of the tool of that name, as systemd reads them.
pub fn compat(name: &str, arguments: &[String]) -> Result<Compat, String> {
    let mut asked = Compat {
        verb: match name {
            "halt" => "halt",
            "poweroff" => "poweroff",
            _ => "reboot",
        },
        ..Compat::default()
    };
    let mut words = Vec::new();
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        let flags: Vec<String> = match argument.as_str() {
            "--" => {
                words.extend(rest.by_ref().cloned());
                continue;
            }
            long if long.starts_with("--") => vec![long.to_string()],
            short if short.len() > 1 && short.starts_with('-') => {
                short.chars().skip(1).map(|c| format!("-{c}")).collect()
            }
            word => {
                words.push(word.to_string());
                continue;
            }
        };
        for flag in flags {
            match flag.as_str() {
                "--halt" => asked.verb = "halt",
                "--reboot" => asked.verb = "reboot",
                "-p" | "--poweroff" => {
                    if asked.verb != "reboot" {
                        asked.verb = "poweroff";
                    }
                }
                "-f" | "--force" => asked.force = true,
                "-n" | "--no-sync" => asked.no_sync = true,
                "-w" | "--wtmp-only" => asked.wtmp_only = true,
                // There is no record to leave out and nobody to tell.
                "-d" | "--no-wtmp" | "--no-wall" | "-i" | "-h" => {}
                _ => return Err(format!("{UNKNOWN_OPTION} '{flag}'")),
            }
        }
    }
    if asked.verb == "reboot" && words.len() <= 1 {
        asked.parameter = words.pop();
    } else if !words.is_empty() {
        return Err("Too many arguments.".to_string());
    }
    Ok(asked)
}

/// What `--force` given twice asks for: the end of the system by the tool's
/// own system call, without the manager, which may be what does not answer.
pub fn immediate(arguments: &[String]) -> Option<EmergencyAction> {
    if other_manager(arguments) {
        return None;
    }
    let (options, words) = options(arguments).ok()?;
    match words.as_slice() {
        [verb] if options.force >= 2 => match verb.as_str() {
            "poweroff" => Some(EmergencyAction::PoweroffForce),
            "reboot" => Some(EmergencyAction::RebootForce),
            "halt" => Some(EmergencyAction::HaltForce),
            "kexec" => Some(EmergencyAction::KexecForce),
            _ => None,
        },
        _ => None,
    }
}

/// Whether the call starts the loaded kernel, which there must be then.
pub fn needs_kernel(arguments: &[String]) -> bool {
    !other_manager(arguments) && options(arguments).is_ok_and(|(_, words)| words == ["kexec"])
}

/// Reads the arguments of `systemctl`, without its own name. While a kernel is
/// loaded, `reboot` starts that one, as with systemd, unless it is forced.
pub fn parse(arguments: &[String], kernel_is_loaded: bool) -> Result<Call, String> {
    if let Some(what) = absent(arguments) {
        return Err(format!("This manager has no {what}."));
    }
    let (options, words) = options(arguments)?;
    let mut words = words.into_iter();
    let verb = words.next();
    let verb = verb.as_deref().unwrap_or("list-units");
    let patterns: Vec<String> = words.collect();
    let (globs, written): (Vec<String>, Vec<String>) =
        patterns.iter().cloned().partition(|word| is_pattern(word));
    let names = || -> Result<Vec<Name>, String> {
        match patterns.as_slice() {
            [] => Err("Too few arguments.".to_string()),
            _ => written.iter().map(|text| unit_name(text)).collect(),
        }
    };
    let jobs = |request, units, mode| Call::Jobs {
        request,
        units,
        mode: options.mode.unwrap_or(mode),
        wait: !options.no_block,
        quiet: options.quiet,
    };
    let target = |name: &str, mode| jobs(Request::Start, vec![Name::new(name)], mode);
    // The system is on its way down before the jobs end.
    let down = |name: &str, action| match options.force {
        0 => Call::Jobs {
            request: Request::Start,
            units: vec![Name::new(name)],
            mode: JobMode::ReplaceIrreversibly,
            wait: false,
            quiet: options.quiet,
        },
        _ => Call::System(action),
    };
    let query = |kind| {
        Call::Query(Query {
            kind,
            patterns: patterns.clone(),
            options: options.clone(),
        })
    };
    // An argument to these is a mistake, and the one who makes it does not
    // expect the machine to go down.
    let takes_nothing = [
        "default",
        "rescue",
        "emergency",
        "poweroff",
        "reboot",
        "halt",
        "kexec",
        "daemon-reload",
        "daemon-reexec",
        "is-system-running",
    ];
    if takes_nothing.contains(&verb) && !patterns.is_empty() {
        return Err("Too many arguments.".to_string());
    }
    let call = match verb {
        "start" => jobs(Request::Start, names()?, JobMode::Replace),
        "stop" => jobs(Request::Stop, names()?, JobMode::Replace),
        "restart" => jobs(Request::Restart, names()?, JobMode::Replace),
        "reload" => jobs(Request::Reload, names()?, JobMode::Replace),
        "try-restart" | "condrestart" => jobs(Request::TryRestart, names()?, JobMode::Replace),
        "reload-or-restart" => jobs(Request::ReloadOrRestart, names()?, JobMode::Replace),
        "try-reload-or-restart" | "reload-or-try-restart" | "force-reload" | "condreload" => {
            jobs(Request::ReloadOrTryRestart, names()?, JobMode::Replace)
        }
        "isolate" => jobs(Request::Start, names()?, JobMode::Isolate),
        "default" => target("default.target", JobMode::Isolate),
        "rescue" => target("rescue.target", JobMode::Isolate),
        "emergency" => target("emergency.target", JobMode::Isolate),
        "poweroff" => down("poweroff.target", EmergencyAction::PoweroffForce),
        "reboot" if kernel_is_loaded && options.force == 0 => {
            down("kexec.target", EmergencyAction::KexecForce)
        }
        "reboot" => down("reboot.target", EmergencyAction::RebootForce),
        "kexec" if !kernel_is_loaded && options.force == 0 => {
            return Err("No kexec kernel loaded.".into());
        }
        "kexec" => down("kexec.target", EmergencyAction::KexecForce),
        "halt" => down("halt.target", EmergencyAction::HaltForce),
        "daemon-reload" | "daemon-reexec" => Call::DaemonReload,
        "set-environment" | "unset-environment" => {
            if patterns.is_empty() {
                return Err("Too few arguments.".into());
            }
            Call::Environment {
                unset: verb == "unset-environment",
                items: patterns,
            }
        }
        "reset-failed" if patterns.is_empty() => Call::ResetFailed(Vec::new()),
        "reset-failed" => Call::ResetFailed(names()?),
        "status" => query(QueryKind::Status),
        "show" => query(QueryKind::Show),
        "cat" => query(QueryKind::Cat),
        "list-units" => query(QueryKind::ListUnits),
        "list-jobs" => query(QueryKind::ListJobs),
        "list-dependencies" => query(QueryKind::ListDependencies),
        "is-active" => query(QueryKind::IsActive),
        "is-failed" => query(QueryKind::IsFailed),
        "is-system-running" => query(QueryKind::IsSystemRunning),
        _ => return Err(format!("{UNKNOWN_VERB} '{verb}'.")),
    };
    Ok(match call {
        call @ (Call::Jobs { .. } | Call::ResetFailed(_)) if !globs.is_empty() => {
            Call::Matching(Matching {
                call: Box::new(call),
                patterns: globs,
                options,
            })
        }
        call => call,
    })
}

/// Takes the options out of `arguments`, wherever they are.
fn options(arguments: &[String]) -> Result<(Options, Vec<String>), String> {
    let mut options = Options::default();
    let mut words = Vec::new();
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        if argument == "--" {
            words.extend(rest.cloned());
            break;
        }
        if !argument.starts_with('-') || argument == "-" {
            words.push(argument.clone());
            continue;
        }
        // Each option of `-aql` on its own; the rest of `-pId` is a value.
        let mut flags: Vec<(String, Option<String>)> = Vec::new();
        match argument.strip_prefix("--") {
            Some(long) => flags.push(match long.split_once('=') {
                Some((name, value)) => (format!("--{name}"), Some(value.to_string())),
                None => (argument.clone(), None),
            }),
            None => {
                for (at, flag) in argument.char_indices().skip(1) {
                    let after = &argument[at + flag.len_utf8()..];
                    if "ptnH".contains(flag) && !after.is_empty() {
                        flags.push((format!("-{flag}"), Some(after.to_string())));
                        break;
                    }
                    flags.push((format!("-{flag}"), None));
                }
            }
        }
        for (flag, value) in flags {
            let mut value = || {
                value
                    .clone()
                    .or_else(|| rest.next().cloned())
                    .ok_or_else(|| format!("{flag} needs a value"))
            };
            let list = |text: String| text.split(',').map(str::to_string).collect::<Vec<_>>();
            match flag.as_str() {
                "-a" | "--all" => options.all = true,
                "-q" | "--quiet" => options.quiet = true,
                "-f" | "--force" => options.force += 1,
                "--no-block" => options.no_block = true,
                "--no-legend" => options.legend = Some(false),
                "--legend" => {
                    let text = value()?;
                    let legend = boolean(&text)
                        .ok_or_else(|| format!("Failed to parse --legend= argument: {text}"))?;
                    options.legend = Some(legend);
                }
                "--plain" => options.plain = true,
                "--reverse" => options.reverse = true,
                "--value" => options.value = true,
                "--failed" => options.states.push("failed".to_string()),
                "--fail" => options.mode = Some(JobMode::Fail),
                "-p" | "--property" => options.properties.extend(list(value()?)),
                "-P" => {
                    options.properties.extend(list(value()?));
                    options.value = true;
                }
                "--state" => options.states.extend(list(value()?)),
                "-t" | "--type" => options.types_of(&value()?)?,
                "-n" | "--lines" => {
                    let lines = value()?;
                    let lines = lines
                        .parse()
                        .map_err(|_| format!("not a number: {lines}"))?;
                    options.lines = Some(lines);
                }
                "--job-mode" => {
                    let mode = value()?;
                    options.mode =
                        Some(JobMode::parse(&mode).ok_or_else(|| format!("no job mode {mode}"))?);
                }
                // These ask for what is done anyway.
                "-l" | "--full" | "--no-pager" | "--system" | "--no-ask-password" | "--no-wall"
                | "--no-warn" | "-i" => {}
                _ => return Err(format!("{UNKNOWN_OPTION} '{flag}'")),
            }
        }
    }
    Ok((options, words))
}

/// A unit as it is named on a command line: without a suffix it is a service,
/// and a path is the mount there.
fn unit_name(text: &str) -> Result<Name, String> {
    let name = match text.starts_with('/') {
        true if text.starts_with("/dev/") => Name::from_path(text, Kind::Device),
        true => Name::from_path(text, Kind::Mount),
        false => Name::parse(text).or_else(|| Name::parse(&format!("{text}.service"))),
    };
    name.ok_or_else(|| format!("Invalid unit name \"{text}\"."))
}

/// How a request for jobs came out. `problems` are those that could not be
/// planned.
pub fn finished(problems: &[String], results: &[(Name, JobResult)], quiet: bool) -> Reply {
    let mut reply = Reply::default();
    for problem in problems {
        reply.status = 1;
        let _ = writeln!(reply.err, "{problem}");
    }
    for (name, result) in results {
        let reason = match result {
            JobResult::Done => continue,
            JobResult::Skipped => {
                format!("Unit {name} cannot be reloaded.")
            }
            JobResult::Canceled => format!("Job for {name} canceled."),
            JobResult::Dependency => {
                format!("A dependency job for {name} failed. See 'journalctl -xe' for details.")
            }
            JobResult::Timeout => format!("Job for {name} timed out."),
            JobResult::Assert => format!("Assertion failed on job for {name}."),
            JobResult::Frozen => format!("Cannot perform operation on frozen unit {name}."),
            _ => format!(
                "Job for {name} failed.\nSee \"systemctl status {name}\" and \
                 \"journalctl -xeu {name}\" for details."
            ),
        };
        reply.status = 1;
        let _ = writeln!(reply.err, "{reason}");
    }
    if quiet {
        reply.err.clear();
    }
    reply
}

/// A `systemctl show` that prints one unit after the other, so that whoever
/// answers can do something else in between.
#[derive(Clone, Debug, Default)]
pub struct Showing {
    options: Options,
    /// The units to print yet, after the manager itself if it is `None`.
    left: VecDeque<Option<Name>>,
    started: bool,
    /// What there is to say besides the units, and the status to end with.
    pub reply: Reply,
}

impl Showing {
    /// The text of the next unit, or nothing after the last.
    pub fn next<F: Files>(
        &mut self,
        manager: &mut Manager<F>,
        system: &dyn System,
    ) -> Option<String> {
        let name = self.left.pop_front()?;
        let mut text = match std::mem::replace(&mut self.started, true) {
            true => "\n".to_string(),
            false => String::new(),
        };
        self.options.show(manager, system, name.as_ref(), &mut text);
        Some(text)
    }

    pub fn is_over(&self) -> bool {
        self.left.is_empty()
    }
}

impl Options {
    /// Prints the properties of a unit, or of the manager without one.
    fn show<F: Files>(
        &self,
        manager: &mut Manager<F>,
        system: &dyn System,
        unit: Option<&Name>,
        out: &mut String,
    ) {
        let wanted = match self.properties.as_slice() {
            [] => Wanted::All,
            names => Wanted::Named(names),
        };
        let block: Vec<(&'static str, String)> = match unit {
            None => {
                let summary = manager.summary();
                summary.iter().map(|p| p.text(manager.zone())).collect()
            }
            Some(name) => {
                let unit = manager.ask(name);
                let name = manager.name_of(unit);
                let usage = Property::measured(wanted).then(|| system.usage(name));
                let inputs = Inputs {
                    environment: None,
                    usage: usage.as_ref(),
                    stored: usage.as_ref().map(|_| system.stored(name)),
                    owner: system.owner(name),
                };
                manager
                    .show_properties(unit, &inputs, wanted)
                    .iter()
                    .flat_map(|property| property.lines(manager.zone()))
                    .collect()
            }
        };
        for (name, value) in block {
            if !wanted.names(name) {
                continue;
            }
            // Asked for everything, an empty property needs `--all`, as does
            // one without a form to print.
            let empty = value.is_empty() || value == "[unprintable]";
            if empty && matches!(wanted, Wanted::All) && !self.all {
                continue;
            }
            let _ = match self.value {
                true => writeln!(out, "{value}"),
                false => writeln!(out, "{name}={value}"),
            };
        }
    }
}

impl Query {
    /// What to print unit by unit, if this is `systemctl show`.
    pub fn showing<F: Files>(&self, manager: &Manager<F>) -> Option<Showing> {
        if self.kind != QueryKind::Show {
            return None;
        }
        let mut reply = Reply::default();
        let mut left: VecDeque<_> = self
            .patterns
            .is_empty()
            .then_some(None)
            .into_iter()
            .collect();
        left.extend(self.names(manager, &mut reply).into_iter().map(Some));
        Some(Showing {
            options: self.options.clone(),
            left,
            started: false,
            reply,
        })
    }

    pub fn answer<F: Files>(&self, manager: &mut Manager<F>, system: &dyn System) -> Reply {
        if let Some(mut showing) = self.showing(manager) {
            let mut out = String::new();
            while let Some(text) = showing.next(manager, system) {
                out.push_str(&text);
            }
            return Reply {
                out,
                ..showing.reply
            };
        }
        match self.kind {
            QueryKind::Show => unreachable!("answered above"),
            QueryKind::Status => self.status(manager, system),
            QueryKind::Cat => self.cat(manager),
            QueryKind::ListUnits => self.list_units(manager),
            QueryKind::ListJobs => self.list_jobs(manager),
            QueryKind::ListDependencies => self.list_dependencies(manager),
            QueryKind::IsActive => self.check(manager, 3, Active::is_up),
            QueryKind::IsFailed => self.check(manager, 1, |active| active == Active::Failed),
            QueryKind::IsSystemRunning => {
                let state = manager.system_state();
                Reply {
                    out: self.unless_quiet(format!("{state}\n")),
                    status: i32::from(state != "running"),
                    ..Reply::default()
                }
            }
        }
    }

    fn unless_quiet(&self, text: String) -> String {
        match self.options.quiet {
            true => String::new(),
            false => text,
        }
    }

    /// The units the patterns name, loading those that are not.
    fn units<F: Files>(&self, manager: &mut Manager<F>, reply: &mut Reply) -> Vec<UnitId> {
        self.units_of(&self.patterns, manager, None, reply)
    }

    /// The same for some of the patterns. A `system` knows the unit of a
    /// process that the manager did not start itself.
    fn units_of<F: Files>(
        &self,
        patterns: &[String],
        manager: &mut Manager<F>,
        system: Option<&dyn System>,
        reply: &mut Reply,
    ) -> Vec<UnitId> {
        let names = self.names_of(patterns, manager, system, reply);
        names.iter().map(|name| manager.ask(name)).collect()
    }

    /// The names of those units. A pattern stands for units that are loaded.
    fn names<F: Files>(&self, manager: &Manager<F>, reply: &mut Reply) -> Vec<Name> {
        self.names_of(&self.patterns, manager, None, reply)
    }

    fn names_of<F: Files>(
        &self,
        patterns: &[String],
        manager: &Manager<F>,
        system: Option<&dyn System>,
        reply: &mut Reply,
    ) -> Vec<Name> {
        let mut names = Vec::new();
        for pattern in patterns {
            if pattern.contains(['*', '?', '[']) {
                let known = manager.list().into_iter().map(|info| info.name);
                names.extend(known.filter(|name| matches(pattern, name.as_str())));
                continue;
            }
            // `status` also takes the ID of a process.
            if let Some(pid) = pattern.parse::<Pid>().ok().filter(|pid| *pid > 0) {
                let grouped = system.and_then(|system| system.unit_of(pid));
                let owned = || Some(manager.name_of(manager.owner(pid)?).clone());
                match grouped.or_else(owned) {
                    Some(name) => names.push(name),
                    None => {
                        let _ = writeln!(reply.err, "PID {pid} does not belong to any unit.");
                        reply.status = 4;
                    }
                }
                continue;
            }
            match unit_name(pattern) {
                Ok(name) => names.push(name),
                Err(problem) => {
                    let _ = writeln!(reply.err, "{problem}");
                    reply.status = 1;
                }
            }
        }
        names
    }

    fn check<F: Files>(
        &self,
        manager: &mut Manager<F>,
        otherwise: i32,
        holds: fn(Active) -> bool,
    ) -> Reply {
        let mut reply = Reply::default();
        let units = self.units(manager, &mut reply);
        let mut any = false;
        let mut found = false;
        for unit in units {
            let state = manager.state(unit);
            any |= holds(state);
            found |= manager.config(unit).load != Load::NotFound;
            reply.out.push_str(state.as_str());
            reply.out.push('\n');
        }
        reply.out = self.unless_quiet(reply.out);
        reply.status = match (any, found) {
            (true, _) => 0,
            (false, false) if otherwise == 3 => 4,
            _ => otherwise,
        };
        reply
    }

    fn cat<F: Files>(&self, manager: &mut Manager<F>) -> Reply {
        let mut reply = Reply::default();
        for unit in self.units(manager, &mut reply) {
            let config = manager.config(unit);
            let files: Vec<String> = config
                .source
                .iter()
                .chain(&config.drop_ins)
                .cloned()
                .collect();
            if files.is_empty() {
                let _ = writeln!(reply.err, "No files found for {}.", config.name);
                reply.status = 1;
            }
            for file in files {
                let Some(text) = manager.loader().files().read(&file) else {
                    continue;
                };
                if !reply.out.is_empty() {
                    reply.out.push('\n');
                }
                let _ = writeln!(reply.out, "# {file}");
                reply.out.push_str(&text);
                if !text.is_empty() && !text.ends_with('\n') {
                    reply.out.push('\n');
                }
            }
        }
        reply
    }

    fn list_units<F: Files>(&self, manager: &mut Manager<F>) -> Reply {
        let options = &self.options;
        let rows: Vec<[String; 6]> = options
            .listed(manager, &self.patterns)
            .into_iter()
            .map(|unit| {
                let mark = match (unit.active, unit.load) {
                    (Active::Failed, _) => "●",
                    (_, "loaded") => " ",
                    _ => "●",
                };
                [
                    mark.to_string(),
                    unit.name.to_string(),
                    unit.load.to_string(),
                    unit.active.as_str().to_string(),
                    unit.sub.to_string(),
                    unit.description,
                ]
            })
            .collect();
        let count = rows.len();
        let mut out = String::new();
        let header = [" ", "UNIT", "LOAD", "ACTIVE", "SUB", "DESCRIPTION"].map(str::to_string);
        let legend = options.legend();
        let rows: Vec<[String; 6]> = legend.then_some(header).into_iter().chain(rows).collect();
        table(&rows, options.plain, &mut out);
        if legend {
            let _ = write!(out, "\n{count} loaded units listed.");
            if !options.all && options.states.is_empty() {
                out.push_str(" Pass --all to see loaded but inactive units, too.");
            }
            out.push('\n');
        }
        Reply {
            out,
            ..Reply::default()
        }
    }

    fn list_jobs<F: Files>(&self, manager: &mut Manager<F>) -> Reply {
        let mut jobs = manager.jobs();
        let queued = jobs.len();
        jobs.retain(|job| {
            let mut globs = self.patterns.iter();
            self.patterns.is_empty() || globs.any(|glob| matches(glob, job.unit.as_str()))
        });
        let legend = self.options.legend();
        let mut out = String::new();
        if !jobs.is_empty() {
            let header = ["JOB", "UNIT", "TYPE", "STATE"].map(str::to_string);
            let rows = jobs.iter().map(|job| {
                let state = if job.running { "running" } else { "waiting" };
                [
                    job.id.to_string(),
                    job.unit.to_string(),
                    job.kind.to_string(),
                    state.to_string(),
                ]
            });
            let header = legend.then_some(header);
            let rows: Vec<[String; 4]> = header.into_iter().chain(rows).collect();
            table(&rows, true, &mut out);
            if legend {
                let _ = writeln!(out, "\n{} jobs listed.", jobs.len());
            }
        } else if legend {
            out.push_str(match queued {
                0 => "No jobs running.\n",
                _ => "No jobs listed.\n",
            });
        }
        Reply {
            out,
            ..Reply::default()
        }
    }

    fn list_dependencies<F: Files>(&self, manager: &mut Manager<F>) -> Reply {
        let mut reply = Reply::default();
        let units = match self.patterns.is_empty() {
            true => vec![manager.ask(&Name::new("default.target"))],
            false => self.units(manager, &mut reply),
        };
        for unit in units {
            let _ = writeln!(reply.out, "{}", manager.name_of(unit));
            let mut above = vec![unit];
            self.branch(manager, unit, "", &mut above, &mut reply.out);
        }
        reply
    }

    /// The lines below `unit`. Only targets are followed further, unless all
    /// are asked for.
    fn branch<F: Files>(
        &self,
        manager: &Manager<F>,
        unit: UnitId,
        indent: &str,
        above: &mut Vec<UnitId>,
        out: &mut String,
    ) {
        let children = manager.dependencies(unit, self.options.reverse);
        for (index, child) in children.iter().enumerate() {
            let last = index + 1 == children.len();
            let name = manager.name_of(*child);
            let mark = dot(manager.state(*child));
            let _ = match self.options.plain {
                true => writeln!(out, "{mark} {}{name}", "  ".repeat(above.len())),
                false => writeln!(
                    out,
                    "{mark} {indent}{}{name}",
                    if last { "└─" } else { "├─" }
                ),
            };
            let follow = self.options.all || name.kind() == Kind::Target;
            if follow && !above.contains(child) {
                let deeper = format!("{indent}{}", if last { "  " } else { "│ " });
                above.push(*child);
                self.branch(manager, *child, &deeper, above, out);
                above.pop();
            }
        }
    }

    fn status<F: Files>(&self, manager: &mut Manager<F>, system: &dyn System) -> Reply {
        let mut reply = Reply::default();
        if self.patterns.is_empty() {
            let summary = manager.summary();
            let text = |name: &str| {
                let property = summary.iter().find(|property| property.name == name);
                property.map_or(String::new(), |property| property.text(manager.zone()).1)
            };
            let _ = write!(
                reply.out,
                "● {}\n    State: {}\n    Units: {} loaded\n     Jobs: {} queued\n   Failed: {} units\n",
                system.identity().hostname,
                text("SystemState"),
                text("NNames"),
                text("NJobs"),
                text("NFailedUnits")
            );
            return reply;
        }
        let mut shown = false;
        for pattern in &self.patterns {
            // PID 1 is this manager, which is no unit of its own.
            if pattern == "1" || pattern == INIT {
                if std::mem::replace(&mut shown, true) {
                    reply.out.push('\n');
                }
                self.manager_status(manager, system, &mut reply.out);
                continue;
            }
            let pattern = std::slice::from_ref(pattern);
            for unit in self.units_of(pattern, manager, Some(system), &mut reply) {
                if std::mem::replace(&mut shown, true) {
                    reply.out.push('\n');
                }
                self.unit_status(manager, unit, system, &mut reply.out);
                let status = match (manager.state(unit), &manager.config(unit).load) {
                    (_, Load::NotFound) => {
                        let name = manager.name_of(unit);
                        let _ = writeln!(reply.err, "Unit {name} could not be found.");
                        4
                    }
                    (active, _) if active.is_up() || active == Active::Activating => 0,
                    _ => 3,
                };
                reply.status = reply.status.max(status);
            }
        }
        reply
    }

    fn manager_status<F: Files>(
        &self,
        manager: &Manager<F>,
        system: &dyn System,
        out: &mut String,
    ) {
        let program = system.program(1).unwrap_or("n/a".to_string());
        let _ = write!(
            out,
            "● {INIT} - System and Service Manager\n     \
             Loaded: loaded\n     \
             Active: active (running)\n   \
             Main PID: 1 ({program})\n"
        );
        self.log_of(manager, INIT, system, out);
    }

    /// The last lines of what the journal has of a unit.
    fn log_of<F: Files>(
        &self,
        manager: &Manager<F>,
        unit: &str,
        system: &dyn System,
        out: &mut String,
    ) {
        let filter = Filter {
            units: vec![unit.to_string()],
            ..Filter::default()
        };
        let Some(journal) = system.journal() else {
            return;
        };
        let lines = self.options.lines.unwrap_or(10);
        let style = Style {
            local: manager.clocks(),
            ..Style::default()
        };
        let mut log = String::new();
        for number in journal.tail(&filter, lines)..journal.range().end {
            let entry = journal.get(number).filter(|entry| filter.admits(entry));
            if let Some(entry) = entry {
                Output::Short.print_on(&style, entry, system.identity(), number, &mut log);
            }
        }
        if !log.is_empty() {
            let _ = write!(out, "\n{log}");
        }
    }

    fn unit_status<F: Files>(
        &self,
        manager: &Manager<F>,
        unit: UnitId,
        system: &dyn System,
        out: &mut String,
    ) {
        let config = manager.config(unit);
        if config.load == Load::NotFound {
            return;
        }
        let info = manager.info(unit);
        let properties: BTreeMap<_, _> = manager
            .show_properties(unit, &Inputs::default(), Wanted::All)
            .into_iter()
            .map(|p| (p.name, p))
            .collect();
        let value = |name: &str| properties.get(name).map(|p| &p.value);
        let property = |name: &str| {
            properties
                .get(name)
                .map(|p| p.text(manager.zone()).1)
                .unwrap_or_default()
        };
        let _ = write!(out, "{} {}", dot(info.active), info.name);
        if !info.description.is_empty() && info.description != info.name.as_str() {
            let _ = write!(out, " - {}", info.description);
        }
        out.push('\n');
        let mut line = |label: &str, value: &str| {
            let colon = if label.is_empty() { " " } else { ":" };
            let _ = writeln!(out, "{label:>11}{colon} {value}");
        };
        let file = config.source_path.as_ref().or(config.source.as_ref());
        let loaded = match (&config.load, file) {
            (Load::Loaded, Some(file)) => format!("loaded ({file})"),
            (Load::Bad(problem), _) => format!("bad-setting ({problem})"),
            (load, _) => load.as_str().to_string(),
        };
        line("Loaded", &loaded);
        if !config.drop_ins.is_empty() {
            line("Drop-In", &config.drop_ins.join(" "));
        }

        let mut active = info.active.as_str().to_string();
        let result = property("Result");
        if info.sub != active {
            let _ = write!(active, " ({})", info.sub);
        }
        let freezer = manager.freezer_state(unit);
        if freezer != "running" {
            let _ = write!(active, " ({freezer})");
        }
        if !matches!(result.as_str(), "" | "success") {
            let _ = write!(active, " (Result: {result})");
        }
        let since = match info.active {
            Active::Active | Active::Reloading => "ActiveEnterTimestamp",
            Active::Inactive | Active::Failed => "InactiveEnterTimestamp",
            Active::Activating | Active::Maintenance => "InactiveExitTimestamp",
            Active::Deactivating => "ActiveExitTimestamp",
        };
        let timestamp = property(since);
        if !timestamp.is_empty() {
            let _ = write!(active, " since {timestamp}");
            if let Some(Value::U64(monotonic)) = value(&format!("{since}Monotonic")) {
                let ago = manager.now().monotonic.saturating_sub(*monotonic);
                // Whole seconds are precise enough past the first.
                let ago = match ago {
                    ago if ago >= SEC => ago / SEC * SEC,
                    ago => ago / MSEC * MSEC,
                };
                let _ = write!(active, "; {} ago", format_span(ago));
            }
        }
        line("Active", &active);
        if info.name.kind() == Kind::Swap {
            for key in ["What", "Priority", "Options", "ControlPID"] {
                let text = property(key);
                if !(text.is_empty() || key == "ControlPID" && text == "0") {
                    line(key, &text);
                }
            }
        }
        if value("ConditionResult") == Some(&Value::Bool(false)) && info.active == Active::Inactive
        {
            line("Condition", "start condition unmet");
        }
        for name in ["TriggeredBy", "Triggers"] {
            let text = property(name);
            if !text.is_empty() {
                line(name, &text);
            }
        }
        if let Some(listen) = properties.get("Listen") {
            let addresses: Vec<_> = listen.lines(manager.zone());
            for (index, (name, text)) in addresses.iter().enumerate() {
                line(if index == 0 { name } else { "" }, text);
            }
        }
        if !config.documentation.is_empty() {
            line("Docs", &property("Documentation"));
        }
        let processes = system.processes(&info.name);
        if let (Some(Value::U32(main)), Some(Value::I32(code)), Some(Value::I32(number))) = (
            value("ExecMainPID"),
            value("ExecMainCode"),
            value("ExecMainStatus"),
        ) {
            if *main > 0 {
                let about = match code {
                    0 => system.program(*main as Pid).unwrap_or("n/a".to_string()),
                    1 => Exit::Status(*number).to_string(),
                    _ => Exit::Signal {
                        signal: *number,
                        core: *code == 3,
                    }
                    .to_string(),
                };
                line("Main PID", &format!("{main} ({about})"));
            }
        }
        let status = property("StatusText");
        if !status.is_empty() {
            line("Status", &format!("\"{status}\""));
        }
        let skipped = property("SettingsNotApplied");
        if !skipped.is_empty() {
            line("Not applied", &skipped);
        }
        if !processes.is_empty() {
            print_usage(&config.resources, &system.usage(&info.name), &mut line);
            line("CGroup", &config.group_path());
            for (index, (pid, command)) in processes.iter().enumerate() {
                let last = index + 1 == processes.len();
                let _ = writeln!(
                    out,
                    "             {}{pid} {command}",
                    if last { "└─" } else { "├─" }
                );
            }
        }

        self.log_of(manager, info.name.as_str(), system, out);
    }
}

/// What a unit uses, and the limits it has.
fn print_usage(resources: &Resources, usage: &Usage, line: &mut dyn FnMut(&str, &str)) {
    if let Some(disks) = usage.disks {
        let [read, written] = [disks.read_bytes, disks.written_bytes].map(format_size);
        line("IO", &format!("{read} read, {written} written"));
    }
    if let Some(tasks) = usage.tasks {
        line(
            "Tasks",
            &match resources.tasks_max {
                Some(limit) if limit != INFINITY => format!("{tasks} (limit: {limit})"),
                _ => tasks.to_string(),
            },
        );
    }
    if let Some(memory) = usage.memory {
        // No protection is like no limit: nothing to tell.
        let protected = |bytes: u64| if bytes == 0 { None } else { Some(bytes) };
        let limit = |bytes: u64| if bytes == INFINITY { None } else { Some(bytes) };
        let startup = &resources.startup;
        let parts = [
            ("min", protected(resources.memory_min)),
            ("low", protected(resources.memory_low)),
            ("low (startup)", startup.memory_low.and_then(protected)),
            ("high", limit(resources.memory_high)),
            ("high (startup)", startup.memory_high.and_then(limit)),
            ("max", limit(resources.memory_max)),
            ("max (startup)", startup.memory_max.and_then(limit)),
            ("swap max", limit(resources.memory_swap_max)),
            (
                "swap max (startup)",
                startup.memory_swap_max.and_then(limit),
            ),
            ("peak", usage.memory_peak),
        ];
        let parts: Vec<String> = parts
            .into_iter()
            .filter_map(|(name, bytes)| {
                Some(match bytes? {
                    INFINITY => format!("{name}: infinity"),
                    bytes => format!("{name}: {}", format_size(bytes)),
                })
            })
            .collect();
        let parts = match parts.is_empty() {
            true => String::new(),
            false => format!(" ({})", parts.join(" ")),
        };
        line("Memory", &format!("{}{parts}", format_size(memory)));
    }
    if let Some(cpu) = usage.cpu {
        // Milliseconds are precise enough past the first.
        let cpu = match cpu {
            cpu if cpu >= MSEC => cpu / MSEC * MSEC,
            cpu => cpu,
        };
        line("CPU", &format_span(cpu));
    }
}

fn dot(active: Active) -> &'static str {
    match active {
        Active::Inactive | Active::Maintenance => "○",
        Active::Failed => "×",
        _ => "●",
    }
}

/// Prints rows in columns as wide as their widest cell. The first column is
/// left out if `plain` and it is the mark of a unit.
fn table<const N: usize>(rows: &[[String; N]], plain: bool, out: &mut String) {
    let first = usize::from(plain && rows.iter().all(|row| [" ", "●"].contains(&row[0].as_str())));
    let width = |column: usize| rows.iter().map(|row| row[column].chars().count()).max();
    let widths: Vec<usize> = (0..N).map(|column| width(column).unwrap_or(0)).collect();
    for row in rows {
        let mut text = String::new();
        for column in first..N {
            let _ = write!(text, "{:<1$} ", row[column], widths[column]);
        }
        out.push_str(text.trim_end());
        out.push('\n');
    }
}
