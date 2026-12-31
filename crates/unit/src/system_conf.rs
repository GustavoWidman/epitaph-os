//! The `[Manager]` section of `system.conf` and its drop-ins, and what a unit
//! has of the manager when it says nothing itself.

use std::collections::BTreeMap;

use crate::config::exec::{resource_limit, Stream, LIMITS};
use crate::config::resources::OomPolicy;
use crate::config::service::DEFAULT_TIMEOUT;
use crate::file::{self, Assignment};
use crate::manager::InheritedLimits;
use crate::value::{self, Usec, INFINITY, MSEC, SEC};
use crate::words;

/// Where `system.conf` and its drop-ins are, the first winning.
const DIRECTORIES: [&str; 4] = [
    "/etc/systemd",
    "/run/systemd",
    "/usr/local/lib/systemd",
    "/usr/lib/systemd",
];

/// The files that make up `system.conf`, in the order they apply: the first
/// `system.conf`, and then the drop-ins of all directories by their names.
/// Of two drop-ins with one name the earlier directory's counts.
pub fn files(exists: impl Fn(&str) -> bool, list: impl Fn(&str) -> Vec<String>) -> Vec<String> {
    let main = DIRECTORIES
        .iter()
        .map(|dir| format!("{dir}/system.conf"))
        .find(|path| exists(path));
    let mut drop_ins = BTreeMap::new();
    for dir in DIRECTORIES {
        let dir = format!("{dir}/system.conf.d");
        for name in list(&dir) {
            if name.ends_with(".conf") && !name.starts_with('.') {
                let path = format!("{dir}/{name}");
                drop_ins.entry(name).or_insert(path);
            }
        }
    }
    main.into_iter().chain(drop_ins.into_values()).collect()
}

/// What the files say under `[Manager]`.
#[derive(Clone, Debug, Default)]
pub struct SystemConf {
    settings: Vec<(String, Assignment)>,
}

/// What [`SystemConf::unit_defaults`] needs to know of the kernel.
#[derive(Clone, Copy, Debug)]
pub struct Kernel {
    /// The limits that the manager began with, which are the kernel's.
    pub limits: InheritedLimits,
    /// `fs.nr_open`.
    pub nr_open: u64,
    /// How many processes and threads it can have.
    pub tasks: u64,
}

/// The values of `Default*=`, each of which a unit's own setting replaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitDefaults {
    /// By `RLIMIT_*`, the soft and the hard value. A process of a unit keeps
    /// the manager's own where there is none.
    pub limits: [Option<(u64, u64)>; LIMITS.len()],
    pub start_timeout: Usec,
    pub stop_timeout: Usec,
    /// Without one the time to stop counts.
    pub abort_timeout: Option<Usec>,
    pub device_timeout: Usec,
    pub restart_delay: Usec,
    pub start_limit_interval: Usec,
    pub start_limit_burst: u32,
    pub accuracy: Usec,
    /// Without one a unit may have as many tasks as the machine.
    pub tasks_max: Option<u64>,
    pub io_accounting: bool,
    pub memory_accounting: bool,
    pub tasks_accounting: bool,
    pub oom_policy: OomPolicy,
    pub oom_score_adjust: Option<i32>,
    pub stdout: Stream,
    pub stderr: Stream,
}

impl Default for UnitDefaults {
    /// Without the limits and `TasksMax=`, which depend on the machine.
    fn default() -> UnitDefaults {
        UnitDefaults {
            limits: [None; LIMITS.len()],
            start_timeout: DEFAULT_TIMEOUT,
            stop_timeout: DEFAULT_TIMEOUT,
            abort_timeout: None,
            device_timeout: DEFAULT_TIMEOUT,
            restart_delay: 100 * MSEC,
            start_limit_interval: 10 * SEC,
            start_limit_burst: 5,
            accuracy: 60 * SEC,
            tasks_max: None,
            io_accounting: false,
            memory_accounting: true,
            tasks_accounting: true,
            oom_policy: OomPolicy::Stop,
            oom_score_adjust: None,
            stdout: Stream::Inherit,
            stderr: Stream::Inherit,
        }
    }
}

/// The limit on open files that services may raise theirs to.
const HIGH_NOFILE: u64 = 512 * 1024;
/// What `select` can wait for, the soft limit on open files.
const SELECT_NOFILE: u64 = 1024;
const MEMLOCK: u64 = 8 * 1024 * 1024;

impl UnitDefaults {
    /// What units have of systemd's system manager on this kernel without
    /// any setting.
    fn builtin(kernel: &Kernel) -> UnitDefaults {
        let mut defaults = UnitDefaults::of(kernel.tasks);
        let limit = |name| {
            let resource = LIMITS.iter().position(|it| *it == name);
            resource.expect("a resource")
        };
        let (soft, hard) = kernel.limits[limit("NOFILE")];
        defaults.limits[limit("NOFILE")] = Some((
            soft.min(SELECT_NOFILE),
            hard.max(HIGH_NOFILE).min(kernel.nr_open),
        ));
        let (soft, hard) = kernel.limits[limit("MEMLOCK")];
        defaults.limits[limit("MEMLOCK")] = Some((soft.max(MEMLOCK), hard.max(MEMLOCK)));
        // `core_pattern` says where they go, if anywhere.
        defaults.limits[limit("CORE")] = Some((INFINITY, INFINITY));
        defaults
    }

    /// Without any limits, on a machine that can have `tasks` processes and
    /// threads: a unit may have 15% of them, so one cannot take them all.
    pub fn of(tasks: u64) -> UnitDefaults {
        UnitDefaults {
            tasks_max: (tasks > 0).then(|| (tasks * 15 / 100).max(1)),
            ..UnitDefaults::default()
        }
    }
}

/// Settings that change nothing that Epitaph does, so nothing is said of
/// them. NixOS sets that on the traffic on every machine.
const WITHOUT_EFFECT: [&str; 20] = [
    "CrashAction",
    "CrashChVT",
    "CrashChangeVT",
    "CrashReboot",
    "CrashShell",
    "DefaultCPUAccounting",
    "DefaultBlockIOAccounting",
    "DefaultIPAccounting",
    "DefaultMemoryZSwapWriteback",
    "DefaultSmackProcessLabel",
    "DumpCore",
    "EventLoopRateLimitBurst",
    "EventLoopRateLimitIntervalSec",
    "JoinControllers",
    "LogColor",
    "LogLocation",
    "LogTarget",
    "LogTime",
    "ReloadLimitBurst",
    "ReloadLimitIntervalSec",
];

/// Settings of systemd that are not done.
const NOT_DONE: [&str; 20] = [
    "CPUAffinity",
    "CapabilityBoundingSet",
    "DefaultCPUPressureThresholdSec",
    "DefaultCPUPressureWatch",
    "DefaultIOPressureThresholdSec",
    "DefaultIOPressureWatch",
    "DefaultMemoryPressureThresholdSec",
    "DefaultMemoryPressureWatch",
    "DefaultRestrictSUIDSGID",
    "KExecWatchdogSec",
    "MinimumUptimeSec",
    "NUMAMask",
    "NUMAPolicy",
    "NoNewPrivileges",
    "ProtectSystem",
    "RestrictFileSystemAccess",
    "RuntimeWatchdogPreGovernor",
    "RuntimeWatchdogPreSec",
    "SystemCallArchitectures",
    "TimerSlackNSec",
];

/// Settings that are done elsewhere.
const ELSEWHERE: [&str; 9] = [
    "CtrlAltDelBurstAction",
    "DefaultEnvironment",
    "LogLevel",
    "ManagerEnvironment",
    "RebootWatchdogSec",
    "RuntimeWatchdogSec",
    "ShowStatus",
    "ShutdownWatchdogSec",
    "StatusUnitFormat",
];

impl SystemConf {
    /// Reads the files at their paths, in the order they apply.
    pub fn parse<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> SystemConf {
        let mut settings = Vec::new();
        for (path, text) in files {
            let (assignments, _) = file::parse(text);
            settings.extend(
                assignments
                    .into_iter()
                    .filter(|setting| setting.section == "Manager")
                    .map(|setting| (path.to_string(), setting)),
            );
        }
        SystemConf { settings }
    }

    /// The variables of a setting that lists them, such as
    /// `DefaultEnvironment=`. An empty value takes back those before.
    pub fn environment(&self, key: &str) -> BTreeMap<String, String> {
        let mut variables = BTreeMap::new();
        for value in self.values(key) {
            if value.is_empty() {
                variables.clear();
            }
            for word in words::split(value).unwrap_or_default() {
                if let Some((name, value)) = words::variable(&word) {
                    variables.insert(name.to_string(), value.to_string());
                }
            }
        }
        variables
    }

    /// Each setting with the path of its file, in order.
    pub fn assignments(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.settings
            .iter()
            .map(|(path, setting)| (&**path, &*setting.key, &*setting.value))
    }

    /// The values that `key` has been given, in order.
    pub fn values<'a>(&'a self, key: &'a str) -> impl DoubleEndedIterator<Item = &'a str> + 'a {
        self.settings
            .iter()
            .filter(move |(_, setting)| setting.key == key)
            .map(|(_, setting)| setting.value.as_str())
    }

    /// The defaults of units, and what to say of settings that are not
    /// followed.
    pub fn unit_defaults(&self, kernel: &Kernel) -> (UnitDefaults, Vec<String>) {
        let builtin = UnitDefaults::builtin(kernel);
        let mut defaults = builtin.clone();
        let mut problems = Vec::new();
        for (path, Assignment { key, value, .. }) in &self.settings {
            let key = key.as_str();
            if ELSEWHERE.contains(&key) || WITHOUT_EFFECT.contains(&key) {
                continue;
            }
            if NOT_DONE.contains(&key) {
                // A pressure watch is on where it has something to watch.
                let usual = key.ends_with("PressureWatch") && value == "auto";
                let nothing = ["", "no", "off", "false", "0", "default"];
                if !usual && !nothing.contains(&value.as_str()) {
                    problems.push(format!("{path}: {key}= is not supported"));
                }
                continue;
            }
            // An empty value takes back what was said before.
            let given = Some(value.as_str()).filter(|value| !value.is_empty());
            let applied = apply(&mut defaults, &builtin, key, given, kernel);
            if let Err(problem) = applied {
                problems.push(format!("{path}: {key}={value}: {problem}"));
            }
        }
        (defaults, problems)
    }
}

fn apply(
    defaults: &mut UnitDefaults,
    builtin: &UnitDefaults,
    key: &str,
    value: Option<&str>,
    kernel: &Kernel,
) -> Result<(), String> {
    let span = |text: &str| value::span(text).ok_or("not a time span");
    // A time of 0 stands for no limit.
    let timeout = |text: &str| span(text).map(|span| if span == 0 { INFINITY } else { span });
    let flag = |text: &str| value::boolean(text).ok_or("not a boolean");
    if let Some(name) = key.strip_prefix("DefaultLimit") {
        if let Some(resource) = LIMITS.iter().position(|it| *it == name) {
            defaults.limits[resource] = match value {
                Some(value) => Some(resource_limit(resource, value)?),
                None => builtin.limits[resource],
            };
            return Ok(());
        }
    }
    macro_rules! set {
        ($field:ident, $parse:expr) => {
            defaults.$field = match value {
                Some(value) => $parse(value)?,
                None => builtin.$field.clone(),
            }
        };
    }
    match key {
        "DefaultTimeoutStartSec" => set!(start_timeout, timeout),
        "DefaultTimeoutStopSec" => set!(stop_timeout, timeout),
        "DefaultTimeoutAbortSec" => set!(abort_timeout, |text| timeout(text).map(Some)),
        "DefaultDeviceTimeoutSec" => set!(device_timeout, timeout),
        "DefaultRestartSec" => set!(restart_delay, span),
        "DefaultStartLimitIntervalSec" | "DefaultStartLimitInterval" => {
            set!(start_limit_interval, span)
        }
        "DefaultStartLimitBurst" => set!(start_limit_burst, |text: &str| {
            text.parse::<u32>().map_err(|_| "not a number")
        }),
        "DefaultTimerAccuracySec" => set!(accuracy, span),
        "DefaultIOAccounting" => set!(io_accounting, flag),
        "DefaultMemoryAccounting" => set!(memory_accounting, flag),
        "DefaultTasksAccounting" => set!(tasks_accounting, flag),
        "DefaultOOMPolicy" => set!(oom_policy, |text| match text {
            "continue" => Ok(OomPolicy::Continue),
            "stop" => Ok(OomPolicy::Stop),
            "kill" => Ok(OomPolicy::Kill),
            _ => Err("not an OOM policy"),
        }),
        "DefaultOOMScoreAdjust" => set!(oom_score_adjust, |text: &str| {
            let score = text.parse::<i32>().ok();
            let score = score.filter(|score| (-1000..=1000).contains(score));
            score.map(Some).ok_or("not a number from -1000 to 1000")
        }),
        "DefaultStandardOutput" => set!(stdout, stream),
        "DefaultStandardError" => set!(stderr, stream),
        // Unlike the others, nothing stands for no limit.
        "DefaultTasksMax" => {
            defaults.tasks_max = match value {
                None | Some("infinity") => None,
                Some(value) => {
                    let tasks = match value::share(value) {
                        Some(share) => {
                            Some((u128::from(kernel.tasks) * u128::from(share) / 10_000) as u64)
                        }
                        None => value.parse().ok(),
                    };
                    let tasks = tasks.filter(|tasks| *tasks > 0);
                    Some(tasks.ok_or("not a number of tasks")?)
                }
            }
        }
        _ => return Err("unknown setting".to_string()),
    }
    Ok(())
}

fn stream(value: &str) -> Result<Stream, &'static str> {
    Ok(match value {
        "inherit" => Stream::Inherit,
        "null" => Stream::Null,
        "tty" => Stream::Tty,
        "journal" | "syslog" => Stream::Journal,
        "kmsg" => Stream::Kmsg,
        "journal+console" | "syslog+console" | "kmsg+console" => Stream::Console,
        _ => return Err("not a place for output"),
    })
}
