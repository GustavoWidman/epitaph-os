//! What unit files say, as typed settings.
//!
//! [`Unit::parse`] reads a unit's fragment and drop-ins in order. A setting
//! nobody knows, a value that makes no sense and a setting the manager does
//! not apply each leave a [`Notice`], and none of them is dropped in silence.

mod automount;
pub mod exec;
pub mod networks;
pub mod program;
pub mod resources;
pub mod sandbox;
pub mod service;
pub mod socket;
mod swap_unit;
pub mod trigger;
pub use automount::Automount;
pub use swap_unit::Swap;

use std::collections::BTreeMap;

use crate::file;
use crate::name::{normalize_path, Kind, Name};
use crate::specifier::{Context, Host};
use crate::system_conf::UnitDefaults;
use crate::value::{self, Usec, INFINITY, SEC};
use crate::words;

use self::resources::{DeviceAccess, DevicePolicy, DeviceRule, DeviceTarget, Resources};
use self::service::{Service, DEFAULT_TIMEOUT};
use self::socket::Socket;
use self::trigger::{PathWatch, Timer};

/// A relation to other units. Each has an inverse, which the graph adds to
/// the other side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dep {
    Requires,
    Requisite,
    Wants,
    BindsTo,
    PartOf,
    Upholds,
    Conflicts,
    Before,
    After,
    OnFailure,
    OnSuccess,
    Triggers,
    PropagatesReloadTo,
    PropagatesStopTo,
    /// Is its own inverse.
    JoinsNamespaceOf,

    RequiredBy,
    RequisiteOf,
    WantedBy,
    BoundBy,
    ConsistsOf,
    UpheldBy,
    ConflictedBy,
    OnFailureOf,
    OnSuccessOf,
    TriggeredBy,
    ReloadPropagatedFrom,
    StopPropagatedFrom,
}

impl Dep {
    pub const ALL: [Dep; 27] = [
        Dep::Requires,
        Dep::Requisite,
        Dep::Wants,
        Dep::BindsTo,
        Dep::PartOf,
        Dep::Upholds,
        Dep::Conflicts,
        Dep::Before,
        Dep::After,
        Dep::OnFailure,
        Dep::OnSuccess,
        Dep::Triggers,
        Dep::PropagatesReloadTo,
        Dep::PropagatesStopTo,
        Dep::JoinsNamespaceOf,
        Dep::RequiredBy,
        Dep::RequisiteOf,
        Dep::WantedBy,
        Dep::BoundBy,
        Dep::ConsistsOf,
        Dep::UpheldBy,
        Dep::ConflictedBy,
        Dep::OnFailureOf,
        Dep::OnSuccessOf,
        Dep::TriggeredBy,
        Dep::ReloadPropagatedFrom,
        Dep::StopPropagatedFrom,
    ];

    pub fn inverse(self) -> Dep {
        match self {
            Dep::Requires => Dep::RequiredBy,
            Dep::Requisite => Dep::RequisiteOf,
            Dep::Wants => Dep::WantedBy,
            Dep::BindsTo => Dep::BoundBy,
            Dep::PartOf => Dep::ConsistsOf,
            Dep::Upholds => Dep::UpheldBy,
            Dep::Conflicts => Dep::ConflictedBy,
            Dep::Before => Dep::After,
            Dep::After => Dep::Before,
            Dep::OnFailure => Dep::OnFailureOf,
            Dep::OnSuccess => Dep::OnSuccessOf,
            Dep::Triggers => Dep::TriggeredBy,
            Dep::PropagatesReloadTo => Dep::ReloadPropagatedFrom,
            Dep::PropagatesStopTo => Dep::StopPropagatedFrom,
            Dep::JoinsNamespaceOf => Dep::JoinsNamespaceOf,
            Dep::RequiredBy => Dep::Requires,
            Dep::RequisiteOf => Dep::Requisite,
            Dep::WantedBy => Dep::Wants,
            Dep::BoundBy => Dep::BindsTo,
            Dep::ConsistsOf => Dep::PartOf,
            Dep::UpheldBy => Dep::Upholds,
            Dep::ConflictedBy => Dep::Conflicts,
            Dep::OnFailureOf => Dep::OnFailure,
            Dep::OnSuccessOf => Dep::OnSuccess,
            Dep::TriggeredBy => Dep::Triggers,
            Dep::ReloadPropagatedFrom => Dep::PropagatesReloadTo,
            Dep::StopPropagatedFrom => Dep::PropagatesStopTo,
        }
    }

    /// The name `systemctl show` gives it, which is the setting's if there is
    /// one.
    pub fn as_str(self) -> &'static str {
        match self {
            Dep::Requires => "Requires",
            Dep::Requisite => "Requisite",
            Dep::Wants => "Wants",
            Dep::BindsTo => "BindsTo",
            Dep::PartOf => "PartOf",
            Dep::Upholds => "Upholds",
            Dep::Conflicts => "Conflicts",
            Dep::Before => "Before",
            Dep::After => "After",
            Dep::OnFailure => "OnFailure",
            Dep::OnSuccess => "OnSuccess",
            Dep::Triggers => "Triggers",
            Dep::PropagatesReloadTo => "PropagatesReloadTo",
            Dep::PropagatesStopTo => "PropagatesStopTo",
            Dep::JoinsNamespaceOf => "JoinsNamespaceOf",
            Dep::RequiredBy => "RequiredBy",
            Dep::RequisiteOf => "RequisiteOf",
            Dep::WantedBy => "WantedBy",
            Dep::BoundBy => "BoundBy",
            Dep::ConsistsOf => "ConsistsOf",
            Dep::UpheldBy => "UpheldBy",
            Dep::ConflictedBy => "ConflictedBy",
            Dep::OnFailureOf => "OnFailureOf",
            Dep::OnSuccessOf => "OnSuccessOf",
            Dep::TriggeredBy => "TriggeredBy",
            Dep::ReloadPropagatedFrom => "ReloadPropagatedFrom",
            Dep::StopPropagatedFrom => "StopPropagatedFrom",
        }
    }

    /// The relation a `[Unit]` key names.
    fn setting(key: &str) -> Option<Dep> {
        match key {
            "ReloadPropagatedFrom" | "StopPropagatedFrom" => {}
            "PropagateReloadTo" => return Some(Dep::PropagatesReloadTo),
            "PropagateReloadFrom" => return Some(Dep::ReloadPropagatedFrom),
            "BindTo" => return Some(Dep::BindsTo),
            // The inverses with no setting of their own are what `[Install]`
            // makes links for.
            _ if Dep::ALL[15..].iter().any(|dep| dep.as_str() == key) => return None,
            "Triggers" => return None,
            _ => {}
        }
        Dep::ALL.into_iter().find(|dep| dep.as_str() == key)
    }
}

pub type Deps = BTreeMap<Dep, Vec<Name>>;

/// One file of a unit: its fragment or a drop-in.
#[derive(Clone, Debug)]
pub struct Source {
    pub path: String,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    /// A setting or section that does not exist.
    Unknown,
    /// A line or value that cannot be read, which is skipped.
    Invalid,
    /// A setting that exists and has no effect here.
    NotApplied,
}

/// Something in a unit's files that did not take effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub kind: NoticeKind,
    pub file: String,
    pub line: usize,
    pub key: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Load {
    Loaded,
    NotFound,
    Masked,
    /// It has files, and they make no unit that can start.
    Bad(String),
}

impl Load {
    pub fn as_str(&self) -> &'static str {
        match self {
            Load::Loaded => "loaded",
            Load::NotFound => "not-found",
            Load::Masked => "masked",
            Load::Bad(_) => "bad-setting",
        }
    }
}

/// `Condition*=` and `Assert*=`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    /// The name after `Condition` or `Assert`, such as `PathExists`.
    pub test: String,
    pub argument: String,
    pub negated: bool,
    /// `|`: one of the triggering conditions is enough.
    pub triggering: bool,
}

/// What became of a list of conditions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tested {
    /// For each in the order of the list: 1 if it holds, -1 if not, and 0 if
    /// nobody looked.
    pub results: Vec<i32>,
    /// The one that keeps the unit from starting.
    pub unmet: Option<usize>,
}

impl Condition {
    /// Tests the last first, as systemd does, and none after one that must
    /// hold and does not. All that must hold do, and one of the triggering
    /// ones if there are any. `test` says `None` if there is no way to tell,
    /// which is no reason to start.
    pub fn test_all(
        conditions: &[Condition],
        mut test: impl FnMut(&Condition) -> Option<bool>,
    ) -> Tested {
        let mut results = vec![0; conditions.len()];
        let (mut trigger, mut triggered, mut unknown) = (None, false, None);
        for (index, condition) in conditions.iter().enumerate().rev() {
            let holds = test(condition).map(|holds| holds != condition.negated);
            results[index] = if holds == Some(true) { 1 } else { -1 };
            if condition.triggering {
                trigger.get_or_insert(index);
                triggered |= holds == Some(true);
            } else if holds == Some(false) {
                let unmet = Some(index);
                return Tested { results, unmet };
            } else if holds.is_none() {
                unknown.get_or_insert(index);
            }
        }
        let unmet = unknown.or(trigger.filter(|_| !triggered));
        Tested { results, unmet }
    }
}

/// What `SuccessAction=`, `FailureAction=`, `StartLimitAction=` and
/// `JobTimeoutAction=` do to the system.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EmergencyAction {
    #[default]
    None,
    Poweroff,
    PoweroffForce,
    Reboot,
    RebootForce,
    /// Starts the kernel that is loaded, or restarts the machine if none is.
    Kexec,
    KexecForce,
    Halt,
    HaltForce,
}

impl EmergencyAction {
    /// The name of what is done.
    pub fn as_str(self) -> &'static str {
        match self {
            EmergencyAction::None => "none",
            EmergencyAction::Poweroff => "poweroff",
            EmergencyAction::PoweroffForce => "poweroff-force",
            EmergencyAction::Reboot => "reboot",
            EmergencyAction::RebootForce => "reboot-force",
            EmergencyAction::Kexec => "kexec",
            EmergencyAction::KexecForce => "kexec-force",
            EmergencyAction::Halt => "halt",
            EmergencyAction::HaltForce => "halt-force",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<EmergencyAction> {
        Some(match value {
            "" | "none" => EmergencyAction::None,
            "poweroff" | "exit" => EmergencyAction::Poweroff,
            "poweroff-force" | "poweroff-immediate" | "exit-force" => {
                EmergencyAction::PoweroffForce
            }
            "reboot" | "soft-reboot" => EmergencyAction::Reboot,
            "reboot-force" | "reboot-immediate" | "soft-reboot-force" => {
                EmergencyAction::RebootForce
            }
            "kexec" => EmergencyAction::Kexec,
            "kexec-force" => EmergencyAction::KexecForce,
            "halt" => EmergencyAction::Halt,
            "halt-force" | "halt-immediate" => EmergencyAction::HaltForce,
            _ => return None,
        })
    }
}

/// How a new transaction treats the jobs that are there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JobMode {
    #[default]
    Replace,
    ReplaceIrreversibly,
    Fail,
    Isolate,
    /// Withdraws the jobs of all units that the new one does not involve.
    Flush,
    IgnoreDependencies,
    /// Pulls nothing in, but keeps to the order.
    IgnoreRequirements,
    /// Restarts what requires the unit that starts.
    RestartDependencies,
}

impl JobMode {
    pub fn parse(value: &str) -> Option<JobMode> {
        Some(match value {
            "replace" => JobMode::Replace,
            "flush" => JobMode::Flush,
            "ignore-requirements" => JobMode::IgnoreRequirements,
            "restart-dependencies" => JobMode::RestartDependencies,
            "replace-irreversibly" => JobMode::ReplaceIrreversibly,
            "fail" => JobMode::Fail,
            "isolate" => JobMode::Isolate,
            "ignore-dependencies" => JobMode::IgnoreDependencies,
            _ => return None,
        })
    }
}

/// `[Install]`, which names the links `systemctl enable` would make.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Install {
    pub wanted_by: Vec<String>,
    pub required_by: Vec<String>,
    pub upheld_by: Vec<String>,
    pub alias: Vec<String>,
    pub also: Vec<String>,
    pub default_instance: Option<String>,
}

/// A `.mount`'s own settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mount {
    pub what: String,
    /// Where the unit's name says, which `Where=` has to agree with.
    pub place: String,
    pub kind: String,
    pub options: String,
    pub timeout: Option<Usec>,
    pub directory_mode: Option<u32>,
    pub kill: service::Kill,
    pub exec: exec::Exec,
}

#[derive(Clone, Debug)]
pub struct ScopeConfig {
    pub slice: Option<String>,
    pub kill: service::Kill,
    pub stop_timeout: Usec,
    pub runtime_max: Usec,
}

impl Default for ScopeConfig {
    fn default() -> Self {
        Self {
            slice: None,
            kill: service::Kill::default(),
            stop_timeout: 90 * SEC,
            runtime_max: INFINITY,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Body {
    /// Already running in the manager, with no process or socket to start.
    Provided,
    Service(Box<Service>),
    Scope(Box<ScopeConfig>),
    Socket(Box<Socket>),
    Mount(Box<Mount>),
    Automount(Box<Automount>),
    Swap(Box<Swap>),
    Timer(Box<Timer>),
    Path(Box<PathWatch>),
    /// Targets, slices and devices, which have no settings of their own, and
    /// the types nobody starts.
    Plain,
}

/// A unit as its files describe it.
#[derive(Clone, Debug)]
pub struct Unit {
    pub name: Name,
    /// The other names it answers to.
    pub aliases: Vec<Name>,
    pub load: Load,
    pub description: String,
    pub documentation: Vec<String>,
    /// The fragment, unless the unit is made up by the manager.
    pub source: Option<String>,
    /// What `SourcePath=` names: the file that the unit was made from.
    pub source_path: Option<String>,
    pub transient: bool,
    /// Collect failed units too (CollectMode=inactive-or-failed).
    pub collect_failed: bool,
    pub drop_ins: Vec<String>,
    /// When its files were written, as one number of the loader's.
    pub written: u64,
    pub deps: Deps,
    pub default_dependencies: bool,
    pub systemd_barriers: bool,
    pub requires_mounts_for: Vec<String>,
    pub wants_mounts_for: Vec<String>,
    pub conditions: Vec<Condition>,
    pub asserts: Vec<Condition>,
    pub stop_when_unneeded: bool,
    pub refuse_manual_start: bool,
    pub refuse_manual_stop: bool,
    pub allow_isolate: bool,
    pub ignore_on_isolate: bool,
    pub survive_final_kill: bool,
    pub on_failure_job_mode: JobMode,
    pub on_success_job_mode: JobMode,
    pub job_timeout: Usec,
    /// Without one, `job_timeout` counts for the time a job runs too.
    pub job_running_timeout: Option<Usec>,
    pub job_timeout_action: EmergencyAction,
    pub start_limit_interval: Usec,
    pub start_limit_burst: u32,
    pub start_limit_action: EmergencyAction,
    pub failure_action: EmergencyAction,
    pub success_action: EmergencyAction,
    pub install: Install,
    pub notices: Vec<Notice>,
    /// The limits of its cgroup, if it has one.
    pub resources: Resources,
    pub body: Body,
}

/// Where a value stands, for its specifiers.
pub(crate) struct Scope<'a> {
    context: Context<'a>,
}

impl Scope<'_> {
    pub(crate) fn expand(&self, text: &str) -> Result<String, String> {
        self.context.expand(text).map_err(|error| error.to_string())
    }

    fn unit_name(&self, word: &str) -> Result<Name, String> {
        let expanded = self.expand(word)?;
        Name::parse(&expanded).ok_or_else(|| format!("not a unit name: {expanded}"))
    }

    pub(crate) fn host(&self) -> &Host {
        self.context.host
    }
}

/// What became of a setting.
pub(crate) enum Outcome {
    Applied,
    /// Applied but for what this names.
    Partly(String),
    Unknown,
    NotApplied,
    /// The unit cannot run as written.
    Refused(String),
}

/// The settings that decide whose rights a service runs with. A value of
/// theirs that cannot be read keeps the unit from loading, where any other
/// setting's is skipped.
const FAIL_CLOSED: [&str; 10] = [
    "User",
    "Group",
    "SupplementaryGroups",
    "DynamicUser",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "NoNewPrivileges",
    "RootDirectory",
    "SystemCallErrorNumber",
    "SystemCallFilter",
];

impl Unit {
    /// A unit with no settings beyond those of its type.
    pub fn empty(name: Name) -> Unit {
        let body = match name.kind() {
            Kind::Service => Body::Service(Box::default()),
            Kind::Scope => Body::Scope(Box::default()),
            Kind::Socket => Body::Socket(Box::default()),
            Kind::Mount => Body::Mount(Box::new(Mount {
                place: name.path().unwrap_or_default(),
                ..Mount::default()
            })),
            Kind::Automount => Body::Automount(Box::new(Automount::new(&name))),
            Kind::Swap => Body::Swap(Box::default()),
            Kind::Timer => Body::Timer(Box::default()),
            Kind::Path => Body::Path(Box::default()),
            _ => Body::Plain,
        };
        Unit {
            description: name.to_string(),
            aliases: Vec::new(),
            load: Load::Loaded,
            documentation: Vec::new(),
            source: None,
            source_path: None,
            transient: false,
            collect_failed: false,
            drop_ins: Vec::new(),
            written: 0,
            deps: Deps::new(),
            systemd_barriers: false,
            // These two hold services to the very end.
            default_dependencies: !matches!(name.as_str(), "-.slice" | "system.slice"),
            requires_mounts_for: Vec::new(),
            wants_mounts_for: Vec::new(),
            conditions: Vec::new(),
            asserts: Vec::new(),
            stop_when_unneeded: false,
            refuse_manual_start: false,
            refuse_manual_stop: false,
            allow_isolate: false,
            ignore_on_isolate: matches!(
                name.kind(),
                Kind::Device
                    | Kind::Slice
                    | Kind::Scope
                    | Kind::Automount
                    | Kind::Mount
                    | Kind::Swap
            ),
            survive_final_kill: false,
            on_failure_job_mode: JobMode::Replace,
            on_success_job_mode: JobMode::Fail,
            job_timeout: if name.kind() == Kind::Device {
                90 * SEC
            } else {
                INFINITY
            },
            job_running_timeout: None,
            job_timeout_action: EmergencyAction::None,
            start_limit_interval: 10 * SEC,
            start_limit_burst: 5,
            start_limit_action: EmergencyAction::None,
            failure_action: EmergencyAction::None,
            success_action: EmergencyAction::None,
            install: Install::default(),
            notices: Vec::new(),
            resources: Resources::default(),
            body,
            name,
        }
    }

    /// A unit that could not be found, is masked, or does not make sense.
    pub fn failed(name: Name, load: Load) -> Unit {
        Unit {
            load,
            ..Unit::empty(name)
        }
    }

    /// Reads the unit `name` from its fragment, if it has one, and its
    /// drop-ins, in the order they apply.
    pub fn parse(name: Name, fragment: Option<&Source>, drop_ins: &[Source], host: &Host) -> Unit {
        let defaults = UnitDefaults::of(host.tasks);
        Self::parse_with_programs(name, fragment, drop_ins, host, &defaults, &|_| None)
    }

    /// `program` gives the service program for the script on a line of the
    /// fragment.
    pub(crate) fn parse_with_programs(
        name: Name,
        fragment: Option<&Source>,
        drop_ins: &[Source],
        host: &Host,
        defaults: &UnitDefaults,
        program: &dyn Fn(usize) -> Option<String>,
    ) -> Unit {
        let mut unit = Unit::empty(name.clone());
        unit.start_from(defaults);
        unit.transient =
            fragment.is_some_and(|file| file.path == format!("{}/{name}", crate::load::TRANSIENT));
        unit.source = fragment.map(|source| source.path.clone());
        unit.drop_ins = drop_ins.iter().map(|source| source.path.clone()).collect();
        let scope = Scope {
            context: Context {
                host,
                name: &name,
                source: fragment.map_or("", |source| &source.path),
            },
        };
        for source in fragment.into_iter().chain(drop_ins) {
            unit.read(source, &scope, program);
        }
        unit.fill_in(defaults);
        unit.check();
        unit
    }

    /// Gives the unit what the manager says of the settings that the unit's
    /// files may replace.
    pub(crate) fn start_from(&mut self, defaults: &UnitDefaults) {
        self.start_limit_interval = defaults.start_limit_interval;
        self.start_limit_burst = defaults.start_limit_burst;
        if self.name.kind() == Kind::Device {
            self.job_timeout = defaults.device_timeout;
        }
        self.resources.io_accounting = defaults.io_accounting;
        self.resources.memory_accounting = defaults.memory_accounting;
        self.resources.tasks_accounting = defaults.tasks_accounting;
        match &mut self.body {
            Body::Service(service) => {
                service.restart_delay = defaults.restart_delay;
                service.default_start_timeout = defaults.start_timeout;
                service.stop_timeout = defaults.stop_timeout;
            }
            Body::Socket(socket) => socket.timeout = defaults.start_timeout,
            Body::Scope(scope) => scope.stop_timeout = defaults.stop_timeout,
            Body::Timer(timer) => timer.accuracy = defaults.accuracy,
            _ => {}
        }
        if let Some(exec) = self.exec_mut() {
            exec.stdout = defaults.stdout.clone();
            exec.stderr = defaults.stderr.clone();
            exec.oom_score_adjust = defaults.oom_score_adjust;
        }
    }

    /// Gives the unit the manager's value of each setting that its files
    /// have left open.
    pub(crate) fn fill_in(&mut self, defaults: &UnitDefaults) {
        match &mut self.body {
            Body::Service(service) => {
                service.abort_timeout = service.abort_timeout.or(defaults.abort_timeout);
            }
            // Without a time, these have the one that is built in.
            Body::Mount(mount) => {
                let other = Some(defaults.start_timeout).filter(|it| *it != DEFAULT_TIMEOUT);
                mount.timeout = mount.timeout.or(other);
            }
            Body::Swap(swap) => {
                let other = Some(defaults.start_timeout).filter(|it| *it != DEFAULT_TIMEOUT);
                swap.timeout = swap.timeout.or(other);
            }
            _ => {}
        }
        if let Some(exec) = self.exec_mut() {
            for (resource, limit) in (0..).zip(defaults.limits) {
                let own = exec.limits.iter().any(|it| it.resource == resource);
                if let (false, Some((soft, hard))) = (own, limit) {
                    exec.limits.push(exec::Limit {
                        resource,
                        soft,
                        hard,
                    });
                }
            }
        }
        let kind = self.name.kind();
        self.resources.settle(kind, defaults);
    }

    fn exec_mut(&mut self) -> Option<&mut exec::Exec> {
        match &mut self.body {
            Body::Service(service) => Some(&mut service.exec),
            Body::Socket(socket) => Some(&mut socket.exec),
            Body::Mount(mount) => Some(&mut mount.exec),
            _ => None,
        }
    }

    fn attach_program(
        &mut self,
        source: &Source,
        assignment: &file::Assignment,
        program: &dyn Fn(usize) -> Option<String>,
    ) {
        let Body::Service(service) = &mut self.body else {
            return;
        };
        let Some(command) = service
            .commands(&assignment.key)
            .and_then(|list| list.last_mut())
        else {
            return;
        };
        if !program::store_path(&command.program)
            || !is_script_package(&command.program)
            || command.arguments.len() != 1
            || assignment
                .value
                .trim_start_matches(['-', '+', '!', '@', ':'])
                .split_whitespace()
                .next()
                != Some(&command.program)
        {
            return;
        }
        command.script = program(assignment.line)
            .and_then(|data| program::Program::decode(&data, &source.text, assignment.line))
            .map(std::rc::Rc::new);
    }

    fn read(
        &mut self,
        source: &Source,
        scope: &Scope<'_>,
        program: &dyn Fn(usize) -> Option<String>,
    ) {
        let (assignments, malformed) = file::parse(&source.text);
        let mut notices = Vec::new();
        for line in malformed {
            notices.push((
                NoticeKind::Invalid,
                line.line,
                String::new(),
                line.problem.to_string(),
            ));
        }
        let own = own_section(self.name.kind());
        // Slice delegation is available through the manager API. Ordinary
        // slice fragments still have no Delegate= setting.
        let managed = self.transient
            || [
                crate::load::RUNTIME_CONTROL,
                crate::load::PERSISTENT_CONTROL,
            ]
            .iter()
            .any(|dir| std::path::Path::new(&source.path).starts_with(dir));
        for assignment in assignments {
            let key = assignment.key.as_str();
            let section = assignment.section.as_str();
            let outcome = match section {
                "Unit" if key == "X-Epitaph-DefaultBarriers" => match assignment.value.as_str() {
                    "systemd" | "" => {
                        self.systemd_barriers = !assignment.value.is_empty();
                        Ok(Outcome::Applied)
                    }
                    _ => Err("expected systemd".into()),
                },
                // Leave other programs' extensions alone.
                _ if section.starts_with("X-") || key.starts_with("X-") => continue,
                "Unit" => self.set(key, &assignment.value, scope),
                "Install" => self.install(key, &assignment.value, scope),
                "Slice"
                    if own == Some("Slice")
                        && managed
                        && matches!(key, "Delegate" | "DelegateSubgroup") =>
                {
                    self.resources.set_delegation(key, &assignment.value)
                }
                _ if Some(section) == own => match self.set_own(key, &assignment.value, scope) {
                    Ok(Outcome::Unknown) => self.set_resources(key, &assignment.value, scope),
                    outcome => outcome,
                },
                _ => {
                    let text = format!("unknown section [{section}]");
                    notices.push((NoticeKind::Unknown, assignment.line, key.to_string(), text));
                    continue;
                }
            };
            let (kind, text) = match outcome {
                Ok(Outcome::Applied) => {
                    // A drop-in can change what the script was compiled for.
                    if section == "Service" && self.drop_ins.is_empty() && key.starts_with("Exec") {
                        self.attach_program(source, &assignment, program);
                    }
                    continue;
                }
                Ok(Outcome::Partly(text)) => (NoticeKind::Invalid, format!("{key}=: {text}")),
                Ok(Outcome::Unknown) => (
                    NoticeKind::Unknown,
                    format!("unknown key {key}= in section [{section}]"),
                ),
                Ok(Outcome::NotApplied) => {
                    (NoticeKind::NotApplied, format!("{key}= is not applied"))
                }
                Ok(Outcome::Refused(reason)) => {
                    self.load = Load::Bad(reason.clone());
                    (NoticeKind::Invalid, reason)
                }
                Err(reason) => {
                    let text = format!("{key}={}: {reason}", assignment.value);
                    if FAIL_CLOSED.contains(&key) {
                        self.load = Load::Bad(text.clone());
                    }
                    (NoticeKind::Invalid, text)
                }
            };
            notices.push((kind, assignment.line, key.to_string(), text));
        }
        self.notices
            .extend(notices.into_iter().map(|(kind, line, key, text)| Notice {
                kind,
                file: source.path.clone(),
                line,
                key,
                text,
            }));
    }

    /// The settings with no effect here, each once.
    pub fn not_applied(&self) -> Vec<&str> {
        let mut keys: Vec<&str> = self
            .notices
            .iter()
            .filter(|notice| notice.kind == NoticeKind::NotApplied)
            .map(|notice| notice.key.as_str())
            .collect();
        keys.sort_unstable();
        keys.dedup();
        keys
    }

    /// Whether this unit can be monitored by `systemd-oomd`.
    pub fn can_set_managed_oom(&self) -> bool {
        resources::can_set_managed_oom(self.name.kind()) && !matches!(self.body, Body::Provided)
    }

    pub fn deps(&self, dep: Dep) -> &[Name] {
        self.deps.get(&dep).map_or(&[], Vec::as_slice)
    }

    pub fn add_dep(&mut self, dep: Dep, name: Name) {
        if name == self.name {
            return;
        }
        let names = self.deps.entry(dep).or_default();
        if !names.contains(&name) {
            names.push(name);
        }
    }

    fn set(&mut self, key: &str, value: &str, scope: &Scope<'_>) -> Result<Outcome, String> {
        if let Some(dep) = Dep::setting(key) {
            // Unit names already contain their own escapes. Quotes are
            // literal here and a bad name does not hide later dependencies.
            let mut problems = Vec::new();
            for word in value.split_ascii_whitespace() {
                match scope.unit_name(word) {
                    Ok(name) => self.add_dep(dep, name),
                    Err(error) => problems.push(error),
                }
            }
            return Ok(if problems.is_empty() {
                Outcome::Applied
            } else {
                Outcome::Partly(problems.join(", "))
            });
        }
        for (prefix, list) in [
            ("Condition", &mut self.conditions),
            ("Assert", &mut self.asserts),
        ] {
            if let Some(test) = key.strip_prefix(prefix) {
                return condition(list, test, value, scope);
            }
        }
        match key {
            "Description" => self.description = scope.expand(value)?,
            "Documentation" => {
                if value.is_empty() {
                    self.documentation.clear();
                }
                for word in value.split_whitespace() {
                    self.documentation.push(scope.expand(word)?);
                }
            }
            "DefaultDependencies" => self.default_dependencies = flag(value)?,
            "RequiresMountsFor" | "WantsMountsFor" => {
                let mut paths = Vec::new();
                for word in words::split(value).map_err(|error| error.to_string())? {
                    let path = scope.expand(&word)?;
                    paths.push(normalize_path(&path).ok_or(format!("not a path: {path}"))?);
                }
                if key == "RequiresMountsFor" {
                    self.requires_mounts_for.extend(paths);
                } else {
                    self.wants_mounts_for.extend(paths);
                }
            }
            "StopWhenUnneeded" => self.stop_when_unneeded = flag(value)?,
            "RefuseManualStart" => self.refuse_manual_start = flag(value)?,
            "RefuseManualStop" => self.refuse_manual_stop = flag(value)?,
            "AllowIsolate" => self.allow_isolate = flag(value)?,
            "IgnoreOnIsolate" => self.ignore_on_isolate = flag(value)?,
            "SurviveFinalKillSignal" => self.survive_final_kill = flag(value)?,
            "OnFailureJobMode" => {
                self.on_failure_job_mode = JobMode::parse(value).ok_or("not a job mode")?;
            }
            "OnSuccessJobMode" => {
                self.on_success_job_mode = JobMode::parse(value).ok_or("not a job mode")?;
            }
            "JobTimeoutSec" => self.job_timeout = timeout(value)?,
            "JobRunningTimeoutSec" => self.job_running_timeout = Some(timeout(value)?),
            "JobTimeoutAction" => self.job_timeout_action = action(value)?,
            "StartLimitIntervalSec" | "StartLimitInterval" => {
                self.start_limit_interval = span(value)?;
            }
            "StartLimitBurst" => self.start_limit_burst = number(value, 0, i32::MAX)? as u32,
            "StartLimitAction" => self.start_limit_action = action(value)?,
            "FailureAction" => self.failure_action = action(value)?,
            "SuccessAction" => self.success_action = action(value)?,
            "SourcePath" => {
                self.source_path = match value {
                    "" => None,
                    _ => {
                        let path = scope.expand(value)?;
                        Some(normalize_path(&path).ok_or(format!("not a path: {path}"))?)
                    }
                };
            }
            "CollectMode" => {
                self.collect_failed = match value {
                    "inactive" => false,
                    "inactive-or-failed" => true,
                    _ => return Err("not a collection mode".into()),
                }
            }
            "DebugInvocation"
            | "FailureActionExitStatus"
            | "JobTimeoutRebootArgument"
            | "RebootArgument"
            | "SuccessActionExitStatus" => return Ok(Outcome::NotApplied),
            _ => return Ok(Outcome::Unknown),
        }
        Ok(Outcome::Applied)
    }

    fn install(&mut self, key: &str, value: &str, scope: &Scope<'_>) -> Result<Outcome, String> {
        let names = match key {
            "WantedBy" => &mut self.install.wanted_by,
            "RequiredBy" => &mut self.install.required_by,
            "UpheldBy" => &mut self.install.upheld_by,
            "Alias" => {
                if matches!(
                    self.name.kind(),
                    Kind::Mount | Kind::Automount | Kind::Swap | Kind::Slice | Kind::Scope
                ) {
                    return Err("this unit type cannot have aliases".into());
                }
                &mut self.install.alias
            }
            "Also" => {
                for word in
                    words::split_with(value, words::Syntax::Backslash).map_err(|e| e.to_string())?
                {
                    self.install.also.push(scope.unit_name(&word)?.to_string());
                }
                return Ok(Outcome::Applied);
            }
            "DefaultInstance" => {
                self.install.default_instance = Some(scope.expand(value)?);
                return Ok(Outcome::Applied);
            }
            _ => return Ok(Outcome::Unknown),
        };
        if value.is_empty() {
            names.clear();
        }
        for word in words::split_with(value, words::Syntax::Unquote).map_err(|e| e.to_string())? {
            names.push(scope.expand(&word)?);
        }
        Ok(Outcome::Applied)
    }

    fn set_own(&mut self, key: &str, value: &str, scope: &Scope<'_>) -> Result<Outcome, String> {
        match &mut self.body {
            Body::Service(service) => match key {
                // Where these stood before they moved to [Unit].
                "StartLimitInterval" | "StartLimitBurst" | "StartLimitAction" | "FailureAction" => {
                    self.set(key, value, scope)
                }
                _ => service.set(key, value, scope),
            },
            Body::Scope(config) => {
                match key {
                    "Slice" => config.slice = Some(scope.expand(value)?),
                    "TimeoutStopSec" => config.stop_timeout = span(value)?,
                    "RuntimeMaxSec" => config.runtime_max = span(value)?,
                    _ => return config.kill.set(key, value),
                }
                Ok(Outcome::Applied)
            }
            Body::Socket(socket) => socket.set(key, value, scope),
            Body::Timer(timer) => timer.set(key, value, scope),
            Body::Path(path) => path.set(key, value, scope),
            Body::Swap(swap) => swap.set(key, value, scope),
            Body::Mount(mount) => mount.set(key, value, scope),
            Body::Automount(automount) => automount.set(key, value, scope),
            Body::Provided | Body::Plain => Ok(Outcome::Unknown),
        }
    }

    /// Applies a setting of the unit's cgroup, if its type has one.
    fn set_resources(
        &mut self,
        key: &str,
        value: &str,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        let kind = self.name.kind();
        match kind {
            Kind::Slice if SLICE_NOT_APPLIED.contains(&key) => Ok(Outcome::NotApplied),
            Kind::Service | Kind::Scope | Kind::Socket | Kind::Slice => {
                self.resources.set(key, value, kind, scope)
            }
            // What mounts and unmounts runs in the manager's own group.
            Kind::Mount | Kind::Swap => match Resources::default().set(key, value, kind, scope)? {
                Outcome::Applied if !asks_nothing(value) => Ok(Outcome::NotApplied),
                outcome => Ok(outcome),
            },
            _ => Ok(Outcome::Unknown),
        }
    }

    /// What the processes that the manager starts for it run in.
    pub(crate) fn exec(&self) -> Option<&exec::Exec> {
        match &self.body {
            Body::Service(service) => Some(&service.exec),
            Body::Socket(socket) => Some(&socket.exec),
            _ => None,
        }
    }

    /// Finds what makes a unit unusable however its settings read alone.
    fn check(&mut self) {
        if self.load != Load::Loaded {
            return;
        }
        let var = |path: &String| path == "/var" || path.starts_with("/var/");
        let var_mounted = self.requires_mounts_for.iter().any(var)
            || self.wants_mounts_for.iter().any(var)
            || self
                .deps(Dep::After)
                .iter()
                .any(|name| name.as_str() == "var.mount");
        let exec = match &mut self.body {
            Body::Service(service) => Some(&mut service.exec),
            Body::Socket(socket) => Some(&mut socket.exec),
            _ => None,
        };
        if let Some(exec) = exec {
            exec.settle_streams();
            exec.settle_scheduling();
            exec.settle_sandbox(&self.name, self.default_dependencies, var_mounted);
            if exec.sandbox.private_devices && self.resources.devices.policy == DevicePolicy::Auto {
                self.resources.devices.policy = DevicePolicy::Closed;
            }
            if self.resources.devices.is_active() && exec.sandbox.protect_clock {
                self.resources.devices.allow.push(DeviceRule {
                    target: DeviceTarget::Char("rtc".to_string()),
                    access: DeviceAccess::from_bits(DeviceAccess::READ),
                });
            }
        }
        let is_service = matches!(self.body, Body::Service(_));
        let contradiction = match &self.body {
            Body::Service(service) => service.exec.contradiction(is_service),
            Body::Socket(socket) => socket.exec.contradiction(is_service),
            Body::Mount(mount) => mount.exec.contradiction(is_service),
            _ => None,
        }
        .or_else(|| {
            let (exec, kill) = match &self.body {
                Body::Service(service) => (&service.exec, &service.kill),
                Body::Socket(socket) => (&socket.exec, &socket.kill),
                Body::Mount(mount) => (&mount.exec, &mount.kill),
                _ => return None,
            };
            (exec.pam_name.is_some()
                && !matches!(
                    kill.mode,
                    service::KillMode::ControlGroup | service::KillMode::Mixed
                ))
            .then(|| {
                format!(
                    "PAMName= requires KillMode=control-group or mixed, not {}",
                    kill.mode.as_str()
                )
            })
        });
        let name = &self.name;
        let problem = match &mut self.body {
            _ if contradiction.is_some() => contradiction,
            Body::Service(service) => service.check(self.success_action),
            Body::Scope(_) => {
                (!self.transient).then(|| "scope units must be transient".to_string())
            }
            Body::Socket(socket) => socket.check(),
            Body::Timer(timer) => timer.check(),
            Body::Path(path) => path.check(),
            Body::Swap(swap) => swap.check(name),
            Body::Mount(mount) => match name.path() {
                _ if mount.what.is_empty() => Some("no What=".to_string()),
                Some(path) if path == mount.place => None,
                _ => Some(format!(
                    "Where={} does not match the unit name",
                    mount.place
                )),
            },
            Body::Automount(automount) => automount.check(name),
            Body::Provided | Body::Plain => None,
        };
        if let Some(problem) = problem {
            self.load = Load::Bad(problem);
        }
    }
}

impl Mount {
    fn set(&mut self, key: &str, value: &str, scope: &Scope<'_>) -> Result<Outcome, String> {
        match key {
            "What" => self.what = crate::generate::source(&scope.expand(value)?),
            "Where" => {
                let path = scope.expand(value)?;
                self.place = normalize_path(&path).ok_or("not an absolute path")?;
            }
            "Type" => self.kind = value.to_string(),
            "Options" => self.options = scope.expand(value)?,
            "TimeoutSec" => self.timeout = Some(timeout(value)?),
            "DirectoryMode" => {
                self.directory_mode = Some(value::mode(value).ok_or("not a file mode")?);
            }
            "SloppyOptions" | "LazyUnmount" | "ReadWriteOnly" | "ForceUnmount" => {
                return Ok(Outcome::NotApplied);
            }
            _ => return only_read(&mut self.kill, &mut self.exec, key, value, scope),
        }
        Ok(Outcome::Applied)
    }
}

/// Reads a setting of `systemd.exec(5)` or `systemd.kill(5)` for a mount or
/// swap unit. The manager makes the system calls of those itself, in a process
/// of its own that it ends with `SIGKILL`, so no such setting is applied. One
/// that keeps a service from loading is no more than that here: no program
/// would run with the wrong identity or files.
fn only_read(
    kill: &mut service::Kill,
    exec: &mut exec::Exec,
    key: &str,
    value: &str,
    scope: &Scope<'_>,
) -> Result<Outcome, String> {
    let before = (kill.clone(), exec.clone());
    let outcome = match kill.set(key, value)? {
        Outcome::Unknown => exec.set(key, value, scope)?,
        outcome => outcome,
    };
    let asks = !value.is_empty() && (&before.0, &before.1) != (&*kill, &*exec);
    Ok(match outcome {
        Outcome::Applied | Outcome::Partly(_) if asks => Outcome::NotApplied,
        Outcome::Refused(_) => Outcome::NotApplied,
        outcome => outcome,
    })
}

/// The section of a unit's type.
pub(crate) fn own_section(kind: Kind) -> Option<&'static str> {
    Some(match kind {
        Kind::Service => "Service",
        Kind::Socket => "Socket",
        Kind::Mount => "Mount",
        Kind::Automount => "Automount",
        Kind::Swap => "Swap",
        Kind::Timer => "Timer",
        Kind::Path => "Path",
        Kind::Slice => "Slice",
        Kind::Scope => "Scope",
        Kind::Target | Kind::Device => return None,
    })
}

const CONDITIONS: [&str; 32] = [
    "ACPower",
    "Architecture",
    "CPUFeature",
    "CPUPressure",
    "CPUs",
    "Capability",
    "ControlGroupController",
    "Credential",
    "DirectoryNotEmpty",
    "Environment",
    "FileIsExecutable",
    "FileNotEmpty",
    "Firmware",
    "FirstBoot",
    "Group",
    "Host",
    "IOPressure",
    "KernelCommandLine",
    "KernelModuleLoaded",
    "KernelVersion",
    "Memory",
    "MemoryPressure",
    "NeedsUpdate",
    "OSRelease",
    "PathExists",
    "PathExistsGlob",
    "PathIsDirectory",
    "PathIsMountPoint",
    "PathIsReadWrite",
    "PathIsSocket",
    "PathIsSymbolicLink",
    "Security",
];

/// How many units of a slice may start and run at once, which the manager does
/// not limit.
const SLICE_NOT_APPLIED: &[&str] = &[
    "ActivatingConcurrencyMax",
    "ConcurrencyHardMax",
    "ConcurrencySoftMax",
];

/// Whether this is the one script in a package with its name, as NixOS
/// writes them.
fn is_script_package(path: &str) -> bool {
    path.rsplit_once("/bin/").is_some_and(|(package, name)| {
        package
            .strip_suffix(name)
            .is_some_and(|rest| rest.ends_with('-'))
    })
}

fn condition(
    list: &mut Vec<Condition>,
    test: &str,
    value: &str,
    scope: &Scope<'_>,
) -> Result<Outcome, String> {
    let known = CONDITIONS.contains(&test)
        || ["User", "Virtualization", "PathIsEncrypted", "Version"].contains(&test);
    if !known {
        return Ok(Outcome::Unknown);
    }
    if value.is_empty() {
        list.clear();
        return Ok(Outcome::Applied);
    }
    let (triggering, rest) = match value.strip_prefix('|') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, value),
    };
    let (negated, rest) = match rest.strip_prefix('!') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, rest),
    };
    list.push(Condition {
        test: test.to_string(),
        argument: scope.expand(rest)?,
        negated,
        triggering,
    });
    Ok(Outcome::Applied)
}

pub(crate) fn flag(value: &str) -> Result<bool, String> {
    value::boolean(value).ok_or_else(|| "not a boolean".to_string())
}

pub(crate) fn span(value: &str) -> Result<Usec, String> {
    value::span(value).ok_or_else(|| "not a time span".to_string())
}

/// A span where 0 stands for no limit.
pub(crate) fn timeout(value: &str) -> Result<Usec, String> {
    span(value).map(|span| if span == 0 { INFINITY } else { span })
}

fn action(value: &str) -> Result<EmergencyAction, String> {
    EmergencyAction::parse(value).ok_or_else(|| "not an action".to_string())
}

pub(crate) fn number(value: &str, min: i32, max: i32) -> Result<i32, String> {
    value
        .parse()
        .ok()
        .filter(|number| (min..=max).contains(number))
        .ok_or_else(|| format!("not a number from {min} to {max}"))
}

/// Whether a value leaves a setting off, so that not applying it loses
/// nothing.
fn asks_nothing(value: &str) -> bool {
    value.is_empty()
        || value::boolean(value) == Some(false)
        || matches!(value, "inherit" | "default" | "auto" | "all" | "infinity")
}

/// Adds the words of `value` to a list; an empty value empties it.
pub(crate) fn list(list: &mut Vec<String>, value: &str, scope: &Scope<'_>) -> Result<(), String> {
    if value.is_empty() {
        list.clear();
    }
    for word in words::split(value).map_err(|error| error.to_string())? {
        list.push(scope.expand(&word)?);
    }
    Ok(())
}
