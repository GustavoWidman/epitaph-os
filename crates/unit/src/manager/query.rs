//! What the manager can be asked about its units, as `systemctl` shows it.

use super::service::Phase;
use super::{Active, Manager, Pid, State, UnitId};
use crate::config::exec::Stream;
use crate::config::resources::Resources;
use crate::config::{Body, Dep, Load};
use crate::load::Files;
use crate::name::{Kind, Name};
use crate::value::{format_span, Usec, INFINITY};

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

    /// The unit called `name`, if it was ever loaded.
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

    /// The unit whose main or control process `pid` is.
    pub fn owner(&self, pid: Pid) -> Option<UnitId> {
        self.units.iter().position(|entry| match &entry.state {
            State::Service(service) => service.main == Some(pid) || service.control == Some(pid),
            _ => false,
        })
    }

    pub fn invocation(&self, unit: UnitId) -> &str {
        &self.units[unit].invocation
    }

    /// Whether any job still holds up the programs of idle services.
    pub fn has_jobs(&self) -> bool {
        !self.jobs.is_empty()
    }

    /// Whether a running unit may take the console. An unknown console
    /// can be any terminal, and tty0 can be any virtual console.
    pub fn uses_console(&self, console: Option<&str>) -> bool {
        self.units.iter().any(|entry| {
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

    /// `running`, `starting`, `stopping` or `degraded`.
    pub fn system_state(&self) -> &'static str {
        let shutdown = self.find(&Name::new("shutdown.target"));
        let stopping = shutdown
            .is_some_and(|unit| self.units[unit].job.is_some() || self.active(unit).is_up());
        let failed = (0..self.units.len()).any(|unit| self.active(unit) == Active::Failed);
        if stopping {
            "stopping"
        } else if !self.jobs.is_empty() {
            "starting"
        } else if failed {
            "degraded"
        } else {
            "running"
        }
    }

    /// Every loaded unit, in name order.
    pub fn list(&self) -> Vec<UnitInfo> {
        let mut units: Vec<UnitInfo> = (0..self.units.len())
            .filter(|unit| self.names.contains_key(&self.units[*unit].unit.name))
            .map(|unit| self.info(unit))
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

    /// The properties of `systemctl show`.
    pub fn properties(&self, unit: UnitId) -> Vec<(&'static str, String)> {
        let entry = &self.units[unit];
        let config = &entry.unit;
        let info = self.info(unit);
        let flag = |value: bool| if value { "yes" } else { "no" }.to_string();
        let names = |names: &mut dyn Iterator<Item = &Name>| {
            names.map(Name::as_str).collect::<Vec<_>>().join(" ")
        };
        let mut all: Vec<(&'static str, String)> = Vec::new();

        if let (Body::Service(service), State::Service(state)) = (&config.body, &entry.state) {
            let pid = |pid: Option<Pid>| pid.unwrap_or(0).to_string();
            let (code, status) = match state.main_exit {
                Some(exit) => (
                    match exit.code() {
                        "exited" => "1",
                        "killed" => "2",
                        _ => "3",
                    },
                    match exit {
                        crate::value::Exit::Status(status) => status,
                        crate::value::Exit::Signal { signal, .. } => signal,
                    },
                ),
                None => ("0", 0),
            };
            all.extend([
                ("Type", service.kind.as_str().to_string()),
                ("Restart", service.restart.as_str().to_string()),
                ("PIDFile", service.pid_file.clone().unwrap_or_default()),
                ("RestartUSec", format_span(service.restart_delay)),
                ("TimeoutStartUSec", format_span(service.start_timeout())),
                ("TimeoutStopUSec", format_span(service.stop_timeout)),
                ("RuntimeMaxUSec", format_span(service.runtime_max)),
                ("WatchdogUSec", format_span(service.watchdog)),
                ("RemainAfterExit", flag(service.remain_after_exit)),
                ("KillMode", service.kill.mode.as_str().to_string()),
                ("KillSignal", service.kill.signal.to_string()),
                ("User", service.exec.user.clone().unwrap_or_default()),
                ("Group", service.exec.group.clone().unwrap_or_default()),
                ("MainPID", pid(state.main)),
                ("ControlPID", pid(state.control)),
                ("StatusText", state.status.clone().unwrap_or_default()),
                ("Result", state.outcome.as_str().to_string()),
                ("NRestarts", state.restarts.to_string()),
                ("ExecMainPID", pid(state.main.or(state.last_main))),
                (
                    "ExecMainStartTimestampMonotonic",
                    state.main_started.to_string(),
                ),
                (
                    "ExecMainExitTimestampMonotonic",
                    state.main_exited.to_string(),
                ),
                ("ExecMainCode", code.to_string()),
                ("ExecMainStatus", status.to_string()),
            ]);
        }
        if let (Body::Socket(socket), State::Socket(state)) = (&config.body, &entry.state) {
            let listen: Vec<String> = socket.listen.iter().map(ToString::to_string).collect();
            all.extend([
                ("Listen", listen.join(" ")),
                ("Accept", flag(socket.accept)),
                ("NAccepted", state.accepted.to_string()),
                ("NConnections", state.connections.to_string()),
                ("Result", state.result().to_string()),
            ]);
        }
        if matches!(
            config.name.kind(),
            Kind::Service | Kind::Socket | Kind::Slice
        ) {
            all.extend(limits(&config.resources));
            all.push(("ControlGroup", config.group_path()));
            if config.name.kind() != Kind::Slice {
                all.push(("Slice", config.slice().to_string()));
            }
        }
        if let Body::Mount(mount) = &config.body {
            all.extend([
                ("What", mount.what.clone()),
                ("Where", mount.place.clone()),
                ("Type", mount.kind.clone()),
                ("Options", mount.options.clone()),
            ]);
        }
        if let State::Timer(state) = &entry.state {
            all.extend([
                ("LastTriggerUSec", state.calendar_base().to_string()),
                (
                    "NextElapseUSecMonotonic",
                    state.monotonic.unwrap_or(0).to_string(),
                ),
                (
                    "NextElapseUSecRealtime",
                    state.next(self.clock).unwrap_or(0).to_string(),
                ),
            ]);
        }

        all.push(("Id", config.name.to_string()));
        let own = std::iter::once(&config.name);
        all.push(("Names", names(&mut own.chain(&config.aliases))));
        for dep in Dep::ALL {
            let related = self.edges(unit, dep);
            if !related.is_empty() {
                let mut related: Vec<&Name> =
                    related.iter().map(|other| self.name_of(*other)).collect();
                related.sort();
                all.push((dep.as_str(), names(&mut related.into_iter())));
            }
        }
        all.extend([
            ("Documentation", config.documentation.join(" ")),
            ("Description", config.description.clone()),
            ("LoadState", info.load.to_string()),
            ("ActiveState", info.active.as_str().to_string()),
            ("SubState", info.sub.to_string()),
            ("FragmentPath", config.source.clone().unwrap_or_default()),
            ("DropInPaths", config.drop_ins.join(" ")),
            (
                "CanStart",
                flag(!config.refuse_manual_start && config.load == Load::Loaded),
            ),
            ("CanStop", flag(!config.refuse_manual_stop)),
            ("CanReload", flag(self.can_reload(unit))),
            ("CanIsolate", flag(config.allow_isolate)),
            ("StopWhenUnneeded", flag(config.stop_when_unneeded)),
            ("DefaultDependencies", flag(config.default_dependencies)),
            ("ConditionResult", flag(entry.conditions == Some(true))),
            (
                "JobTimeoutUSec",
                match config.job_timeout {
                    INFINITY => "infinity".to_string(),
                    timeout => format_span(timeout),
                },
            ),
            ("Job", entry.job.unwrap_or(0).to_string()),
            ("InvocationID", entry.invocation.clone()),
            ("SettingsNotApplied", {
                let mut keys = config.not_applied();
                keys.extend_from_slice(&entry.refused);
                keys.sort_unstable();
                keys.dedup();
                keys.join(" ")
            }),
        ]);
        if let Load::Bad(problem) = &config.load {
            all.push(("LoadError", problem.clone()));
        }
        let times = entry.times;
        for (name, monotonic_name, clock) in [
            (
                "InactiveExitTimestamp",
                "InactiveExitTimestampMonotonic",
                times.inactive_exit,
            ),
            (
                "ActiveEnterTimestamp",
                "ActiveEnterTimestampMonotonic",
                times.active_enter,
            ),
            (
                "ActiveExitTimestamp",
                "ActiveExitTimestampMonotonic",
                times.active_exit,
            ),
            (
                "InactiveEnterTimestamp",
                "InactiveEnterTimestampMonotonic",
                times.inactive_enter,
            ),
        ] {
            all.push((name, timestamp(clock.realtime)));
            all.push((monotonic_name, clock.monotonic.to_string()));
        }
        all.sort_by_key(|(name, _)| *name);
        all.dedup_by_key(|(name, _)| *name);
        all
    }
}

fn limits(resources: &Resources) -> Vec<(&'static str, String)> {
    let limit = |limit: u64| match limit {
        INFINITY => "infinity".to_string(),
        limit => limit.to_string(),
    };
    let flag = |value: bool| if value { "yes" } else { "no" }.to_string();
    let delegated = resources.delegate.as_deref().unwrap_or_default();
    let delegated: Vec<&str> = delegated.iter().map(|it| it.as_str()).collect();
    vec![
        (
            "CPUWeight",
            match resources.cpu_weight {
                Some(weight) => weight.to_string(),
                None => "[not set]".to_string(),
            },
        ),
        ("CPUQuotaPerSecUSec", format_span(resources.cpu_quota)),
        ("CPUQuotaPeriodUSec", format_span(resources.cpu_period)),
        ("MemoryAccounting", flag(resources.memory_accounting)),
        ("MemoryHigh", limit(resources.memory_high)),
        ("MemoryMax", limit(resources.memory_max)),
        ("TasksAccounting", flag(resources.tasks_accounting)),
        ("TasksMax", limit(resources.tasks_max.unwrap_or(INFINITY))),
        (
            "DevicePolicy",
            resources.devices.policy.as_str().to_string(),
        ),
        ("OOMPolicy", resources.oom_policy().as_str().to_string()),
        ("Delegate", flag(resources.delegate.is_some())),
        ("DelegateControllers", delegated.join(" ")),
        (
            "DelegateSubgroup",
            resources.subgroup.clone().unwrap_or_default(),
        ),
    ]
}

fn timestamp(realtime: Usec) -> String {
    match realtime {
        0 => String::new(),
        realtime => crate::calendar::timestamp((realtime / crate::value::SEC) as i64),
    }
}
