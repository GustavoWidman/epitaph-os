//! Properties of the manager and of a loaded unit. The type interface
//! shares its cgroup properties with the other types that have a group.

use dbus::Value::{Bool, Struct, I32, U16, U32, U64};
use dbus::{Signature, Value};

use super::introspect::{specific, JOB, MANAGER, UNIT};
use super::path::{job_path, unit_path};
use super::Error;
use crate::config::networks::BindRule;
use crate::config::socket::Listen;
use crate::config::{Body, Dep, Load, Unit};
use crate::load::Files;
use crate::manager::{Active, Clock, Entry, JobId, JobState, Manager, State, UnitId};
use crate::name::Kind;
use crate::systemctl::Usage;
use crate::value::{Exit, INFINITY};
use crate::words::Environment;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    Manager,
    Unit(UnitId),
    Job(JobId),
}

/// The local tools print a subset of the bus properties and a few
/// additional diagnostics. Both views keep the same types until printing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum View {
    Bus,
    Show,
}

/// Measurements and settings kept by PID 1 outside the state machine.
/// An absent input leaves its properties out of GetAll.
#[derive(Default)]
pub struct Inputs<'a> {
    pub environment: Option<&'a Environment>,
    pub usage: Option<&'a Usage>,
    pub stored: Option<usize>,
}

#[derive(Debug, PartialEq)]
pub struct Property {
    pub name: &'static str,
    pub value: Value,
}

impl Property {
    /// Only these values come from the supervisor's measurement callback.
    pub(super) fn measured(key: &str) -> bool {
        key == Self::stored(0).name
            || Usage::default()
                .properties()
                .iter()
                .any(|(name, _)| *name == key)
    }

    pub(crate) fn stored(count: usize) -> Property {
        property("NFileDescriptorStore", U32(count as u32))
    }

    /// Even an empty array carries its element type in the value.
    pub fn signature(&self) -> Signature {
        Signature::of(std::slice::from_ref(&self.value)).expect("valid property type")
    }
}

fn property(name: &'static str, value: Value) -> Property {
    Property { name, value }
}

pub(super) fn string(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

fn strings(values: impl IntoIterator<Item = impl Into<String>>) -> Value {
    Value::Array("s".into(), values.into_iter().map(string).collect())
}

/// The last one set comes first, as in systemd.
fn bind_rules(rules: &[BindRule]) -> Value {
    let fields = |rule: &BindRule| {
        Struct(vec![
            I32(rule.family),
            I32(rule.protocol),
            U16(rule.ports),
            U16(rule.first),
        ])
    };
    Value::Array("(iiqq)".into(), rules.iter().rev().map(fields).collect())
}

impl<F: Files> Manager<F> {
    /// The entries of Properties.GetAll before wrapping each value in a
    /// variant. An empty interface selects all interfaces of the object.
    pub fn get_all(
        &self,
        object: Object,
        interface: &str,
        inputs: &Inputs<'_>,
    ) -> Result<Vec<Property>, Error> {
        self.bus_properties(object, interface, inputs, None)
    }

    /// Get can stop at the first group containing the requested property.
    /// GetAll, introspection and the local tools need every group.
    pub(super) fn bus_properties(
        &self,
        object: Object,
        interface: &str,
        inputs: &Inputs<'_>,
        key: Option<&str>,
    ) -> Result<Vec<Property>, Error> {
        let unit = match object {
            Object::Manager => {
                return match interface {
                    "" | MANAGER => Ok(self.manager_properties(inputs)),
                    _ => Err(Error::UnknownInterface),
                }
            }
            Object::Job(id) => {
                let job = self.jobs.get(&id).ok_or(Error::UnknownObject)?;
                if !matches!(interface, "" | JOB) {
                    return Err(Error::UnknownInterface);
                }
                let name = self.name_of(job.unit);
                return Ok(vec![
                    property("Id", U32(id)),
                    property(
                        "Unit",
                        Value::Struct(vec![string(name.as_str()), unit_path(name)]),
                    ),
                    property("JobType", string(job.kind.as_str())),
                    property("State", string(job.state.as_str())),
                ]);
            }
            Object::Unit(unit) => unit,
        };
        let entry = self.units.get(unit).ok_or(Error::UnknownObject)?;
        // An accepted connection's service loses its names when it ends.
        if self.find(&entry.unit.name) != Some(unit) {
            return Err(Error::UnknownObject);
        }
        let specific = specific(entry.unit.name.kind());
        let mut all = match interface {
            "" | UNIT => self.unit_properties(unit, View::Bus),
            name if name == specific => Vec::new(),
            _ => return Err(Error::UnknownInterface),
        };
        if interface.is_empty() || interface == specific {
            self.type_properties(unit, View::Bus, inputs, key, &mut all);
        }
        Ok(all)
    }

    pub(in crate::manager) fn type_properties(
        &self,
        unit: UnitId,
        view: View,
        inputs: &Inputs<'_>,
        key: Option<&str>,
        all: &mut Vec<Property>,
    ) {
        let entry = &self.units[unit];
        let kind = entry.unit.name.kind();
        match kind {
            Kind::Service => service(entry, view, all),
            Kind::Scope => {
                if let (Body::Scope(config), State::Scope(state)) = (&entry.unit.body, &entry.state)
                {
                    all.extend([
                        property("Result", string(state.outcome.as_str())),
                        property("KillMode", string(config.kill.mode.as_str())),
                        property("KillSignal", I32(config.kill.signal)),
                        property("SendSIGHUP", Bool(config.kill.send_sighup)),
                        property("TimeoutStopUSec", U64(config.stop_timeout)),
                        property("RuntimeMaxUSec", U64(config.runtime_max)),
                    ]);
                }
            }
            Kind::Socket => socket(entry, view, all),
            Kind::Timer => timer(entry, view, self.clock, all),
            Kind::Mount => mount(entry, all),
            Kind::Swap => {
                if let (Body::Swap(swap), State::Mount(state)) = (&entry.unit.body, &entry.state) {
                    all.extend([
                        property("What", string(&swap.what)),
                        property(
                            "Priority",
                            I32(state.priority.or(swap.priority).unwrap_or(-1)),
                        ),
                        property("Options", string(&swap.options)),
                        property(
                            "TimeoutUSec",
                            U64(swap
                                .timeout
                                .unwrap_or(crate::config::service::DEFAULT_TIMEOUT)),
                        ),
                        property("ControlPID", U32(state.control.unwrap_or(0) as u32)),
                        property("Result", string(state.outcome.as_str())),
                    ]);
                }
            }
            _ => {}
        }
        if key.is_some_and(|key| all.iter().any(|p| p.name == key)) {
            return;
        }
        if matches!(
            kind,
            Kind::Service | Kind::Scope | Kind::Socket | Kind::Slice
        ) || (matches!(kind, Kind::Mount | Kind::Swap) && view == View::Bus)
        {
            cgroup(&entry.unit, view, all);
            if let (Kind::Service, Some(count)) = (kind, inputs.stored) {
                all.push(Property::stored(count));
            }
            if let Some(usage) = inputs.usage {
                all.extend(
                    usage
                        .properties()
                        .into_iter()
                        .filter_map(|(name, value)| Some(property(name, value?))),
                );
            }
        }
    }

    pub(crate) fn summary(&self, view: View) -> [Property; 4] {
        // Count canonical entries without copying and sorting the unit list.
        let loaded = |&id: &UnitId| self.find(self.name_of(id)) == Some(id);
        let units = || self.units.iter().map(|(id, _)| id);
        // systemctl counts loaded units. The bus counts aliases too.
        let names = match view {
            View::Bus => self.names.len(),
            View::Show => units().filter(loaded).count(),
        };
        let failed = units()
            .filter(|&id| self.active(id) == Active::Failed)
            .filter(loaded)
            .count();
        [
            property("SystemState", string(self.system_state())),
            property("NFailedUnits", U32(failed as u32)),
            property("NNames", U32(names as u32)),
            property("NJobs", U32(self.jobs.len() as u32)),
        ]
    }

    fn manager_properties(&self, inputs: &Inputs<'_>) -> Vec<Property> {
        let mut all = Vec::from(self.summary(View::Bus));
        all.extend([
            // The systemd interface version, independent of the kernel release.
            property("Version", string("262")),
            property("Architecture", string(&self.loader.host().architecture)),
            // The manager reports its cgroup prefix without the trailing slash.
            property("ControlGroup", string("")),
            property("DefaultStandardOutput", string("journal")),
            property("UserspaceTimestamp", U64(self.startup.realtime)),
            property("UserspaceTimestampMonotonic", U64(self.startup.monotonic)),
        ]);
        if let Some(env) = inputs.environment {
            all.push(property(
                "Environment",
                strings(
                    self.service_environment(env)
                        .iter()
                        .map(|(key, value)| format!("{key}={value}")),
                ),
            ));
        }
        all
    }

    pub(in crate::manager) fn unit_properties(&self, unit: UnitId, view: View) -> Vec<Property> {
        let entry = &self.units[unit];
        let config = &entry.unit;
        let names = std::iter::once(&config.name).chain(&config.aliases);
        let job = match entry.job {
            Some(id) => Value::Struct(vec![U32(id), job_path(id)]),
            None => Value::Struct(vec![U32(0), Value::ObjectPath("/".into())]),
        };
        let invocation = match u128::from_str_radix(&entry.invocation, 16) {
            Ok(id) if entry.invocation.len() == 32 => id.to_be_bytes().to_vec(),
            _ => Vec::new(),
        };
        let load_error = match &config.load {
            Load::Loaded => ("", String::new()),
            Load::Bad(problem) => (Error::BadUnitSetting.name(), problem.clone()),
            Load::NotFound => (
                Error::NoSuchUnit.name(),
                format!("Unit {} not found.", config.name),
            ),
            Load::Masked => (
                Error::UnitMasked.name(),
                format!("Unit {} is masked.", config.name),
            ),
        };
        let mut all = vec![
            property("Id", string(config.name.as_str())),
            property("Names", strings(names.map(|name| name.as_str()))),
            property("Documentation", strings(&config.documentation)),
            property("Description", string(&config.description)),
            property("LoadState", string(config.load.as_str())),
            property("ActiveState", string(self.active(unit).as_str())),
            property("SubState", string(self.sub_state(unit))),
            property(
                "FragmentPath",
                string(config.source.as_deref().unwrap_or_default()),
            ),
            property("DropInPaths", strings(&config.drop_ins)),
            property(
                "CanStart",
                Bool(!config.refuse_manual_start && config.load == Load::Loaded),
            ),
            property("CanStop", Bool(!config.refuse_manual_stop)),
            property("CanReload", Bool(self.can_reload(unit))),
            property("CanIsolate", Bool(config.allow_isolate)),
            property("StopWhenUnneeded", Bool(config.stop_when_unneeded)),
            property("DefaultDependencies", Bool(config.default_dependencies)),
            property("ConditionResult", Bool(entry.conditions == Some(true))),
            property("JobTimeoutUSec", U64(config.job_timeout)),
            property("Job", job),
            property("InvocationID", Value::Bytes(invocation)),
        ];
        if view == View::Bus {
            all.extend([
                property("Following", string("")),
                property("Transient", Bool(config.transient)),
                property("RefuseManualStart", Bool(config.refuse_manual_start)),
                property("RefuseManualStop", Bool(config.refuse_manual_stop)),
            ]);
        } else {
            let mut keys = config.not_applied();
            keys.extend_from_slice(&entry.refused);
            keys.sort_unstable();
            keys.dedup();
            all.push(property("SettingsNotApplied", strings(keys)));
        }
        if view == View::Bus || matches!(config.load, Load::Bad(_)) {
            all.push(property(
                "LoadError",
                Value::Struct(vec![string(load_error.0), string(load_error.1)]),
            ));
        }
        for dep in Dep::ALL {
            let mut related: Vec<_> = self
                .edges(unit, dep)
                .iter()
                .map(|&other| self.name_of(other).as_str())
                .collect();
            if view == View::Show && related.is_empty() {
                continue;
            }
            related.sort_unstable();
            all.push(property(dep.as_str(), strings(related)));
        }
        let times = entry.times;
        for (wall, mono, time) in [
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
            all.push(property(wall, U64(time.realtime)));
            all.push(property(mono, U64(time.monotonic)));
        }
        all
    }
}

fn service(entry: &Entry, view: View, all: &mut Vec<Property>) {
    let (Body::Service(service), State::Service(state)) = (&entry.unit.body, &entry.state) else {
        return;
    };
    if view == View::Bus || service.bus_name.is_some() {
        all.push(property(
            "BusName",
            string(service.bus_name.as_deref().unwrap_or_default()),
        ));
    }
    // waitid's CLD_EXITED, CLD_KILLED and CLD_DUMPED.
    let (code, status) = match state.main_exit {
        None => (0, 0),
        Some(Exit::Status(status)) => (1, status),
        Some(Exit::Signal { signal, core }) => (if core { 3 } else { 2 }, signal),
    };
    all.extend([
        property("Type", string(service.kind.as_str())),
        property("Restart", string(service.restart.as_str())),
        property(
            "PIDFile",
            string(service.pid_file.as_deref().unwrap_or_default()),
        ),
        property("RestartUSec", U64(service.restart_delay)),
        property("TimeoutStartUSec", U64(service.start_timeout())),
        property("TimeoutStopUSec", U64(service.stop_timeout)),
        property("RuntimeMaxUSec", U64(service.runtime_max)),
        property("WatchdogUSec", U64(service.watchdog)),
        property("RemainAfterExit", Bool(service.remain_after_exit)),
        property("KillMode", string(service.kill.mode.as_str())),
        property("KillSignal", I32(service.kill.signal)),
        property(
            "User",
            string(service.exec.user.as_deref().unwrap_or_default()),
        ),
        property(
            "Group",
            string(service.exec.group.as_deref().unwrap_or_default()),
        ),
        property(
            "PAMName",
            string(service.exec.pam_name.as_deref().unwrap_or_default()),
        ),
        property("MainPID", U32(state.main.unwrap_or(0) as u32)),
        property("ControlPID", U32(state.control.unwrap_or(0) as u32)),
        property(
            "StatusText",
            string(state.status.as_deref().unwrap_or_default()),
        ),
        property("Result", string(state.outcome.as_str())),
        property("NRestarts", U32(state.restarts)),
        property(
            "ExecMainPID",
            U32(state.main.or(state.last_main).unwrap_or(0) as u32),
        ),
        property("ExecMainStartTimestampMonotonic", U64(state.main_started)),
        property("ExecMainExitTimestampMonotonic", U64(state.main_exited)),
        property("ExecMainCode", I32(code)),
        property("ExecMainStatus", I32(status)),
    ]);
}

fn socket(entry: &Entry, view: View, all: &mut Vec<Property>) {
    let (Body::Socket(socket), State::Socket(state)) = (&entry.unit.body, &entry.state) else {
        // One the manager provides has no addresses of its own, and
        // `list-sockets` asks for them of every socket.
        if view == View::Bus {
            all.push(property("Listen", Value::Array("(ss)".into(), Vec::new())));
        }
        return;
    };
    if view == View::Bus {
        all.push(property("NRefused", U32(state.refused)));
    }
    let listen = socket.listen.iter().map(|address| {
        let kind = match address {
            Listen::Stream(_) => "Stream",
            Listen::Datagram(_) => "Datagram",
            Listen::Sequential(_) => "SequentialPacket",
            Listen::Fifo(_) => "FIFO",
            Listen::Special(_) => "Special",
            Listen::Netlink { .. } => "Netlink",
        };
        Value::Struct(vec![string(kind), string(address.to_string())])
    });
    all.extend([
        property("Listen", Value::Array("(ss)".into(), listen.collect())),
        property("Accept", Bool(socket.accept)),
        property("NAccepted", U32(state.accepted as u32)),
        property("NConnections", U32(state.connections)),
        property("Result", string(state.result())),
    ]);
}

fn timer(entry: &Entry, view: View, clock: Clock, all: &mut Vec<Property>) {
    let State::Timer(state) = &entry.state else {
        return;
    };
    // show projects the earliest deadline on either clock onto realtime
    // and prints the calendar base until the first elapse.
    let (last, next) = match view {
        View::Bus => {
            all.push(property(
                "LastTriggerUSecMonotonic",
                U64(state.last_monotonic),
            ));
            (state.last_trigger.unwrap_or(0), state.realtime)
        }
        View::Show => (state.calendar_base(), state.next(clock)),
    };
    all.extend([
        property("LastTriggerUSec", U64(last)),
        property("NextElapseUSecMonotonic", U64(state.monotonic.unwrap_or(0))),
        property("NextElapseUSecRealtime", U64(next.unwrap_or(0))),
    ]);
}

fn mount(entry: &Entry, all: &mut Vec<Property>) {
    let (Body::Mount(mount), State::Mount(state)) = (&entry.unit.body, &entry.state) else {
        return;
    };
    all.extend([
        property("What", string(&mount.what)),
        property("Where", string(&mount.place)),
        property("Type", string(&mount.kind)),
        property("Options", string(&mount.options)),
        property("ControlPID", U32(state.control.unwrap_or(0) as u32)),
        property("Result", string(state.outcome.as_str())),
    ]);
}

fn cgroup(config: &Unit, view: View, all: &mut Vec<Property>) {
    let resources = &config.resources;
    let delegated = resources.delegate.as_deref().unwrap_or_default();
    let moom = &resources.managed_oom;
    all.extend([
        property("ControlGroup", string(config.group_path())),
        property("CPUWeight", U64(resources.cpu_weight.unwrap_or(INFINITY))),
        property("CPUQuotaPerSecUSec", U64(resources.cpu_quota)),
        property("CPUQuotaPeriodUSec", U64(resources.cpu_period)),
        property("MemoryAccounting", Bool(resources.memory_accounting)),
        property(
            "MemoryPressureWatch",
            string(resources.memory_pressure.watch.as_str()),
        ),
        property(
            "MemoryPressureThresholdUSec",
            U64(resources.memory_pressure.threshold),
        ),
        property(
            "CPUPressureWatch",
            string(resources.cpu_pressure.watch.as_str()),
        ),
        property(
            "CPUPressureThresholdUSec",
            U64(resources.cpu_pressure.threshold),
        ),
        property(
            "IOPressureWatch",
            string(resources.io_pressure.watch.as_str()),
        ),
        property(
            "IOPressureThresholdUSec",
            U64(resources.io_pressure.threshold),
        ),
        property("MemoryHigh", U64(resources.memory_high)),
        property("MemoryMax", U64(resources.memory_max)),
        property("MemorySwapMax", U64(resources.memory_swap_max)),
        property("TasksAccounting", Bool(resources.tasks_accounting)),
        property("TasksMax", U64(resources.tasks_max.unwrap_or(INFINITY))),
        property("SocketBindAllow", bind_rules(&resources.binds.allow)),
        property("SocketBindDeny", bind_rules(&resources.binds.deny)),
        property(
            "RestrictNetworkInterfaces",
            Struct(vec![
                Bool(resources.interfaces.allow),
                strings(resources.interfaces.names.iter().map(String::as_str)),
            ]),
        ),
        property("DevicePolicy", string(resources.devices.policy.as_str())),
        property("Delegate", Bool(resources.delegate.is_some())),
        property(
            "DelegateControllers",
            strings(delegated.iter().map(|it| it.as_str())),
        ),
        property(
            "DelegateSubgroup",
            string(resources.subgroup.as_deref().unwrap_or_default()),
        ),
        property("ManagedOOMSwap", string(moom.swap.as_str())),
        property(
            "ManagedOOMMemoryPressure",
            string(moom.memory_pressure.as_str()),
        ),
        property(
            "ManagedOOMMemoryPressureLimit",
            U32(moom.memory_pressure_limit),
        ),
        property(
            "ManagedOOMMemoryPressureDurationUSec",
            U64(moom.memory_pressure_duration),
        ),
        property("ManagedOOMPreference", string(moom.preference.as_str())),
        property("OOMRules", strings(&moom.rules)),
    ]);
    if config.name.kind() != Kind::Slice {
        all.push(property("Slice", string(config.slice().as_str())));
    } else if view == View::Bus {
        let parent = config.parent_slice();
        all.push(property(
            "Slice",
            string(parent.as_ref().map_or("", |name| name.as_str())),
        ));
    }
    if view == View::Show || matches!(config.name.kind(), Kind::Service | Kind::Scope) {
        all.push(property(
            "OOMPolicy",
            string(resources.oom_policy().as_str()),
        ));
    }
}

impl Usage {
    /// Keep missing counters in their positions for the local tool.
    pub(crate) fn properties(&self) -> [(&'static str, Option<Value>); 4] {
        [
            ("CPUUsageNSec", self.cpu.map(|cpu| cpu.saturating_mul(1000))),
            ("MemoryCurrent", self.memory),
            ("MemoryPeak", self.memory_peak),
            ("TasksCurrent", self.tasks),
        ]
        .map(|(name, value)| (name, value.map(U64)))
    }
}

impl JobState {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Waiting => "waiting",
        }
    }
}
