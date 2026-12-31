//! Properties of the manager and of a loaded unit.
//!
//! Each interface is a list of tables whose rows say a property's name, its
//! type and how to read it. `Get`, `GetAll`, introspection, the change signals
//! and `systemctl show` all go through [`Reader`], so none of them can know a
//! property that another does not. Nothing is worked out before it is asked for.

use std::collections::BTreeSet;

use dbus::Value::{Bool, Struct, I32, U16, U32, U64};
use dbus::{Signature, Value};

use super::execution;
use super::introspect::{specific, JOB, LOG_CONTROL, MANAGER, UNIT};
use super::path::{job_path, unit_path};
use super::Error;
use crate::config::exec::{Command, Exec, Privileges, Stream};
use crate::config::networks::BindRule;
use crate::config::service::{Kill, Service, DEFAULT_TIMEOUT};
use crate::config::socket::{Listen, Socket};
use crate::config::trigger::Timer;
use crate::config::{Automount, Body, Condition, Dep, Load, Mount, ScopeConfig, Swap, Unit};
use crate::load::Files;
use crate::manager::automount::AutomountState;
use crate::manager::clean::Resource;
use crate::manager::job::Job;
use crate::manager::mount::MountState;
use crate::manager::runs::Run;
use crate::manager::scope::ScopeState;
use crate::manager::service::{self, ServiceState};
use crate::manager::socket::{self, SocketState};
use crate::manager::trigger::TimerState;
use crate::manager::{
    Active, Boot, Clock, InheritedLimits, JobId, JobState, Manager, State, UnitId,
};
use crate::name::Kind;
use crate::specifier::Host;
use crate::systemctl::Usage;
use crate::value::{mask_of, Exit, ExitSet, INFINITY, SEC};
use crate::watchdog::{self, Ping};
use crate::words::Environment;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    Manager,
    Unit(UnitId),
    Job(JobId),
    LogControl,
}

/// Measurements and settings kept by PID 1 outside the state machine.
/// An absent input leaves its properties out of GetAll.
#[derive(Default)]
pub struct Inputs<'a> {
    pub environment: Option<&'a Environment>,
    pub usage: Option<&'a Usage>,
    pub stored: Option<usize>,
    /// The user and the group the unit's processes run as.
    pub owner: [Option<u32>; 2],
}

#[derive(Debug, PartialEq)]
pub struct Property {
    pub name: &'static str,
    /// The type its table gives it.
    pub(in crate::manager) kind: &'static str,
    pub value: Value,
}

impl Property {
    /// Whether one of them is from the supervisor's measurement callback.
    pub(crate) fn measured(wanted: Wanted<'_>) -> bool {
        USAGE.iter().any(|row| wanted.names(row.name))
            || STORED.iter().any(|row| wanted.names(row.name))
    }

    /// The type of the value. Even an empty array carries that of its elements.
    pub fn signature(&self) -> Signature {
        Signature::of(std::slice::from_ref(&self.value)).expect("valid property type")
    }
}

/// Which properties a caller asks for.
#[derive(Clone, Copy)]
pub(crate) enum Wanted<'a> {
    All,
    Named(&'a [String]),
    /// Those that `PropertiesChanged` carries.
    Changing,
}

impl Wanted<'_> {
    pub fn names(self, name: &str) -> bool {
        match self {
            Wanted::Named(names) => names.iter().any(|wanted| wanted == name),
            Wanted::All | Wanted::Changing => true,
        }
    }
}

/// A property that is read from an `A` and a `B`, such as a unit's settings
/// and its state.
pub(super) struct Row<A: 'static, B: 'static = ()> {
    name: &'static str,
    kind: &'static str,
    /// `PropertiesChanged` carries it.
    changes: bool,
    read: fn(&A, &B) -> Value,
}

pub(super) type Table<A, B = ()> = &'static [Row<A, B>];

pub(super) const fn row<A, B>(
    name: &'static str,
    kind: &'static str,
    read: fn(&A, &B) -> Value,
) -> Row<A, B> {
    Row {
        name,
        kind,
        changes: false,
        read,
    }
}

/// A row for what changes while a unit runs.
const fn live<A, B>(
    name: &'static str,
    kind: &'static str,
    read: fn(&A, &B) -> Value,
) -> Row<A, B> {
    Row {
        name,
        kind,
        changes: true,
        read,
    }
}

/// Collects what is wanted from the tables of an object.
struct Reader<'a> {
    wanted: Wanted<'a>,
    found: Vec<Property>,
}

impl<'a> Reader<'a> {
    fn new(wanted: Wanted<'a>) -> Self {
        Reader {
            wanted,
            found: Vec::new(),
        }
    }

    fn read<A, B>(&mut self, table: Table<A, B>, a: &A, b: &B) {
        for row in table {
            let wanted = match self.wanted {
                Wanted::Changing => row.changes,
                wanted => wanted.names(row.name),
            };
            if wanted {
                let property = Property {
                    name: row.name,
                    kind: row.kind,
                    value: (row.read)(a, b),
                };
                debug_assert_eq!(property.signature().as_str(), row.kind, "{}", row.name);
                self.found.push(property);
            }
        }
    }
}

pub(super) fn string(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

/// A set of CPUs or memory nodes, which are in order.
fn cpus(cpus: &[u32]) -> Value {
    Value::Bytes(mask_of(cpus))
}

/// The empty string stands for what is not set.
pub(super) fn optional(value: Option<&str>) -> Value {
    string(value.unwrap_or_default())
}

/// The number 0 stands for no process.
fn process(pid: Option<crate::manager::Pid>) -> Value {
    U32(pid.unwrap_or(0) as u32)
}

pub(super) fn strings(values: impl IntoIterator<Item = impl Into<String>>) -> Value {
    Value::Array("s".into(), values.into_iter().map(string).collect())
}

/// The last one set comes first, as in systemd.
pub(super) fn bind_rules(rules: &[BindRule]) -> Value {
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

/// `UID` and `GID` of a unit whose processes run as nobody in particular.
pub(in crate::manager) const NOBODY: u32 = u32::MAX;

fn read_exec(exec: &Exec, host: &Host, inherited: &InheritedLimits, reader: &mut Reader<'_>) {
    reader.read(execution::CORE_DUMPS, exec, &host.coredump_filter);
    reader.read(execution::LIMIT_PROPERTIES, exec, inherited);
    for table in [
        execution::EXEC,
        execution::SWITCHES,
        execution::DIRECTORIES,
        execution::DIRECTORY_LINKS,
    ] {
        reader.read(table, exec, &());
    }
}

fn has_cgroup(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Service | Kind::Scope | Kind::Socket | Kind::Slice | Kind::Mount | Kind::Swap
    )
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
        self.bus_properties(object, interface, inputs, Wanted::All)
    }

    pub(super) fn bus_properties(
        &self,
        object: Object,
        interface: &str,
        inputs: &Inputs<'_>,
        wanted: Wanted<'_>,
    ) -> Result<Vec<Property>, Error> {
        let known = |own: &[&str]| match interface.is_empty() || own.contains(&interface) {
            true => Ok(()),
            false => Err(Error::UnknownInterface),
        };
        let mut reader = Reader::new(wanted);
        match object {
            Object::LogControl => {
                known(&[LOG_CONTROL])?;
                reader.read(Self::LOG_CONTROL, self, &());
            }
            Object::Manager => {
                known(&[MANAGER])?;
                reader.read(Self::SUMMARY, self, &());
                reader.read(Self::MANAGER, self, &());
                reader.read(Self::DEFAULTS, self, &());
                reader.read(execution::DEFAULT_LIMITS, &self.default_limits(), &());
                reader.read(Self::LOG_CONTROL, self, &());
                reader.read(BOOT, &self.boot, &());
                reader.read(WATCHDOG, &self.ping, &());
                reader.read(Self::WATCHDOG, self, &());
                reader.read(REBOOTS, &(), &());
                if let Some(environment) = inputs.environment {
                    reader.read(Self::ENVIRONMENT, self, environment);
                }
            }
            Object::Job(id) => {
                let job = self.jobs.get(&id).ok_or(Error::UnknownObject)?;
                known(&[JOB])?;
                reader.read(Self::JOB, self, &id);
                reader.read(JOB_STATE, job, &());
            }
            Object::Unit(unit) => {
                let entry = self.units.get(unit).ok_or(Error::UnknownObject)?;
                // An accepted connection's service loses its names when it ends.
                if self.find(&entry.unit.name) != Some(unit) {
                    return Err(Error::UnknownObject);
                }
                let specific = specific(entry.unit.name.kind());
                known(&[UNIT, specific])?;
                if interface != specific {
                    reader.read(Self::UNIT, self, &unit);
                }
                if interface != UNIT {
                    self.read_specific(unit, &mut reader);
                    self.read_measured(unit, inputs, &mut reader);
                }
            }
        }
        Ok(reader.found)
    }

    /// What `PropertiesChanged` says of one interface of a unit. The final
    /// change can come after the unit's name left the lookup table.
    pub(super) fn changes(&self, unit: UnitId, interface: &str) -> Vec<Property> {
        let mut reader = Reader::new(Wanted::Changing);
        match interface {
            UNIT => reader.read(Self::UNIT, self, &unit),
            _ => self.read_specific(unit, &mut reader),
        }
        reader.found
    }

    /// Every property of a unit and what only the local tools print, by name,
    /// and then the measurements.
    pub(crate) fn show_properties(
        &self,
        unit: UnitId,
        inputs: &Inputs<'_>,
        wanted: Wanted<'_>,
    ) -> Vec<Property> {
        let mut reader = Reader::new(wanted);
        reader.read(Self::UNIT, self, &unit);
        reader.read(Self::DIAGNOSTICS, self, &unit);
        self.read_specific(unit, &mut reader);
        reader.found.sort_unstable_by_key(|property| property.name);
        self.read_measured(unit, inputs, &mut reader);
        reader.found
    }

    /// Reads the tables of the interface that the unit's type has. It shares
    /// those of its cgroup with the other types that have one.
    fn read_specific(&self, unit: UnitId, reader: &mut Reader<'_>) {
        let entry = &self.units[unit];
        let kind = entry.unit.name.kind();
        match (&entry.unit.body, &entry.state) {
            (Body::Service(service), State::Service(state)) => {
                reader.read(SERVICE, service, state);
                reader.read(SERVICE_COMMANDS, service, state);
                read_exec(&service.exec, self.loader.host(), &self.inherited, reader);
                reader.read(KILL, &service.kill, &());
            }
            (Body::Scope(scope), State::Scope(state)) => {
                reader.read(SCOPE, scope, state);
                reader.read(KILL, &scope.kill, &());
            }
            (Body::Socket(socket), State::Socket(state)) => {
                reader.read(ADDRESSES, &socket.listen, &());
                reader.read(SOCKET, socket, state);
                reader.read(SOCKET_COMMANDS, socket, state);
                read_exec(&socket.exec, self.loader.host(), &self.inherited, reader);
            }
            // One the manager provides has no addresses of its own, and
            // `list-sockets` asks for them of every socket.
            _ if kind == Kind::Socket => {
                reader.read(ADDRESSES, &Vec::new(), &());
                reader.read(PROVIDED, &(), &());
            }
            (Body::Timer(timer), State::Timer(state)) => {
                reader.read(TIMER, timer, &());
                reader.read(Self::TIMERS, self, &unit);
                reader.read(TIMES, state, &());
            }
            (Body::Mount(mount), State::Mount(state)) => reader.read(MOUNT, mount, state),
            (Body::Automount(automount), State::Automount(state)) => {
                reader.read(AUTOMOUNT, automount, state);
            }
            (Body::Swap(swap), State::Mount(state)) => reader.read(SWAP, swap, state),
            _ => {}
        }
        if has_cgroup(kind) {
            reader.read(CGROUP, &entry.unit, &());
            reader.read(execution::FILTERS, &entry.unit, &entry.refused);
        }
        if matches!(kind, Kind::Service | Kind::Scope) {
            reader.read(OOM_POLICY, &entry.unit, &());
        }
    }

    /// What the supervisor knows of a unit whose type has a cgroup.
    fn read_measured(&self, unit: UnitId, inputs: &Inputs<'_>, reader: &mut Reader<'_>) {
        let kind = self.name_of(unit).kind();
        if matches!(
            kind,
            Kind::Service | Kind::Socket | Kind::Mount | Kind::Swap
        ) {
            reader.read(OWNER, &inputs.owner, &());
        }
        if let (Kind::Service, Some(count)) = (kind, inputs.stored) {
            reader.read(STORED, &count, &());
        }
        if let (true, Some(usage)) = (has_cgroup(kind), inputs.usage) {
            reader.read(USAGE, usage, &());
        }
    }

    /// The manager's state as `systemctl show` prints it. It counts loaded
    /// units, where the bus counts their aliases too.
    pub(crate) fn summary(&self) -> Vec<Property> {
        let mut reader = Reader::new(Wanted::All);
        reader.read(Self::SUMMARY, self, &());
        reader.read(Self::DEFAULTS, self, &());
        reader.read(execution::DEFAULT_LIMITS, &self.default_limits(), &());
        reader.read(WATCHDOG, &self.ping, &());
        reader.read(Self::WATCHDOG, self, &());
        let loaded = self.canonical().count();
        reader.read(LOADED, &loaded, &());
        reader.found
    }

    /// The canonical entries, without copying and sorting the unit list.
    fn canonical(&self) -> impl Iterator<Item = UnitId> + '_ {
        self.units
            .iter()
            .map(|(id, _)| id)
            .filter(|&id| self.find(self.name_of(id)) == Some(id))
    }

    fn linked(&self, unit: UnitId, dep: Dep) -> Value {
        let mut names: Vec<_> = self
            .edges(unit, dep)
            .iter()
            .map(|&other| self.name_of(other).as_str())
            .collect();
        names.sort_unstable();
        strings(names)
    }

    const SUMMARY: Table<Self> = &[
        row("SystemState", "s", |m, _| string(m.system_state())),
        row("NFailedUnits", "u", |m, _| {
            let failed = |&id: &UnitId| m.active(id) == Active::Failed;
            U32(m.canonical().filter(failed).count() as u32)
        }),
        row("NJobs", "u", |m, _| U32(m.jobs.len() as u32)),
    ];

    const MANAGER: Table<Self> = &[
        row("NNames", "u", |m, _| U32(m.names.len() as u32)),
        // The systemd interface version, independent of the kernel release.
        row("Version", "s", |_, _| string("262")),
        row("Architecture", "s", |m, _| {
            string(&m.loader.host().architecture)
        }),
        row("Virtualization", "s", |m, _| {
            string(m.loader.host().virtualization)
        }),
        // The manager reports its cgroup prefix without the trailing slash.
        row("ControlGroup", "s", |_, _| string("")),
        row("DefaultStandardOutput", "s", |m, _| {
            match &m.loader.defaults().stdout {
                Stream::Inherit => string("journal"),
                other => execution::stream_name(other),
            }
        }),
    ];

    /// The time that the end of a restart may take, or 0 if nothing bounds it.
    const WATCHDOG: Table<Self> = &[row("RebootWatchdogUSec", "t", |m, _| {
        let seconds = m.watchdog.end(true);
        U64(seconds.map_or(0, |seconds| u64::from(seconds) * SEC))
    })];

    /// What units have of the manager.
    const DEFAULTS: Table<Self> = &[
        row("DefaultStandardError", "s", |m, _| {
            execution::stream_name(&m.loader.defaults().stderr)
        }),
        row("DefaultTimerAccuracyUSec", "t", |m, _| {
            U64(m.loader.defaults().accuracy)
        }),
        row("DefaultTimeoutStartUSec", "t", |m, _| {
            U64(m.loader.defaults().start_timeout)
        }),
        row("DefaultTimeoutStopUSec", "t", |m, _| {
            U64(m.loader.defaults().stop_timeout)
        }),
        row("DefaultTimeoutAbortUSec", "t", |m, _| {
            let defaults = m.loader.defaults();
            U64(defaults.abort_timeout.unwrap_or(defaults.stop_timeout))
        }),
        row("DefaultDeviceTimeoutUSec", "t", |m, _| {
            U64(m.loader.defaults().device_timeout)
        }),
        row("DefaultRestartUSec", "t", |m, _| {
            U64(m.loader.defaults().restart_delay)
        }),
        row("DefaultStartLimitIntervalUSec", "t", |m, _| {
            U64(m.loader.defaults().start_limit_interval)
        }),
        row("DefaultStartLimitBurst", "u", |m, _| {
            U32(m.loader.defaults().start_limit_burst)
        }),
        row("DefaultIOAccounting", "b", |m, _| {
            Bool(m.loader.defaults().io_accounting)
        }),
        row("DefaultIPAccounting", "b", |_, _| Bool(false)),
        row("DefaultMemoryAccounting", "b", |m, _| {
            Bool(m.loader.defaults().memory_accounting)
        }),
        row("DefaultTasksAccounting", "b", |m, _| {
            Bool(m.loader.defaults().tasks_accounting)
        }),
        row("DefaultTasksMax", "t", |m, _| {
            U64(m.loader.defaults().tasks_max.unwrap_or(INFINITY))
        }),
        row("DefaultOOMPolicy", "s", |m, _| {
            string(m.loader.defaults().oom_policy.as_str())
        }),
        row("DefaultOOMScoreAdjust", "i", |m, _| {
            I32(m.loader.defaults().oom_score_adjust.unwrap_or(0))
        }),
    ];

    const LOG_CONTROL: Table<Self> = &[row("LogLevel", "s", |m, _| string(m.log_level_name()))];

    const ENVIRONMENT: Table<Self, Environment> = &[row("Environment", "as", |m, given| {
        strings(
            m.service_environment(given)
                .iter()
                .map(|(key, value)| format!("{key}={value}")),
        )
    })];

    const JOB: Table<Self, JobId> = &[
        row("Id", "u", |_, id| U32(*id)),
        row("Unit", "(so)", |m, id| {
            let name = m.name_of(m.jobs[id].unit);
            Struct(vec![string(name.as_str()), unit_path(name)])
        }),
    ];

    const UNIT: Table<Self, UnitId> = &[
        row("Id", "s", |m, id| string(m.name_of(*id).as_str())),
        row("Names", "as", |m, id| {
            let config = m.config(*id);
            let names = std::iter::once(&config.name).chain(&config.aliases);
            strings(names.map(|name| name.as_str()))
        }),
        row("Following", "s", |_, _| string("")),
        row("Documentation", "as", |m, id| {
            strings(&m.config(*id).documentation)
        }),
        row("Description", "s", |m, id| {
            string(&m.config(*id).description)
        }),
        live("LoadState", "s", |m, id| {
            string(m.config(*id).load.as_str())
        }),
        live("ActiveState", "s", |m, id| string(m.active(*id).as_str())),
        live("SubState", "s", |m, id| string(m.sub_state(*id))),
        live("FreezerState", "s", |m, id| string(m.freezer_state(*id))),
        row("CanFreeze", "b", |m, id| Bool(m.can_freeze(*id))),
        row("FragmentPath", "s", |m, id| {
            optional(m.config(*id).source.as_deref())
        }),
        row("SourcePath", "s", |m, id| {
            optional(m.config(*id).source_path.as_deref())
        }),
        row("DropInPaths", "as", |m, id| {
            strings(&m.config(*id).drop_ins)
        }),
        row("UnitFileState", "s", |m, id| {
            let entry = &m.units[*id];
            string(m.loader.unit_state(&entry.unit, &entry.file_states))
        }),
        row("UnitFilePreset", "s", |m, id| {
            let entry = &m.units[*id];
            string(m.loader.unit_preset(&entry.unit, &entry.file_states))
        }),
        row("NeedDaemonReload", "b", |m, id| {
            Bool(m.files_changed || m.loader.is_outdated(m.config(*id)))
        }),
        row("LoadError", "(ss)", |m, id| load_error(m.config(*id))),
        row("Transient", "b", |m, id| Bool(m.config(*id).transient)),
        row("RefuseManualStart", "b", |m, id| {
            Bool(m.config(*id).refuse_manual_start)
        }),
        row("RefuseManualStop", "b", |m, id| {
            Bool(m.config(*id).refuse_manual_stop)
        }),
        row("SurviveFinalKillSignal", "b", |m, id| {
            Bool(m.config(*id).survive_final_kill)
        }),
        row("CanStart", "b", |m, id| {
            let config = m.config(*id);
            Bool(!config.refuse_manual_start && config.load == Load::Loaded)
        }),
        row("CanStop", "b", |m, id| {
            Bool(!m.config(*id).refuse_manual_stop)
        }),
        row("CanReload", "b", |m, id| Bool(m.can_reload(*id))),
        row("CanIsolate", "b", |m, id| Bool(m.config(*id).allow_isolate)),
        row("CanClean", "as", |m, id| {
            strings(m.cleanable(*id).into_iter().map(Resource::as_str))
        }),
        row("StopWhenUnneeded", "b", |m, id| {
            Bool(m.config(*id).stop_when_unneeded)
        }),
        row("DefaultDependencies", "b", |m, id| {
            Bool(m.config(*id).default_dependencies)
        }),
        row("StartLimitIntervalUSec", "t", |m, id| {
            U64(m.config(*id).start_limit_interval)
        }),
        row("StartLimitBurst", "u", |m, id| {
            U32(m.config(*id).start_limit_burst)
        }),
        row("StartLimitAction", "s", |m, id| {
            string(m.config(*id).start_limit_action.as_str())
        }),
        live("ConditionResult", "b", |m, id| {
            Bool(m.units[*id].conditions == Some(true))
        }),
        live("AssertResult", "b", |m, id| {
            Bool(m.units[*id].asserts == Some(true))
        }),
        live("Conditions", "a(sbbsi)", |m, id| {
            conditions(
                "Condition",
                &m.config(*id).conditions,
                &m.units[*id].tested[0],
            )
        }),
        live("Asserts", "a(sbbsi)", |m, id| {
            conditions("Assert", &m.config(*id).asserts, &m.units[*id].tested[1])
        }),
        live("ConditionTimestamp", "t", |m, id| {
            U64(m.units[*id].times.condition.realtime)
        }),
        live("ConditionTimestampMonotonic", "t", |m, id| {
            U64(m.units[*id].times.condition.monotonic)
        }),
        live("AssertTimestamp", "t", |m, id| {
            U64(m.units[*id].times.assert.realtime)
        }),
        live("AssertTimestampMonotonic", "t", |m, id| {
            U64(m.units[*id].times.assert.monotonic)
        }),
        live("StateChangeTimestamp", "t", |m, id| {
            U64(m.units[*id].times.state_change.realtime)
        }),
        live("StateChangeTimestampMonotonic", "t", |m, id| {
            U64(m.units[*id].times.state_change.monotonic)
        }),
        row("JobTimeoutUSec", "t", |m, id| {
            U64(m.config(*id).job_timeout)
        }),
        live("Job", "(uo)", |m, id| match m.units[*id].job {
            Some(job) => Struct(vec![U32(job), job_path(job)]),
            None => Struct(vec![U32(0), Value::ObjectPath("/".into())]),
        }),
        live("InvocationID", "ay", |m, id| {
            let invocation = m.invocation(*id);
            Value::Bytes(match u128::from_str_radix(invocation, 16) {
                Ok(id) if invocation.len() == 32 => id.to_be_bytes().to_vec(),
                _ => Vec::new(),
            })
        }),
        row("Requires", "as", |m, id| m.linked(*id, Dep::Requires)),
        row("Requisite", "as", |m, id| m.linked(*id, Dep::Requisite)),
        row("Wants", "as", |m, id| m.linked(*id, Dep::Wants)),
        row("BindsTo", "as", |m, id| m.linked(*id, Dep::BindsTo)),
        row("PartOf", "as", |m, id| m.linked(*id, Dep::PartOf)),
        row("Upholds", "as", |m, id| m.linked(*id, Dep::Upholds)),
        row("Conflicts", "as", |m, id| m.linked(*id, Dep::Conflicts)),
        row("Before", "as", |m, id| m.linked(*id, Dep::Before)),
        row("After", "as", |m, id| m.linked(*id, Dep::After)),
        row("OnFailure", "as", |m, id| m.linked(*id, Dep::OnFailure)),
        row("OnSuccess", "as", |m, id| m.linked(*id, Dep::OnSuccess)),
        row("Triggers", "as", |m, id| m.linked(*id, Dep::Triggers)),
        row("PropagatesReloadTo", "as", |m, id| {
            m.linked(*id, Dep::PropagatesReloadTo)
        }),
        row("PropagatesStopTo", "as", |m, id| {
            m.linked(*id, Dep::PropagatesStopTo)
        }),
        row("JoinsNamespaceOf", "as", |m, id| {
            m.linked(*id, Dep::JoinsNamespaceOf)
        }),
        row("RequiredBy", "as", |m, id| m.linked(*id, Dep::RequiredBy)),
        row("RequisiteOf", "as", |m, id| m.linked(*id, Dep::RequisiteOf)),
        row("WantedBy", "as", |m, id| m.linked(*id, Dep::WantedBy)),
        row("BoundBy", "as", |m, id| m.linked(*id, Dep::BoundBy)),
        row("ConsistsOf", "as", |m, id| m.linked(*id, Dep::ConsistsOf)),
        row("UpheldBy", "as", |m, id| m.linked(*id, Dep::UpheldBy)),
        row("ConflictedBy", "as", |m, id| {
            m.linked(*id, Dep::ConflictedBy)
        }),
        row("OnFailureOf", "as", |m, id| m.linked(*id, Dep::OnFailureOf)),
        row("OnSuccessOf", "as", |m, id| m.linked(*id, Dep::OnSuccessOf)),
        row("TriggeredBy", "as", |m, id| m.linked(*id, Dep::TriggeredBy)),
        row("ReloadPropagatedFrom", "as", |m, id| {
            m.linked(*id, Dep::ReloadPropagatedFrom)
        }),
        row("StopPropagatedFrom", "as", |m, id| {
            m.linked(*id, Dep::StopPropagatedFrom)
        }),
        live("InactiveExitTimestamp", "t", |m, id| {
            U64(m.units[*id].times.inactive_exit.realtime)
        }),
        live("InactiveExitTimestampMonotonic", "t", |m, id| {
            U64(m.units[*id].times.inactive_exit.monotonic)
        }),
        live("ActiveEnterTimestamp", "t", |m, id| {
            U64(m.units[*id].times.active_enter.realtime)
        }),
        live("ActiveEnterTimestampMonotonic", "t", |m, id| {
            U64(m.units[*id].times.active_enter.monotonic)
        }),
        live("ActiveExitTimestamp", "t", |m, id| {
            U64(m.units[*id].times.active_exit.realtime)
        }),
        live("ActiveExitTimestampMonotonic", "t", |m, id| {
            U64(m.units[*id].times.active_exit.monotonic)
        }),
        live("InactiveEnterTimestamp", "t", |m, id| {
            U64(m.units[*id].times.inactive_enter.realtime)
        }),
        live("InactiveEnterTimestampMonotonic", "t", |m, id| {
            U64(m.units[*id].times.inactive_enter.monotonic)
        }),
    ];

    const TIMERS: Table<Self, UnitId> = &[
        row("Unit", "s", |m, id| {
            let triggered = m.edges(*id, Dep::Triggers).first();
            optional(triggered.map(|unit| m.name_of(*unit).as_str()))
        }),
        row("TimersMonotonic", "a(stt)", |m, id| {
            let timers = m.monotonic_timers(*id).into_iter();
            let fields = timers.map(|(base, span, next)| {
                Struct(vec![string(base.as_str()), U64(span), U64(next)])
            });
            Value::Array("(stt)".into(), fields.collect())
        }),
        row("TimersCalendar", "a(sst)", |m, id| {
            let timers = m.calendar_timers(*id).into_iter();
            let fields = timers
                .map(|(text, next)| Struct(vec![string("OnCalendar"), string(text), U64(next)]));
            Value::Array("(sst)".into(), fields.collect())
        }),
        live("Result", "s", |m, id| string(m.timer_result(*id))),
    ];

    const DIAGNOSTICS: Table<Self, UnitId> = &[row("SettingsNotApplied", "as", |m, id| {
        let entry = &m.units[*id];
        let mut keys = entry.unit.not_applied();
        keys.extend_from_slice(&entry.refused);
        keys.sort_unstable();
        keys.dedup();
        strings(keys)
    })];
}

fn load_error(config: &Unit) -> Value {
    let (error, text) = match &config.load {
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
    Struct(vec![string(error), string(text)])
}

/// `waitid`'s `CLD_EXITED`, `CLD_KILLED` or `CLD_DUMPED`, and the status or the
/// signal that goes with it.
fn ending(exit: Option<Exit>) -> (i32, i32) {
    match exit {
        None => (0, 0),
        Some(Exit::Status(status)) => (1, status),
        Some(Exit::Signal { signal, core }) => (if core { 3 } else { 2 }, signal),
    }
}

/// One command with its last run. Only a caller that knows of the `Ex` name
/// hears of every prefix; the other has a boolean for `-`.
fn command(command: &Command, run: Run, every_prefix: bool) -> Value {
    let prefixes = match every_prefix {
        false => Bool(command.ignore_failure),
        true => {
            let prefixes = [
                (command.ignore_failure, "ignore-failure"),
                (command.privileges == Privileges::Full, "privileged"),
                (command.privileges == Privileges::NoUser, "no-setuid"),
                (command.literal, "no-env-expand"),
                (command.shell, "via-shell"),
            ];
            let set = prefixes.into_iter().filter(|(set, _)| *set);
            strings(set.map(|(_, name)| name))
        }
    };
    let (code, status) = ending(run.exit);
    Struct(vec![
        string(&command.program),
        strings(&command.arguments),
        prefixes,
        U64(run.started.realtime),
        U64(run.started.monotonic),
        U64(run.exited.realtime),
        U64(run.exited.monotonic),
        U32(run.pid as u32),
        I32(code),
        I32(status),
    ])
}

fn commands(all: &[Command], run: impl Fn(usize) -> Run, every_prefix: bool) -> Value {
    let kind = match every_prefix {
        false => &COMMANDS[1..],
        true => &COMMANDS_EX[1..],
    };
    let each = all.iter().enumerate();
    Value::Array(
        kind.into(),
        each.map(|(index, it)| command(it, run(index), every_prefix))
            .collect(),
    )
}

const COMMANDS: &str = "a(sasbttttuii)";
const COMMANDS_EX: &str = "a(sasasttttuii)";

macro_rules! service_commands {
    ($($name:literal => $phase:ident,)*) => {
        &[$(
            row($name, COMMANDS, |it, state| {
                let phase = service::Phase::$phase;
                let of = service::commands_of(it, phase);
                commands(of, |index| state.runs.of(phase, index), false)
            }),
            row(concat!($name, "Ex"), COMMANDS_EX, |it, state| {
                let phase = service::Phase::$phase;
                let of = service::commands_of(it, phase);
                commands(of, |index| state.runs.of(phase, index), true)
            }),
        )*]
    };
}

const SERVICE_COMMANDS: Table<Service, ServiceState> = service_commands! {
    "ExecCondition" => Condition,
    "ExecStartPre" => StartPre,
    "ExecStart" => Start,
    "ExecStartPost" => StartPost,
    "ExecReload" => Reload,
    "ExecStop" => Stop,
    "ExecStopPost" => StopPost,
};

macro_rules! socket_commands {
    ($($name:literal => $phase:ident,)*) => {
        &[$(
            row($name, COMMANDS, |it, state| {
                let phase = socket::Phase::$phase;
                let of = socket::commands_of(it, phase);
                commands(of, |index| state.runs.of(phase, index), false)
            }),
        )*]
    };
}

const SOCKET_COMMANDS: Table<Socket, SocketState> = socket_commands! {
    "ExecStartPre" => StartPre,
    "ExecStartPost" => StartPost,
    "ExecStopPre" => StopPre,
    "ExecStopPost" => StopPost,
};

/// The rows of moments, each in the time since the epoch and since the kernel
/// started, as systemd has them.
macro_rules! moments {
    ($of:ty: $($name:literal => $read:expr,)*) => {
        &[$(
            row($name, "t", |it, _| {
                let read: fn(&$of) -> Clock = $read;
                U64(read(it).realtime)
            }),
            row(concat!($name, "Monotonic"), "t", |it, _| {
                let read: fn(&$of) -> Clock = $read;
                U64(read(it).monotonic)
            }),
        )*]
    };
}

const UNKNOWN: Clock = Clock {
    monotonic: 0,
    realtime: 0,
};

/// What `systemd-analyze` works with. Moments that nobody took are zero, which
/// it leaves out.
const BOOT: Table<Boot> = moments! { Boot:
    // The boot loader's own times are not read.
    "FirmwareTimestamp" => |_| UNKNOWN,
    "LoaderTimestamp" => |_| UNKNOWN,
    "KernelTimestamp" => |boot| Clock {
        monotonic: 0,
        realtime: boot.userspace.realtime.saturating_sub(boot.userspace.monotonic),
    },
    "InitRDTimestamp" => |boot| boot.initrd,
    "UserspaceTimestamp" => |boot| boot.userspace,
    "FinishTimestamp" => |boot| boot.finish,
    // There is no security policy to load, so that is over at once. Without
    // the time `systemd-analyze` takes the machine for a container.
    "SecurityStartTimestamp" => |boot| boot.userspace,
    "SecurityFinishTimestamp" => |boot| boot.userspace,
    "GeneratorsStartTimestamp" => |boot| boot.generators[0],
    "GeneratorsFinishTimestamp" => |boot| boot.generators[1],
    // Units are loaded when something first needs them, not in one step.
    "UnitsLoadStartTimestamp" => |_| UNKNOWN,
    "UnitsLoadFinishTimestamp" => |_| UNKNOWN,
    "UnitsLoadTimestamp" => |_| UNKNOWN,
    // The initramfs has no service manager.
    "InitRDSecurityStartTimestamp" => |_| UNKNOWN,
    "InitRDSecurityFinishTimestamp" => |_| UNKNOWN,
    "InitRDGeneratorsStartTimestamp" => |_| UNKNOWN,
    "InitRDGeneratorsFinishTimestamp" => |_| UNKNOWN,
    "InitRDUnitsLoadStartTimestamp" => |_| UNKNOWN,
    "InitRDUnitsLoadFinishTimestamp" => |_| UNKNOWN,
    // A shutdown is not timed, and leaves nothing to the next boot.
    "ShutdownStartTimestamp" => |_| UNKNOWN,
    "ShutdownFinishTimestamp" => |_| UNKNOWN,
    "PreviousShutdownStartTimestamp" => |_| UNKNOWN,
    "PreviousShutdownFinishTimestamp" => |_| UNKNOWN,
    "PreviousShutdownLateStartTimestamp" => |_| UNKNOWN,
    "PreviousShutdownLateFinishTimestamp" => |_| UNKNOWN,
};

/// The kernel's watchdog, in the words systemd has for that of a device.
/// Without one the answers are those of systemd without any.
const WATCHDOG: Table<Option<Ping>> = &[
    row("WatchdogDevice", "s", |ping, _| {
        string(ping.map_or("", |_| watchdog::FILE))
    }),
    row("WatchdogLastPingTimestamp", "t", |ping, _| {
        U64(ping.map_or(INFINITY, |ping| ping.at.realtime))
    }),
    row("WatchdogLastPingTimestampMonotonic", "t", |ping, _| {
        U64(ping.map_or(INFINITY, |ping| ping.at.monotonic))
    }),
    row("RuntimeWatchdogUSec", "t", |ping, _| {
        U64(ping.map_or(0, |ping| ping.seconds * SEC))
    }),
];

/// Userspace cannot start again without the kernel.
const REBOOTS: Table<()> = &[row("SoftRebootsCount", "u", |_, _| U32(0))];

const LOADED: Table<usize> = &[row("NNames", "u", |count, _| U32(*count as u32))];

/// The conditions or asserts of a unit, the last first as systemd keeps them.
fn conditions(kind: &str, list: &[Condition], results: &[i32]) -> Value {
    let fields = list.iter().enumerate().rev().map(|(index, condition)| {
        let test = match condition.test.as_str() {
            "KernelVersion" => "Version",
            test => test,
        };
        Struct(vec![
            string(format!("{kind}{test}")),
            Bool(condition.triggering),
            Bool(condition.negated),
            string(&condition.argument),
            I32(results.get(index).copied().unwrap_or(0)),
        ])
    });
    Value::Array("(sbbsi)".into(), fields.collect())
}

fn exit_set(set: &ExitSet) -> Value {
    let numbers = |list: &[i32]| {
        // systemd keeps a set, which gives each once and the least first.
        let list: BTreeSet<i32> = list.iter().copied().collect();
        Value::Array("i".into(), list.into_iter().map(I32).collect())
    };
    Struct(vec![numbers(&set.statuses), numbers(&set.signals)])
}

const JOB_STATE: Table<Job> = &[
    row("JobType", "s", |job, _| string(job.kind.as_str())),
    row("State", "s", |job, _| string(job.state.as_str())),
];

const SERVICE: Table<Service, ServiceState> = &[
    row("BusName", "s", |it, _| optional(it.bus_name.as_deref())),
    row("Type", "s", |it, _| string(it.kind.as_str())),
    row("Restart", "s", |it, _| string(it.restart.as_str())),
    row("RestartMode", "s", |it, _| string(it.restart_mode.as_str())),
    row("RestartSteps", "u", |it, _| U32(it.restart_steps)),
    row(
        "RestartMaxDelayUSec",
        "t",
        |it, _| U64(it.restart_max_delay),
    ),
    live("RestartUSecNext", "t", |it, state| {
        U64(it.delay(state.restarts))
    }),
    row("RestartKillSignal", "i", |it, _| {
        I32(it.kill.restart_signal.unwrap_or(it.kill.signal))
    }),
    row("RestartPreventExitStatus", "(aiai)", |it, _| {
        exit_set(&it.restart_prevent)
    }),
    row("RestartForceExitStatus", "(aiai)", |it, _| {
        exit_set(&it.restart_force)
    }),
    row("PIDFile", "s", |it, _| optional(it.pid_file.as_deref())),
    row("RestartUSec", "t", |it, _| U64(it.restart_delay)),
    row("TimeoutStartUSec", "t", |it, _| U64(it.start_timeout())),
    row("TimeoutStopUSec", "t", |it, _| U64(it.stop_timeout)),
    row("RuntimeMaxUSec", "t", |it, _| U64(it.runtime_max)),
    row("WatchdogUSec", "t", |it, _| U64(it.watchdog)),
    row("RemainAfterExit", "b", |it, _| Bool(it.remain_after_exit)),
    row("GuessMainPID", "b", |it, _| Bool(it.guess_main_pid)),
    live("NotifyAccess", "s", |it, state| {
        string(state.notify_access(it).as_str())
    }),
    row("FileDescriptorStorePreserve", "s", |it, _| {
        string(it.fd_store_preserve.as_str())
    }),
    row("RootDirectoryStartOnly", "b", |it, _| {
        Bool(it.exec.sandbox.root_start_only)
    }),
    live("MainPID", "u", |_, state| process(state.main)),
    live("ControlPID", "u", |_, state| process(state.control)),
    live("StatusText", "s", |_, state| {
        optional(state.status.as_deref())
    }),
    live("Result", "s", |_, state| string(state.outcome.as_str())),
    live("CleanResult", "s", |_, state| {
        string(state.clean_outcome.as_str())
    }),
    live("NRestarts", "u", |_, state| U32(state.restarts)),
    live("ExecMainPID", "u", |_, state| {
        process(state.main.or(state.last_main))
    }),
    live("ExecMainStartTimestamp", "t", |_, state| {
        U64(state.main_started.realtime)
    }),
    live("ExecMainStartTimestampMonotonic", "t", |_, state| {
        U64(state.main_started.monotonic)
    }),
    live("ExecMainExitTimestamp", "t", |_, state| {
        U64(state.main_exited.realtime)
    }),
    live("ExecMainExitTimestampMonotonic", "t", |_, state| {
        U64(state.main_exited.monotonic)
    }),
    live("ExecMainCode", "i", |_, state| {
        I32(ending(state.main_exit).0)
    }),
    live("ExecMainStatus", "i", |_, state| {
        I32(ending(state.main_exit).1)
    }),
];

const KILL: Table<Kill> = &[
    row("KillMode", "s", |kill, _| string(kill.mode.as_str())),
    row("KillSignal", "i", |kill, _| I32(kill.signal)),
    row("SendSIGHUP", "b", |kill, _| Bool(kill.send_sighup)),
];

const SCOPE: Table<ScopeConfig, ScopeState> = &[
    live("Controller", "s", |_, state| {
        string(state.controller.as_deref().unwrap_or_default())
    }),
    live("Result", "s", |_, state| string(state.outcome.as_str())),
    row("TimeoutStopUSec", "t", |it, _| U64(it.stop_timeout)),
    row("RuntimeMaxUSec", "t", |it, _| U64(it.runtime_max)),
];

const ADDRESSES: Table<Vec<Listen>> = &[row("Listen", "a(ss)", |listen, _| {
    let fields =
        |address: &Listen| Struct(vec![string(address.kind()), string(address.to_string())]);
    Value::Array("(ss)".into(), listen.iter().map(fields).collect())
})];

/// It starts no instances, so it has none to count.
const PROVIDED: Table<()> = &[
    row("Accept", "b", |_, _| Bool(false)),
    row("NAccepted", "u", |_, _| U32(0)),
    row("NConnections", "u", |_, _| U32(0)),
    row("NRefused", "u", |_, _| U32(0)),
];

const SOCKET: Table<Socket, SocketState> = &[
    row("Accept", "b", |it, _| Bool(it.accept)),
    row("NAccepted", "u", |_, state| U32(state.accepted as u32)),
    row("NConnections", "u", |_, state| U32(state.connections)),
    row("NRefused", "u", |_, state| U32(state.refused)),
    live("Result", "s", |_, state| string(state.result())),
    live("CleanResult", "s", |_, state| string(state.clean_result())),
];

/// The settings that are always off have no effect here: `SettingsNotApplied`
/// names one that a unit asks for.
const TIMER: Table<Timer> = &[
    row("OnClockChange", "b", |_, _| Bool(false)),
    row("OnTimezoneChange", "b", |_, _| Bool(false)),
    row("AccuracyUSec", "t", |it, _| U64(it.accuracy)),
    row("RandomizedDelayUSec", "t", |it, _| U64(it.random_delay)),
    row("RandomizedOffsetUSec", "t", |_, _| U64(0)),
    row("FixedRandomDelay", "b", |it, _| Bool(it.fixed_random_delay)),
    row("Persistent", "b", |it, _| Bool(it.persistent)),
    row("WakeSystem", "b", |_, _| Bool(false)),
    row("RemainAfterElapse", "b", |it, _| {
        Bool(it.remain_after_elapse)
    }),
    row("DeferReactivation", "b", |_, _| Bool(false)),
];

const TIMES: Table<TimerState> = &[
    live("LastTriggerUSec", "t", |state, _| {
        U64(state.last_trigger.unwrap_or(0))
    }),
    live("LastTriggerUSecMonotonic", "t", |state, _| {
        U64(state.last_monotonic)
    }),
    live("NextElapseUSecRealtime", "t", |state, _| {
        U64(state.realtime.unwrap_or(0))
    }),
    live("NextElapseUSecMonotonic", "t", |state, _| {
        U64(state.monotonic.unwrap_or(0))
    }),
];

const MOUNT: Table<Mount, MountState> = &[
    live("What", "s", |it, _| string(&it.what)),
    row("Where", "s", |it, _| string(&it.place)),
    live("Type", "s", |it, _| string(&it.kind)),
    live("Options", "s", |it, _| string(&it.options)),
    live("ControlPID", "u", |_, state| process(state.control)),
    live("Result", "s", |_, state| string(state.outcome.as_str())),
];

const AUTOMOUNT: Table<Automount, AutomountState> = &[
    row("Where", "s", |it, _| string(&it.place)),
    row("ExtraOptions", "s", |it, _| string(&it.options)),
    row("DirectoryMode", "u", |it, _| U32(it.directory_mode)),
    row("TimeoutIdleUSec", "t", |it, _| U64(it.idle_timeout)),
    live("Result", "s", |_, state| string(state.result())),
];

const SWAP: Table<Swap, MountState> = &[
    live("What", "s", |it, _| string(&it.what)),
    row("Priority", "i", |it, state| {
        I32(state.priority.or(it.priority).unwrap_or(-1))
    }),
    live("Options", "s", |it, _| string(&it.options)),
    row("TimeoutUSec", "t", |it, _| {
        U64(it.timeout.unwrap_or(DEFAULT_TIMEOUT))
    }),
    live("ControlPID", "u", |_, state| process(state.control)),
    live("Result", "s", |_, state| string(state.outcome.as_str())),
];

const CGROUP: Table<Unit> = &[
    row("ControlGroup", "s", |unit, _| string(unit.group_path())),
    row("Slice", "s", |unit, _| match unit.name.kind() {
        Kind::Slice => optional(unit.parent_slice().as_ref().map(|name| name.as_str())),
        _ => string(unit.slice().as_str()),
    }),
    row("CPUWeight", "t", |unit, _| {
        U64(unit.resources.cpu_weight.unwrap_or(INFINITY))
    }),
    row("StartupCPUWeight", "t", |unit, _| {
        U64(unit.resources.startup.cpu_weight.unwrap_or(INFINITY))
    }),
    row("CPUQuotaPerSecUSec", "t", |unit, _| {
        U64(unit.resources.cpu_quota)
    }),
    row("CPUQuotaPeriodUSec", "t", |unit, _| {
        U64(unit.resources.cpu_period)
    }),
    row("AllowedCPUs", "ay", |unit, _| cpus(&unit.resources.cpus)),
    row("StartupAllowedCPUs", "ay", |unit, _| {
        cpus(&unit.resources.startup.cpus)
    }),
    row("AllowedMemoryNodes", "ay", |unit, _| {
        cpus(&unit.resources.nodes)
    }),
    row("StartupAllowedMemoryNodes", "ay", |unit, _| {
        cpus(&unit.resources.startup.nodes)
    }),
    row("MemoryAccounting", "b", |unit, _| {
        Bool(unit.resources.memory_accounting)
    }),
    row("IOAccounting", "b", |unit, _| {
        Bool(unit.resources.io_accounting)
    }),
    // Nothing counts what a unit sends or receives, or what it keeps in
    // compressed swap.
    row("IPAccounting", "b", |_, _| Bool(false)),
    row("IPIngressBytes", "t", |_, _| U64(INFINITY)),
    row("IPIngressPackets", "t", |_, _| U64(INFINITY)),
    row("IPEgressBytes", "t", |_, _| U64(INFINITY)),
    row("IPEgressPackets", "t", |_, _| U64(INFINITY)),
    row("MemoryZSwapCurrent", "t", |_, _| U64(INFINITY)),
    row("MemoryPressureWatch", "s", |unit, _| {
        string(unit.resources.memory_pressure.watch.as_str())
    }),
    row("MemoryPressureThresholdUSec", "t", |unit, _| {
        U64(unit.resources.memory_pressure.threshold)
    }),
    row("CPUPressureWatch", "s", |unit, _| {
        string(unit.resources.cpu_pressure.watch.as_str())
    }),
    row("CPUPressureThresholdUSec", "t", |unit, _| {
        U64(unit.resources.cpu_pressure.threshold)
    }),
    row("IOPressureWatch", "s", |unit, _| {
        string(unit.resources.io_pressure.watch.as_str())
    }),
    row("IOPressureThresholdUSec", "t", |unit, _| {
        U64(unit.resources.io_pressure.threshold)
    }),
    row("MemoryMin", "t", |unit, _| U64(unit.resources.memory_min)),
    row("MemoryLow", "t", |unit, _| U64(unit.resources.memory_low)),
    row("StartupMemoryLow", "t", |unit, _| {
        U64(unit.resources.startup.memory_low.unwrap_or(0))
    }),
    row("MemoryHigh", "t", |unit, _| U64(unit.resources.memory_high)),
    row("MemoryMax", "t", |unit, _| U64(unit.resources.memory_max)),
    row("MemorySwapMax", "t", |unit, _| {
        U64(unit.resources.memory_swap_max)
    }),
    row("StartupMemoryHigh", "t", |unit, _| {
        U64(unit.resources.startup.memory_high.unwrap_or(INFINITY))
    }),
    row("StartupMemoryMax", "t", |unit, _| {
        U64(unit.resources.startup.memory_max.unwrap_or(INFINITY))
    }),
    row("StartupMemorySwapMax", "t", |unit, _| {
        U64(unit.resources.startup.memory_swap_max.unwrap_or(INFINITY))
    }),
    row("TasksAccounting", "b", |unit, _| {
        Bool(unit.resources.tasks_accounting)
    }),
    row("TasksMax", "t", |unit, _| {
        U64(unit.resources.tasks_max.unwrap_or(INFINITY))
    }),
    row("Delegate", "b", |unit, _| {
        Bool(unit.resources.delegate.is_some())
    }),
    row("DelegateControllers", "as", |unit, _| {
        let delegated = unit.resources.delegate.as_deref().unwrap_or_default();
        strings(delegated.iter().map(|it| it.as_str()))
    }),
    row("DelegateSubgroup", "s", |unit, _| {
        optional(unit.resources.subgroup.as_deref())
    }),
    row("ManagedOOMSwap", "s", |unit, _| {
        string(unit.resources.managed_oom.swap.as_str())
    }),
    row("ManagedOOMMemoryPressure", "s", |unit, _| {
        string(unit.resources.managed_oom.memory_pressure.as_str())
    }),
    row("ManagedOOMMemoryPressureLimit", "u", |unit, _| {
        U32(unit.resources.managed_oom.memory_pressure_limit)
    }),
    row("ManagedOOMMemoryPressureDurationUSec", "t", |unit, _| {
        U64(unit.resources.managed_oom.memory_pressure_duration)
    }),
    row("ManagedOOMPreference", "s", |unit, _| {
        string(unit.resources.managed_oom.preference.as_str())
    }),
    row("OOMRules", "as", |unit, _| {
        strings(&unit.resources.managed_oom.rules)
    }),
];

const OOM_POLICY: Table<Unit> = &[row("OOMPolicy", "s", |unit, _| {
    string(unit.resources.oom_policy().as_str())
})];

/// The largest number stands for none, as in systemd.
const OWNER: Table<[Option<u32>; 2]> = &[
    row("UID", "u", |[user, _], _| U32(user.unwrap_or(NOBODY))),
    row("GID", "u", |[_, group], _| U32(group.unwrap_or(NOBODY))),
];

const STORED: Table<usize> = &[row("NFileDescriptorStore", "u", |count, _| {
    U32(*count as u32)
})];

/// What cannot be measured has the largest number, as in systemd.
const USAGE: Table<Usage> = &[
    row("CPUUsageNSec", "t", |usage, _| {
        U64(usage.cpu.map_or(INFINITY, |cpu| cpu.saturating_mul(1000)))
    }),
    row("EffectiveCPUs", "ay", |usage, _| cpus(&usage.cpus)),
    row("EffectiveMemoryNodes", "ay", |usage, _| cpus(&usage.nodes)),
    row("MemoryCurrent", "t", |usage, _| {
        U64(usage.memory.unwrap_or(INFINITY))
    }),
    row("MemoryPeak", "t", |usage, _| {
        U64(usage.memory_peak.unwrap_or(INFINITY))
    }),
    row("TasksCurrent", "t", |usage, _| {
        U64(usage.tasks.unwrap_or(INFINITY))
    }),
    row("MemorySwapCurrent", "t", |usage, _| {
        U64(usage.swap.unwrap_or(INFINITY))
    }),
    row("MemorySwapPeak", "t", |usage, _| {
        U64(usage.swap_peak.unwrap_or(INFINITY))
    }),
    row("IOReadBytes", "t", |usage, _| {
        U64(usage.disks.map_or(INFINITY, |disks| disks.read_bytes))
    }),
    row("IOReadOperations", "t", |usage, _| {
        U64(usage.disks.map_or(INFINITY, |disks| disks.reads))
    }),
    row("IOWriteBytes", "t", |usage, _| {
        U64(usage.disks.map_or(INFINITY, |disks| disks.written_bytes))
    }),
    row("IOWriteOperations", "t", |usage, _| {
        U64(usage.disks.map_or(INFINITY, |disks| disks.writes))
    }),
    row("MemoryAvailable", "t", |usage, _| {
        U64(usage.available.unwrap_or(INFINITY))
    }),
    row("OOMKills", "t", |usage, _| {
        U64(usage.oom_kills.unwrap_or(INFINITY))
    }),
    row("ManagedOOMKills", "t", |usage, _| {
        U64(usage.managed_oom_kills.unwrap_or(INFINITY))
    }),
];

impl JobState {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Waiting => "waiting",
        }
    }
}
