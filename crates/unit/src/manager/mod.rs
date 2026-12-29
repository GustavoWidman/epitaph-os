//! The service manager as a machine: events in, actions out.
//!
//! [`Manager::handle`] takes one [`Event`] and returns the [`Action`]s it
//! calls for, in order. The program around it performs each and, for those
//! that say so, hands the answer back as an event before it handles any event
//! from outside. Time passes only through the [`Clock`] of each call;
//! [`Manager::deadline`] is when the next call is due at the latest.

mod automount;
pub mod bus;
mod clean;
mod collect;
mod device;
mod environment;
mod freeze;
mod job;
mod kill;
mod lines;
mod mount;
mod query;
mod refusal;
mod runs;
mod scope;
mod service;
mod socket;
mod table;
mod transaction;
mod transient;
mod trigger;
pub mod varlink;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::rc::Rc;

use abi::Errno;

use crate::config::exec::LIMITS;
use crate::config::exec::{priority, Command, DirectoryKind, Exec, Preserve};
use crate::config::resources::{Resources, Startup};
use crate::config::service::NotifyAccess;
use crate::config::socket::Socket;
use crate::config::trigger::Watch;
use crate::config::{
    Automount, Body, Condition, Dep, EmergencyAction, JobMode, Load, Tested, Unit,
};
use crate::defaults::Barriers;
use crate::load::{FileStates, Files, Loader};
use crate::mount_table::Changes;
use crate::name::{Kind, Name};
use crate::system_conf::{SystemConf, UnitDefaults};
use crate::value::{Exit, Usec, INFINITY};
use crate::watchdog::{Ping, Watchdog};

use self::automount::AutomountState;
pub use self::clean::Resource;
use self::job::{Job, JobState};
pub use self::job::{JobId, JobKind, JobResult, Request};
pub use self::kill::{KillRequest, KillWhom};
pub use self::lines::{show_status, Line};
use self::mount::MountState;
pub use self::query::{JobInfo, UnitInfo};
pub use self::refusal::Refusal;
pub use self::scope::Process;
use self::scope::ScopeState;
use self::service::ServiceState;
pub use self::socket::Peer;
use self::socket::SocketState;
use self::table::Table;
pub use self::table::UnitId;
use self::trigger::{PathState, TimerState};

pub type Pid = i32;

/// The time, as microseconds since boot and since the epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Clock {
    pub monotonic: Usec,
    pub realtime: Usec,
}

/// When the parts of this boot began and ended. A part that the machine does
/// not have, or that nobody timed, is at zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Boot {
    /// The first program of the initramfs.
    pub initrd: Clock,
    /// The service manager.
    pub userspace: Clock,
    /// The manager's work on `/etc/fstab` and the consoles, which is what
    /// generators do elsewhere.
    pub generators: [Clock; 2],
    /// The first moment without a job, once there was one.
    pub finish: Clock,
}

/// The state every unit has, whatever its type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Active {
    Active,
    Reloading,
    Inactive,
    Failed,
    Activating,
    Deactivating,
    /// What it left behind is being removed.
    Maintenance,
}

impl Active {
    pub fn as_str(self) -> &'static str {
        match self {
            Active::Active => "active",
            Active::Reloading => "reloading",
            Active::Inactive => "inactive",
            Active::Failed => "failed",
            Active::Activating => "activating",
            Active::Deactivating => "deactivating",
            Active::Maintenance => "maintenance",
        }
    }

    pub fn is_up(self) -> bool {
        matches!(self, Active::Active | Active::Reloading)
    }

    pub fn is_down(self) -> bool {
        matches!(self, Active::Inactive | Active::Failed)
    }
}

/// What a process of a unit is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Main,
    Control,
}

/// What a unit's process does.
#[derive(Clone, Debug)]
pub enum Task {
    Run(Command),
    Mount {
        what: String,
        place: String,
        kind: String,
        options: String,
        directory_mode: u32,
        /// Whether to change the mount that is there.
        remount: bool,
    },
    Unmount {
        place: String,
    },
    Swapon {
        what: String,
        flags: u32,
    },
    Swapoff {
        what: String,
    },
    /// Removes what there is at the paths.
    Remove {
        paths: Vec<String>,
    },
}

/// The cgroup of a unit.
#[derive(Clone, Debug)]
pub struct Group {
    pub name: Name,
    /// The slice it is in, but for a slice, whose name says it.
    pub slice: Name,
    pub resources: Resources,
}

/// Standard input, output and error supplied with a transient service.
/// Several streams can refer to the same descriptor in the call.
pub type StandardStreams = [Option<Rc<std::os::fd::OwnedFd>>; 3];

/// A process to start.
#[derive(Clone, Debug)]
pub struct Spawn {
    pub unit: UnitId,
    pub group: Group,
    pub role: Role,
    pub task: Task,
    pub streams: StandardStreams,
    pub exec: Rc<Exec>,
    /// Variables of the manager's own, such as `MAINPID`.
    pub environment: Vec<(String, String)>,
    /// The socket units whose descriptors it inherits.
    pub sockets: Vec<Name>,
    /// The connection it serves, as [`Event::Accepted`] named it.
    pub connection: Option<u64>,
    /// Whether those sockets and that connection are to be non-blocking.
    pub non_blocking: bool,
    pub notify: bool,
    /// Report [`Event::Executed`] once its program runs.
    pub report_exec: bool,
    /// Read the configured credentials again before running this command.
    pub fresh_credentials: bool,
    /// Whether it runs in `RootDirectory=`.
    pub rooted: bool,
    /// The units whose private namespaces and directories it may share.
    pub joins: Vec<Name>,
}

/// Which of a unit's processes a signal is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Whom {
    Process(Pid),
    These(Vec<Pid>),
    /// Every process of the unit.
    All,
    /// Every process of the unit but these.
    Others(Vec<Pid>),
}

#[derive(Clone, Debug)]
pub enum Action {
    /// Install a fragment or drop-in before the caller receives its reply.
    WriteUnit(crate::config::Source),
    RemoveTransient(Name),
    /// Answer with all of the kernel's table of mounts, as [`Changes::whole`]
    /// says.
    ReadMounts,
    UnitNew(Name),
    UnitRemoved(Name),
    /// A job was installed. Merging another request does not announce it again.
    JobNew {
        id: JobId,
        unit: UnitId,
    },
    /// The answer to QueueJob, after JobNew and before the job runs.
    JobReply {
        client: u64,
        result: Result<JobId, Refusal>,
    },
    /// Sent once, including to clients that asked for this job without
    /// subscribing to changes in general.
    JobRemoved {
        id: JobId,
        unit: UnitId,
        result: JobResult,
        requesters: Vec<u64>,
    },
    /// Writes whether the processes of the unit's group may run. Answered
    /// by [`Event::Froze`] once the kernel has done it.
    Freeze {
        unit: UnitId,
        group: Box<Group>,
        frozen: bool,
    },
    /// The answer to a request with no return value.
    Reply {
        client: u64,
        result: Result<(), Refusal>,
    },
    /// The unit's properties may have changed. At most once per handle,
    /// before any job signal that refers to the change.
    UnitChanged(UnitId),
    /// A unit that supports `ManagedOOM*` changed active state or reloaded
    /// while active, so any `io.systemd.ManagedOOM` subscriber gets an update.
    ManagedOomUpdate(UnitId),
    /// True before rereading the unit files and false once done.
    Reloading(bool),
    /// The links or files of units are others than before.
    UnitFilesChanged,
    /// The first moment without a job.
    StartupFinished,
    /// Answered by [`Event::Spawned`] or [`Event::OneshotFinished`].
    Spawn(Box<Spawn>),
    /// Move existing processes. A scope start waits for Adopted, an explicit
    /// attachment also carries the client waiting for its reply.
    Adopt {
        unit: UnitId,
        processes: Vec<Process>,
        subgroup: Option<String>,
        client: Option<u64>,
    },
    /// Sends `signal`, then each of `then`. Answer a client request with
    /// [`Event::KillResult`] and an internal signal with [`Event::Signalled`].
    Signal {
        unit: UnitId,
        name: Name,
        whom: Whom,
        signal: i32,
        then: Vec<i32>,
        request: Option<KillRequest>,
    },
    /// Queues `signal` with `value` for each of the processes. Answered by
    /// [`Event::KillResult`].
    Queue {
        unit: UnitId,
        processes: Vec<Pid>,
        signal: i32,
        value: i32,
        request: KillRequest,
    },
    /// Answered by [`Event::Checked`]. Whoever checks logs what assertion does
    /// not hold, and looks at the asserts only if the conditions do.
    Check {
        unit: UnitId,
        conditions: Vec<Condition>,
        asserts: Vec<Condition>,
    },
    /// Makes the cgroup of a slice, or changes the limits of another unit's
    /// if it has one.
    Limit(Box<Group>),
    /// The unit is over: its cgroup can go, and its runtime directories,
    /// unless it keeps them. Answered by [`Event::Released`].
    Release {
        unit: UnitId,
        name: Name,
        directories: Vec<(DirectoryKind, String)>,
    },
    /// Answered by [`Event::Listening`].
    Listen {
        unit: UnitId,
        name: Name,
        socket: Box<Socket>,
        /// As [`Spawn::joins`].
        joins: Vec<Name>,
    },
    /// Report [`Event::Ready`] when a listening socket of the unit is
    /// readable, until told to stop.
    WatchSocket {
        unit: UnitId,
        name: Name,
        on: bool,
    },
    /// Turns away every connection and drops all data that waits at the
    /// listening sockets of a unit.
    FlushSocket {
        name: Name,
    },
    /// Accepts one connection. Answered by [`Event::Accepted`] if there is
    /// one.
    Accept {
        identify: bool,
        unit: UnitId,
        name: Name,
    },
    CloseSocket {
        name: Name,
        remove: Vec<String>,
    },
    CloseConnection(u64),
    /// Answered by [`Event::PathChanged`], and again whenever a path changes,
    /// or by [`Event::Unwatched`].
    WatchPaths {
        unit: UnitId,
        paths: Vec<(Watch, String)>,
    },
    UnwatchPaths {
        unit: UnitId,
    },
    MakeDirectory {
        path: String,
        mode: u32,
    },
    /// Has the kernel ask before anybody goes into the directory. Answered
    /// by [`Event::Automounted`].
    Automount {
        unit: UnitId,
        automount: Box<Automount>,
    },
    /// Answers requests of the kernel's.
    AnswerAutomount {
        unit: UnitId,
        tokens: Vec<u32>,
        result: Result<(), Errno>,
    },
    /// Has the kernel look whether the mount is idle, which it says with
    /// [`Event::AutomountAsked`].
    ExpireAutomount {
        unit: UnitId,
    },
    /// Takes the automount away, with what is mounted on it.
    Unautomount {
        unit: UnitId,
    },
    /// Looks for a device node. Answered by [`Event::Device`].
    FindDevice {
        unit: UnitId,
        path: String,
    },
    /// Looks whether the kernel still has a disk. Answered by [`Event::Disk`].
    FindDisk {
        unit: UnitId,
        disk: Disk,
    },
    /// When a persistent timer last elapsed. Answered by [`Event::Stamp`].
    ReadStamp {
        unit: UnitId,
        name: Name,
    },
    WriteStamp {
        name: Name,
    },
    /// Tell the bus client that controls the scope to stop it.
    RequestStop {
        unit: UnitId,
        controller: String,
    },
    /// Follow this name on the system bus for the unit, that of a service or
    /// of who controls a scope, or stop following it.
    WatchBusName {
        unit: UnitId,
        name: Option<String>,
    },
    /// Ask the driver for the process behind this unique name.
    BusNamePid {
        unit: UnitId,
        owner: String,
    },
    /// Reads the process ID a daemon left. Answered by [`Event::PidFile`].
    ReadPidFile {
        unit: UnitId,
        path: String,
    },
    /// Looks for the one process of the unit's own control group that is a
    /// child of the manager. Answered by [`Event::MainGuessed`].
    GuessMain {
        unit: UnitId,
    },
    /// Removes the PID file of a service that has ended.
    RemovePidFile {
        path: String,
    },
    /// Gives the terminal of a service that has ended back to root, and shows
    /// text on it again if it is to be reset.
    TakeTerminal {
        path: String,
        reset: bool,
    },
    /// Closes the descriptors a service stored.
    ForgetDescriptors {
        name: Name,
    },
    Log(Line),
    /// What a client asked for `name` cannot be done.
    Refused {
        client: u64,
        name: Name,
        problem: String,
    },
    /// Jobs of a client's request have ended, or none were needed.
    /// [`Manager::is_waiting`] says whether any are left.
    Finished {
        client: u64,
        results: Vec<(Name, JobResult)>,
    },
    /// Ends the system without stopping any more units.
    System(EmergencyAction),
}

/// What a service says over its notification socket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notification {
    pub ready: bool,
    pub reloading: bool,
    pub stopping: bool,
    pub status: Option<String>,
    pub main_pid: Option<Pid>,
    /// `MAINPIDFD=1`: the descriptor with it is the main process.
    pub main_pidfd: bool,
    pub watchdog: bool,
    /// `WATCHDOG=trigger`: the service found itself broken.
    pub watchdog_trigger: bool,
    pub watchdog_usec: Option<Usec>,
    pub extend_timeout: Option<Usec>,
    pub errno: Option<i32>,
    pub monotonic: Option<Usec>,
    /// `RESTART_RESET=1`: the restarts so far count no more.
    pub restart_reset: bool,
    /// Who may speak for the service from then on.
    pub notify_access: Option<NotifyAccess>,
    /// What it asks for the descriptors that the manager keeps.
    pub store: Option<Store>,
    /// The descriptors that came with it, by a number of the supervisor's.
    pub passed: Option<u64>,
    /// What the supervisor finds wrong with it.
    pub problem: Option<String>,
}

/// A request about stored descriptors, with the name they go by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Store {
    Keep(String),
    Remove(String),
}

impl Notification {
    /// Reads the `KEY=value` lines of a message.
    pub fn parse(text: &str) -> Notification {
        let mut message = Notification::default();
        let mut label = None;
        let [mut keep, mut remove] = [false; 2];
        for (key, value) in text.lines().filter_map(|line| line.split_once('=')) {
            match key {
                "READY" => message.ready |= value == "1",
                "RELOADING" => message.reloading |= value == "1",
                "STOPPING" => message.stopping |= value == "1",
                "STATUS" => message.status = Some(value.to_string()),
                // No service runs in the manager, and less than that names
                // groups of processes.
                "MAINPID" => message.main_pid = value.parse().ok().filter(|pid| *pid > 1),
                "MAINPIDFD" => message.main_pidfd |= value == "1",
                "WATCHDOG" => {
                    message.watchdog |= value == "1";
                    message.watchdog_trigger |= value == "trigger";
                }
                "WATCHDOG_USEC" => message.watchdog_usec = value.parse().ok(),
                "EXTEND_TIMEOUT_USEC" => message.extend_timeout = value.parse().ok(),
                "ERRNO" => message.errno = value.parse().ok(),
                "MONOTONIC_USEC" => message.monotonic = value.parse().ok(),
                "RESTART_RESET" => message.restart_reset |= value == "1",
                "NOTIFYACCESS" => match NotifyAccess::parse(value) {
                    Some(access) => message.notify_access = Some(access),
                    None => message.problem = Some(format!("{key}={value} names no access")),
                },
                "FDSTORE" => keep |= value == "1",
                "FDSTOREREMOVE" => remove |= value == "1",
                "FDNAME" if is_descriptor_name(value) => label = Some(value),
                _ => {}
            }
        }
        let label = || label.unwrap_or("stored").to_string();
        message.store = match (remove, keep) {
            (true, _) => Some(Store::Remove(label())),
            (false, true) => Some(Store::Keep(label())),
            (false, false) => None,
        };
        message
    }
}

/// Whether a name can stand in `LISTEN_FDNAMES`, where `:` separates them.
fn is_descriptor_name(text: &str) -> bool {
    let fits = |byte: u8| (b' '..=b'~').contains(&byte) && byte != b':';
    (1..=255).contains(&text.len()) && text.bytes().all(fits)
}

/// One name for a device in udev's database. Only its sysfs name has wants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub ready: bool,
    pub wants: Vec<Name>,
    /// What it is, if it is a disk or a part of one.
    pub disk: Option<Disk>,
}

/// A disk or a part of one, as the kernel tells it from others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disk {
    /// The major and the minor number, which another disk may get later.
    pub number: (u32, u32),
    /// The number of the medium, which no other gets.
    pub sequence: u64,
}

#[derive(Clone, Debug)]
pub enum Event {
    /// The names currently tagged by udev, including those not yet ready.
    Udev(BTreeMap<Name, Device>),
    /// Nothing but time passed.
    Tick,
    /// `/etc/localtime` may be another zone.
    Zone,
    /// The wall clock was set.
    ClockSet,
    /// A request for jobs. [`Action::Finished`] with the same `client`
    /// follows unless it could not be planned.
    Request {
        client: Option<u64>,
        request: Request,
        units: Vec<Name>,
        mode: JobMode,
    },
    /// Ask for the anchor's identity immediately, even if it finishes in
    /// this event. The client is also a recipient of its JobRemoved.
    QueueJob {
        client: u64,
        request: Request,
        name: Name,
        mode: JobMode,
    },
    StartTransient {
        client: u64,
        units: Vec<bus::Transient>,
        mode: JobMode,
    },
    Abandon {
        client: u64,
        name: Name,
    },
    Attach {
        client: u64,
        target: bus::Attachment,
    },
    Adopted {
        unit: UnitId,
        client: Option<u64>,
        result: Result<(), Refusal>,
    },
    SetProperties {
        client: u64,
        settings: bus::Settings,
    },
    Reference {
        client: u64,
        name: Name,
        add: bool,
    },
    CancelJob {
        client: u64,
        id: JobId,
    },
    /// Cancels every job there is.
    ClearJobs {
        client: u64,
    },
    KillUnit {
        client: u64,
        name: Name,
        whom: KillWhom,
        signal: i32,
    },
    QueueSignal {
        client: u64,
        name: Name,
        whom: KillWhom,
        signal: i32,
        value: i32,
    },
    KillResult {
        request: KillRequest,
        any: bool,
    },
    Clean {
        client: u64,
        name: Name,
        what: Vec<Resource>,
    },
    ResetFailed(Vec<Name>),
    Freeze {
        client: u64,
        name: Name,
        frozen: bool,
    },
    Froze {
        unit: UnitId,
        frozen: bool,
        result: Result<(), String>,
    },
    DaemonReload,
    /// Generators run, after which a `DaemonReload` comes.
    Generating,
    /// A call changed the links or files of units on the disk.
    UnitFilesChanged,
    /// The executor ran a oneshot's main command in process.
    OneshotFinished {
        unit: UnitId,
        success: bool,
    },
    Spawned {
        unit: UnitId,
        role: Role,
        pid: Result<Pid, String>,
    },
    /// A process that reports it now runs its program.
    Executed {
        unit: UnitId,
        pid: Pid,
    },
    Exited {
        unit: UnitId,
        pid: Pid,
        exit: Exit,
        /// Whether the kernel ended it because its group ran out of memory.
        starved: bool,
    },
    /// A main process that is a child of somebody else ended, which leaves
    /// no exit status. [`Event::Empty`] follows if it was the last.
    Vanished {
        unit: UnitId,
        pid: Pid,
    },
    /// The kernel ended a process of a unit for lack of memory, and not one
    /// that the manager started.
    Starved {
        unit: UnitId,
    },
    /// systemd-oomd killed processes of a unit, as many as it says, or an
    /// unknown number. This comes before the exits of those that the manager
    /// started, which tell only of a signal.
    KilledByOomd {
        unit: UnitId,
        processes: Option<u64>,
    },
    /// The cgroup of a unit that is over has no processes. This may take as
    /// long as those run that `KillMode=` spared.
    Released {
        unit: UnitId,
    },
    /// The last process of a unit is gone.
    Empty {
        unit: UnitId,
    },
    /// Whether there was any process to signal, or one whose
    /// [`Event::Exited`] is still to come.
    Signalled {
        unit: UnitId,
        any: bool,
    },
    Checked {
        unit: UnitId,
        conditions: Tested,
        asserts: Option<Tested>,
    },
    Notified {
        unit: UnitId,
        pid: Pid,
        message: Notification,
    },
    Listening {
        unit: UnitId,
        result: Result<(), String>,
    },
    Ready {
        unit: UnitId,
    },
    Accepted {
        peer: Option<Peer>,
        unit: UnitId,
        connection: u64,
    },
    PathChanged {
        unit: UnitId,
        /// The first path that is there, or not empty, as the unit asks.
        holds: Option<String>,
        /// The first path that changed of those watched for changes.
        changed: Option<String>,
    },
    Unwatched {
        unit: UnitId,
        problem: String,
    },
    Automounted {
        unit: UnitId,
        result: Result<(), String>,
    },
    /// Somebody waits at an automount for its mount, or the kernel for the
    /// mount to go if it `is_idle`.
    AutomountAsked {
        unit: UnitId,
        token: u32,
        is_idle: bool,
    },
    /// An automount was unmounted by somebody else.
    AutomountLost {
        unit: UnitId,
    },
    Device {
        unit: UnitId,
        present: bool,
    },
    Disk {
        unit: UnitId,
        present: bool,
    },
    Stamp {
        unit: UnitId,
        realtime: Option<Usec>,
    },
    /// A signal is definitive. A lookup after reconnect may find a service
    /// that has yet to reconnect itself.
    BusName {
        unit: UnitId,
        owner: Option<String>,
        from_signal: bool,
    },
    BusNamePid {
        unit: UnitId,
        pid: Pid,
    },
    PidFile {
        unit: UnitId,
        pid: Option<Pid>,
    },
    /// Nothing if there is no such process or more than one.
    MainGuessed {
        unit: UnitId,
        pid: Option<Pid>,
    },
    /// What changed in the kernel's table, starting with an empty one.
    Mounts(Changes),
    /// All of /proc/swaps.
    Swaps(Vec<SwapArea>),
}

/// A swap area that the kernel uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapArea {
    /// The path that the kernel has for it.
    pub area: String,
    /// The path of the unit that leads to it, or else the kernel's.
    pub path: String,
    pub priority: i32,
}

impl Event {
    /// The unit it is about, if whoever sends it has kept the ID.
    fn unit(&self) -> Option<UnitId> {
        match self {
            Event::Adopted { unit, .. }
            | Event::OneshotFinished { unit, .. }
            | Event::Spawned { unit, .. }
            | Event::Executed { unit, .. }
            | Event::Exited { unit, .. }
            | Event::Vanished { unit, .. }
            | Event::Starved { unit }
            | Event::Released { unit }
            | Event::Empty { unit }
            | Event::Froze { unit, .. }
            | Event::Signalled { unit, .. }
            | Event::Checked { unit, .. }
            | Event::Notified { unit, .. }
            | Event::Listening { unit, .. }
            | Event::Ready { unit }
            | Event::Accepted { unit, .. }
            | Event::PathChanged { unit, .. }
            | Event::Unwatched { unit, .. }
            | Event::Automounted { unit, .. }
            | Event::AutomountAsked { unit, .. }
            | Event::AutomountLost { unit }
            | Event::Device { unit, .. }
            | Event::Disk { unit, .. }
            | Event::Stamp { unit, .. }
            | Event::BusName { unit, .. }
            | Event::BusNamePid { unit, .. }
            | Event::PidFile { unit, .. }
            | Event::MainGuessed { unit, .. } => Some(*unit),
            _ => None,
        }
    }

    /// Whether it may answer an action. Those of the event before it are
    /// then not all done yet.
    fn is_answer(&self) -> bool {
        matches!(
            self,
            Event::Adopted { .. }
                | Event::KillResult { .. }
                | Event::OneshotFinished { .. }
                | Event::Spawned { .. }
                | Event::Released { .. }
                | Event::Froze { .. }
                | Event::Signalled { .. }
                | Event::Checked { .. }
                | Event::Listening { .. }
                | Event::Accepted { .. }
                | Event::PathChanged { .. }
                | Event::Unwatched { .. }
                | Event::Automounted { .. }
                | Event::Device { .. }
                | Event::Disk { .. }
                | Event::Stamp { .. }
                | Event::BusNamePid { .. }
                | Event::PidFile { .. }
                | Event::MainGuessed { .. }
        )
    }
}

/// What is special to a unit's type about where it stands.
enum State {
    /// Targets and slices.
    Plain {
        up: bool,
    },
    Device {
        present: bool,
        watching: bool,
        /// What udev last said it is.
        disk: Option<Disk>,
    },
    Service(Box<ServiceState>),
    Scope(Box<ScopeState>),
    Socket(Box<SocketState>),
    Mount(Box<MountState>),
    Automount(Box<AutomountState>),
    Timer(Box<TimerState>),
    Path(Box<PathState>),
}

/// When a unit last entered and left its states, for `systemctl` and the
/// timers that count from them.
#[derive(Clone, Copy, Debug, Default)]
pub struct Timestamps {
    pub inactive_exit: Clock,
    pub active_enter: Clock,
    pub active_exit: Clock,
    pub inactive_enter: Clock,
    /// The last change of the unit's state or of that of its type.
    pub state_change: Clock,
    pub condition: Clock,
    pub assert: Clock,
}

struct Entry {
    unit: Unit,
    file_states: FileStates,
    /// The names that lead to it.
    names: Vec<Name>,
    edges: BTreeMap<Dep, Vec<UnitId>>,
    state: State,
    job: Option<JobId>,
    nop_job: Option<JobId>,
    change_queued: bool,
    times: Timestamps,
    /// The starts that count against `StartLimitBurst=`.
    starts: VecDeque<Usec>,
    /// It was last refused for starting too often.
    limited: bool,
    /// When the manager started or stopped it of its own accord, and when it
    /// may look again after it did so too often.
    favours: VecDeque<Usec>,
    doubt_at: Option<Usec>,
    /// Waiting for [`Event::Checked`].
    checking: bool,
    /// How its conditions came out, if they were checked.
    conditions: Option<bool>,
    /// The one that kept it from starting.
    unmet: Option<Box<Condition>>,
    asserts: Option<bool>,
    /// What the last check found of each condition and of each assert.
    tested: [Vec<i32>; 2],
    /// The 128-bit ID of its current or last run.
    invocation: String,
    /// The fields that it adds to its journal entries in this run.
    log_fields: Vec<String>,
    /// Settings the running kernel refused for this invocation.
    refused: Vec<&'static str>,
    /// It is over, but there may still be processes in its cgroup.
    occupied: bool,
    freezer: freeze::Freezer,
}

impl Entry {
    fn new(unit: Unit) -> Entry {
        Entry {
            state: State::initial(&unit),
            unit,
            file_states: FileStates::default(),
            names: Vec::new(),
            edges: BTreeMap::new(),
            job: None,
            nop_job: None,
            change_queued: false,
            times: Timestamps::default(),
            starts: VecDeque::new(),
            limited: false,
            favours: VecDeque::new(),
            doubt_at: None,
            checking: false,
            conditions: None,
            unmet: None,
            asserts: None,
            tested: Default::default(),
            invocation: String::new(),
            log_fields: Vec::new(),
            refused: Vec::new(),
            occupied: false,
            freezer: Default::default(),
        }
    }
}

/// The soft and hard value of each resource limit a process has when its unit
/// sets none, in the order of `LIMITS`.
pub type InheritedLimits = [(u64, u64); LIMITS.len()];

pub struct Manager<F> {
    loader: Loader<F>,
    /// Whether a call changed unit files since the last reload.
    files_changed: bool,
    barriers: Barriers,
    starts_inhibited: bool,
    client_environment: crate::words::Environment,
    /// Whether it was announced that a reload is on the way.
    reloading: bool,
    units: Table,
    /// Units that were just added, whose dependencies are still to be linked.
    fresh: Vec<UnitId>,
    names: HashMap<Name, UnitId>,
    devices: BTreeMap<Name, Device>,
    jobs: BTreeMap<JobId, Job>,
    references: HashMap<(UnitId, u64), u32>,
    transient: BTreeSet<UnitId>,
    /// How many lines of the kernel's table of mounts have the place of each
    /// name.
    mounts: HashMap<Name, u32>,
    /// How many mounts come from each filesystem: the number of its device,
    /// and what was mounted.
    sources: HashMap<((u32, u32), String), u32>,
    /// Devices that are up for their mounts and swap areas alone.
    kept: Vec<UnitId>,
    /// Mounts that a command of theirs changed since the table was looked at.
    unsure_mounts: Vec<UnitId>,
    /// Units that may have nothing left to be kept for.
    suspects: BTreeSet<UnitId>,
    /// Units taken out of the graph whose slots are not free yet.
    retired: Vec<UnitId>,
    last_job: JobId,
    clock: Clock,
    boot: Boot,
    /// What the kernel's watchdog was last told, if it is told anything.
    ping: Option<Ping>,
    inherited: InheritedLimits,
    /// Whether the groups have the limits for the start and the stop of the
    /// system.
    startup_limits: bool,
    /// How many units were asked to freeze or thaw and do not run again.
    freezers_held: usize,
    actions: Vec<Action>,
    /// Units whose jobs may have become runnable.
    queue: VecDeque<JobId>,
    /// Starts of services from the queue that let sockets go first.
    held: VecDeque<JobId>,
    /// Sockets that began to start and may not be open yet.
    opening: Vec<UnitId>,
    /// Units to look at once the jobs at hand are planned: whether anything
    /// still needs them, or still holds them up.
    doubts: VecDeque<UnitId>,
    /// The lowest priority of its own that the manager still logs.
    log_level: u8,
    watchdog: Watchdog,
    /// Units that lost a job, for what triggers them to hear of it.
    settled: VecDeque<UnitId>,
    deferred: Vec<UnitId>,
    reconsider_deferred: bool,
    invocations: u64,
    /// Random bits that set this boot's invocation IDs apart.
    seed: u64,
}

impl<F: Files> Manager<F> {
    pub fn new(loader: Loader<F>, clock: Clock, seed: u64) -> Manager<F> {
        Manager {
            loader,
            files_changed: false,
            barriers: Barriers::Systemd,
            inherited: [(INFINITY, INFINITY); LIMITS.len()],
            starts_inhibited: false,
            client_environment: BTreeMap::new(),
            reloading: false,
            units: Table::new(),
            fresh: Vec::new(),
            names: HashMap::new(),
            devices: BTreeMap::new(),
            jobs: BTreeMap::new(),
            references: HashMap::new(),
            transient: BTreeSet::new(),
            mounts: HashMap::new(),
            sources: HashMap::new(),
            kept: Vec::new(),
            unsure_mounts: Vec::new(),
            suspects: BTreeSet::new(),
            retired: Vec::new(),
            last_job: 0,
            clock,
            boot: Boot {
                userspace: clock,
                ..Boot::default()
            },
            ping: None,
            startup_limits: true,
            freezers_held: 0,
            actions: Vec::new(),
            queue: VecDeque::new(),
            held: VecDeque::new(),
            opening: Vec::new(),
            doubts: VecDeque::new(),
            log_level: 6,
            watchdog: Watchdog::default(),
            settled: VecDeque::new(),
            deferred: Vec::new(),
            reconsider_deferred: false,
            invocations: 0,
            seed,
        }
    }

    /// Set the policy before the first load or a daemon reload. Units
    /// already in the graph keep their edges until they are read again.
    pub fn set_barriers(&mut self, barriers: Barriers) {
        self.barriers = barriers;
    }

    /// Takes over the limits that the processes of units start with.
    pub fn set_inherited_limits(&mut self, limits: InheritedLimits) {
        self.inherited = limits;
    }

    /// The limits of a unit whose files say nothing of them.
    pub(crate) fn default_limits(&self) -> InheritedLimits {
        let defaults = self.loader.defaults();
        std::array::from_fn(|resource| {
            defaults.limits[resource].unwrap_or(self.inherited[resource])
        })
    }

    /// Takes what units have of the manager. Units read before keep what they
    /// got until they are read again.
    pub fn set_unit_defaults(&mut self, defaults: UnitDefaults) {
        self.loader.set_defaults(defaults);
    }

    /// How long a unit has to stop, unless its files say otherwise, and what
    /// is left at the end of the system to end by itself.
    pub fn stop_timeout(&self) -> Usec {
        self.loader.defaults().stop_timeout
    }

    /// The control groups whose own processes are to outlive the units, as
    /// `SurviveFinalKillSignal=` says.
    pub fn surviving_groups(&self) -> Vec<String> {
        let units = self.units.values().map(|entry| &entry.unit);
        units
            .filter(|unit| unit.survive_final_kill)
            .map(|unit| unit.group_path())
            .collect()
    }

    /// Another kernel runs from here on, for the units that are read then.
    pub fn set_kernel_release(&mut self, release: String) {
        self.loader.set_kernel_release(release);
    }

    /// Takes over what was timed before the manager was there.
    pub fn set_boot(&mut self, boot: Boot) {
        self.boot = boot;
    }

    /// Takes what the manager's machine told the kernel's watchdog, or that it
    /// has none to tell.
    pub fn set_ping(&mut self, ping: Option<Ping>) {
        self.ping = ping;
    }

    /// Keep the control plane alive after a failed boot prerequisite. This
    /// applies equally to the initial transaction and later activation.
    pub fn inhibit_starts(&mut self) {
        self.starts_inhibited = true;
    }

    pub fn handle(&mut self, clock: Clock, event: Event) -> Vec<Action> {
        self.clear_retired(&event);
        self.clock = clock;
        let gone = |unit| self.units.get(unit).is_none() || self.retired.contains(&unit);
        match event {
            event if !event.unit().is_some_and(gone) => {
                let ran = match event {
                    Event::Spawned { unit, .. }
                    | Event::Signalled { unit, any: true }
                    | Event::Device { unit, .. } => Some(unit),
                    _ => None,
                };
                self.on_event(event);
                if let Some(unit) = ran {
                    self.announce_job(unit);
                }
            }
            // The unit it is about is gone, but somebody waits for an answer.
            Event::Adopted {
                client: Some(client),
                result,
                ..
            } => self.actions.push(Action::Reply { client, result }),
            Event::Accepted { connection, .. } => {
                self.actions.push(Action::CloseConnection(connection))
            }
            _ => {}
        }
        self.expire();
        loop {
            self.run_jobs();
            if let Some(unit) = self.settled.pop_front() {
                self.job_ended(unit);
                continue;
            }
            match self.doubts.pop_front() {
                Some(unit) => self.resolve_doubt(unit),
                None if std::mem::take(&mut self.reconsider_deferred) => self.retry_sockets(),
                None if self.queue.is_empty() => break,
                None => {}
            }
        }
        self.collect();
        if self.boot.finish == Clock::default() && self.last_job != 0 && self.jobs.is_empty() {
            self.boot.finish = clock;
            self.actions.push(Action::StartupFinished);
        }
        self.follow_startup();
        let actions = std::mem::take(&mut self.actions);
        for action in &actions {
            if let Action::UnitChanged(unit) = action {
                self.units[*unit].change_queued = false;
            }
        }
        actions
    }

    /// The kernel's watchdog, which whoever runs the manager tells.
    pub fn watchdog(&mut self) -> &mut Watchdog {
        &mut self.watchdog
    }

    /// Takes the level to start logging at from `LogLevel=` of `system.conf`,
    /// which `systemd.log_level=` on the kernel's command line overrides.
    pub fn configure_log(&mut self, settings: &SystemConf, command_line: &str) {
        let configured = settings.values("LogLevel");
        let forced = command_line
            .split_whitespace()
            .filter_map(|word| word.strip_prefix("systemd.log_level="));
        for level in configured.chain(forced).filter_map(|it| priority(it).ok()) {
            self.log_level = level;
        }
    }

    /// Whether a message of the manager's own at `priority` goes into the
    /// log, as `LogLevel` says.
    pub fn logs(&self, priority: u8) -> bool {
        priority <= self.log_level
    }

    /// Record the first change in place, so each observer can read all
    /// properties together when the event has settled.
    fn unit_changed(&mut self, unit: UnitId) {
        if !self.units[unit].change_queued {
            self.units[unit].change_queued = true;
            self.actions.push(Action::UnitChanged(unit));
        }
    }

    /// When something is due though no event comes, on the monotonic clock.
    pub fn deadline(&self) -> Option<Usec> {
        let units = self.units.values().filter_map(|entry| match &entry.state {
            State::Service(service) => service.deadline(),
            State::Scope(scope) => scope.deadline,
            State::Socket(socket) => socket.deadline,
            State::Mount(mount) => mount.deadline,
            State::Automount(automount) => automount.deadline,
            State::Timer(timer) => timer.deadline(self.clock),
            _ => None,
        });
        let jobs = self.jobs.values().filter_map(|job| job.deadline);
        let doubts = self.units.values().filter_map(|entry| entry.doubt_at);
        units
            .chain(doubts)
            .chain(jobs)
            .filter(|deadline| *deadline != INFINITY)
            .min()
    }

    fn on_event(&mut self, event: Event) {
        match event {
            Event::Tick => {}
            Event::Request {
                client,
                request,
                units,
                mode,
            } => self.request(client, request, &units, mode),
            Event::QueueJob {
                client,
                request,
                name,
                mode,
            } => {
                let before = self.actions.len();
                let result = self.queue_job(client, request, &name, mode);
                if result.is_err() {
                    self.suspect_new(before);
                }
                self.job_reply(client, result);
            }
            Event::StartTransient {
                client,
                units,
                mode,
            } => {
                let result = self.start_transient(client, units, mode);
                self.job_reply(client, result);
            }
            Event::Abandon { client, name } => {
                let result = self.abandon(&name);
                self.actions.push(Action::Reply { client, result });
            }
            Event::Attach { client, target } => self.actions.push(Action::Adopt {
                unit: target.unit,
                processes: target.processes,
                subgroup: target.subgroup,
                client: Some(client),
            }),
            Event::Adopted {
                unit,
                client,
                result,
            } => match client {
                Some(client) => self.actions.push(Action::Reply { client, result }),
                None => self.scope_adopted(unit, result),
            },
            Event::SetProperties { client, settings } => {
                let result = self.apply_settings(settings);
                self.actions.push(Action::Reply { client, result });
            }
            Event::Reference { client, name, add } => {
                let result = self.reference(client, &name, add);
                self.actions.push(Action::Reply { client, result });
            }
            Event::CancelJob { client, id } => {
                let result = if self.jobs.contains_key(&id) {
                    self.finish_job(id, JobResult::Canceled);
                    Ok(())
                } else {
                    Err(Refusal::NoSuchJob(id))
                };
                self.actions.push(Action::Reply { client, result });
            }
            Event::ClearJobs { client } => {
                let ids: Vec<JobId> = self.jobs.keys().copied().collect();
                for id in ids {
                    // One that goes may take others with it.
                    if self.jobs.contains_key(&id) {
                        self.finish_job(id, JobResult::Canceled);
                    }
                }
                let result = Ok(());
                self.actions.push(Action::Reply { client, result });
            }
            Event::KillUnit {
                client,
                name,
                whom,
                signal,
            } => {
                let action =
                    self.kill_unit(client, &name, whom, signal)
                        .unwrap_or_else(|problem| Action::Reply {
                            client,
                            result: Err(problem),
                        });
                self.actions.push(action);
            }
            Event::QueueSignal {
                client,
                name,
                whom,
                signal,
                value,
            } => {
                let queued = self.queue_signal(client, &name, whom, signal, value);
                let action = queued.unwrap_or_else(|reason| Action::Reply {
                    client,
                    result: Err(reason),
                });
                self.actions.push(action);
            }
            Event::KillResult { request, any } => self.actions.push(request.reply(any)),
            Event::Freeze {
                client,
                name,
                frozen,
            } => {
                if let Err(reason) = self.freeze_unit(client, &name, frozen) {
                    let result = Err(reason);
                    self.actions.push(Action::Reply { client, result });
                }
            }
            Event::Froze {
                unit,
                frozen,
                result,
            } => self.froze(unit, frozen, result),
            Event::Clean { client, name, what } => {
                let result = self.clean_unit(&name, &what);
                self.actions.push(Action::Reply { client, result });
            }
            Event::ResetFailed(names) => self.reset_failed(&names),
            Event::UnitFilesChanged => {
                self.files_changed = true;
                self.actions.push(Action::UnitFilesChanged);
            }
            Event::Generating => {
                self.reloading = true;
                self.actions.push(Action::Reloading(true));
            }
            Event::DaemonReload => {
                if !std::mem::take(&mut self.reloading) {
                    self.actions.push(Action::Reloading(true));
                }
                self.reload_files();
                self.actions.push(Action::Reloading(false));
            }
            Event::OneshotFinished { unit, success } => {
                self.main_exited(unit, Exit::Status(i32::from(!success)), false);
            }
            Event::Spawned { unit, role, pid } => self.spawned(unit, role, pid),
            Event::Executed { unit, pid } => self.service_executed(unit, pid),
            Event::Exited {
                unit,
                pid,
                exit,
                starved,
            } => match self.units[unit].state {
                State::Service(_) => self.service_exited(unit, pid, exit, starved),
                State::Scope(_) if starved => self.scope_starved(unit),
                State::Socket(_) => self.socket_exited(unit, pid, exit),
                State::Mount(_) => self.mount_exited(unit, pid, exit),
                _ => {}
            },
            Event::Starved { unit } => match self.units[unit].state {
                State::Service(_) => self.service_starved(unit),
                State::Scope(_) => self.scope_starved(unit),
                _ => {}
            },
            Event::KilledByOomd { unit, processes } => {
                let number = processes.map_or("some".into(), |number| number.to_string());
                let text = format!("systemd-oomd killed {number} process(es) in this unit.");
                self.log_unit(unit, 5, &text);
                match self.units[unit].state {
                    State::Service(_) => self.service_short_of_memory(unit),
                    State::Scope(_) => self.scope_starved(unit),
                    _ => {}
                }
            }
            Event::Released { unit } => self.units[unit].occupied = false,
            Event::Empty { unit } => match self.units[unit].state {
                State::Service(_) => self.service_empty(unit),
                State::Scope(_) => self.scope_empty(unit),
                State::Socket(_) => self.socket_empty(unit),
                State::Mount(_) => self.mount_empty(unit),
                _ => {}
            },
            Event::Signalled { unit, any } if !any => match self.units[unit].state {
                State::Service(_) => self.service_nothing_to_kill(unit),
                State::Scope(_) => self.scope_empty(unit),
                State::Socket(_) => self.socket_nothing_to_kill(unit),
                State::Mount(_) => self.mount_empty(unit),
                _ => {}
            },
            Event::Signalled { .. } => {}
            Event::Checked {
                unit,
                conditions,
                asserts,
            } => self.checked(unit, conditions, asserts),
            Event::Vanished { unit, pid } => self.service_vanished(unit, pid),
            Event::Notified { unit, pid, message } => self.service_notified(unit, pid, &message),
            Event::Listening { unit, result } => self.socket_listening(unit, result),
            Event::Ready { unit } => self.socket_ready(unit),
            Event::Accepted {
                unit,
                connection,
                peer,
            } => self.socket_accepted(unit, connection, peer),
            Event::PathChanged {
                unit,
                holds,
                changed,
            } => match self.units[unit].state {
                State::Device { watching: true, .. } if holds.is_some() => {
                    self.device_appeared(unit)
                }
                // A job may have ended or udev taken over since the event was queued.
                State::Device { .. } => {}
                _ => self.path_changed(unit, changed.or(holds)),
            },
            Event::Unwatched { unit, problem } => match self.units[unit].state {
                State::Device { .. } => {
                    self.log_unit(unit, 3, format!("cannot watch its node: {problem}"))
                }
                _ => self.path_unwatched(unit, &problem),
            },
            Event::Automounted { unit, result } => self.automount_ready(unit, result),
            Event::AutomountAsked {
                unit,
                token,
                is_idle,
            } => self.automount_asked(unit, token, is_idle),
            Event::AutomountLost { unit } => self.automount_lost(unit),
            Event::Udev(devices) => self.update_devices(devices),
            Event::Device { unit, present } => self.device_node(unit, present),
            Event::Disk { unit, present } => self.disk_found(unit, present),
            Event::Stamp { unit, realtime } => self.timer_stamp(unit, realtime),
            Event::BusName {
                unit,
                owner,
                from_signal,
            } => match self.units[unit].state {
                State::Scope(_) => self.scope_bus_name(unit, owner),
                _ => self.service_bus_name(unit, owner, from_signal),
            },
            Event::BusNamePid { unit, pid } => self.service_bus_pid(unit, pid),
            Event::PidFile { unit, pid } => self.service_pid_file(unit, pid),
            Event::MainGuessed { unit, pid } => self.service_main_guessed(unit, pid),
            Event::Zone => self.zone_changed(),
            Event::ClockSet => self.clock_set(),
            Event::Mounts(changes) => self.mounts_changed(changes),
            Event::Swaps(swaps) => self.swaps_changed(swaps),
        }
    }

    /// Answers a call for a job. As in systemd, the job is announced before,
    /// and what other units have to say comes later: the call may have loaded
    /// hundreds of them.
    fn job_reply(&mut self, client: u64, result: Result<JobId, Refusal>) {
        let at = self
            .actions
            .iter()
            .position(
                |action| matches!(action, Action::JobNew { id, .. } if result.as_ref() != Ok(id)),
            )
            .unwrap_or(self.actions.len());
        let jobs = self.actions.split_off(at);
        let mut before = std::mem::take(&mut self.actions);
        let mut others = Vec::new();
        if let Some(job) = result.as_ref().ok().and_then(|id| self.jobs.get(id)) {
            let ended: Vec<UnitId> = before
                .iter()
                .filter_map(|action| match action {
                    Action::JobRemoved { unit, .. } => Some(*unit),
                    _ => None,
                })
                .collect();
            // Transient units are those that the call made, and the end of a
            // job comes after the change of its unit.
            let can_wait = |unit: UnitId| {
                unit != job.unit && !ended.contains(&unit) && !self.transient.contains(&unit)
            };
            (others, before) = before.into_iter().partition(|action| match action {
                Action::UnitNew(name) => self.find(name).is_some_and(can_wait),
                Action::UnitChanged(unit) => can_wait(*unit),
                _ => false,
            });
        }
        self.actions = before;
        self.actions.push(Action::JobReply { client, result });
        self.actions.extend(others.into_iter().chain(jobs));
    }

    /// Lets every deadline that has passed take effect.
    fn expire(&mut self) {
        let now = self.clock.monotonic;
        for unit in self.units.ids() {
            let due = |deadline: Option<Usec>| deadline.is_some_and(|at| at <= now);
            if due(self.units[unit].doubt_at) {
                self.units[unit].doubt_at = None;
                self.doubts.push_back(unit);
            }
            match &self.units[unit].state {
                State::Service(service) if due(service.deadline()) => self.service_timeout(unit),
                State::Scope(scope) if due(scope.deadline) => self.scope_timeout(unit),
                State::Socket(socket) if due(socket.deadline) => self.socket_timeout(unit),
                State::Mount(mount) if due(mount.deadline) => self.mount_timeout(unit),
                State::Automount(automount) if due(automount.deadline) => self.automount_due(unit),
                State::Timer(timer) if due(timer.deadline(self.clock)) => self.timer_elapsed(unit),
                _ => {}
            }
        }
        let late: Vec<JobId> = self
            .jobs
            .iter()
            .filter(|(_, job)| job.deadline.is_some_and(|at| at <= now))
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            self.job_timeout(id);
        }
    }

    // Units and the graph.

    /// The unit called `name`, loaded with everything it refers to if it is
    /// new. Files written since the last reload count for what is new.
    fn unit(&mut self, name: &Name) -> UnitId {
        if let Some(&unit) = self.names.get(name) {
            return unit;
        }
        self.loader.refresh();
        let unit = self.add(name);
        self.link_new();
        unit
    }

    /// A missing unit now has a configuration. Follow any new dependencies
    /// and order targets that already referred to it while it was missing.
    fn link_existing(&mut self, unit: UnitId) {
        self.link_one(unit);
        self.link_new();
        self.order_target(unit);
    }

    /// Links the units that were added since the last call.
    fn link_new(&mut self) {
        // Every dependency needs an entry, for its ordering if nothing else,
        // and those entries have dependencies.
        let mut next = 0;
        while let Some(&unit) = self.fresh.get(next) {
            self.link_one(unit);
            next += 1;
        }
        for unit in std::mem::take(&mut self.fresh) {
            self.order_target(unit);
        }
    }

    /// Loads one unit without its dependencies.
    fn add(&mut self, name: &Name) -> UnitId {
        if let Some(&unit) = self.names.get(name) {
            return unit;
        }
        let canonical = self.loader.canonical(name);
        if let Some(&unit) = self.names.get(&canonical) {
            self.call(unit, name.clone());
            return unit;
        }
        let unit = self.read(&canonical);
        let aliases = unit.aliases.clone();
        let id = self.units.insert(Entry::new(unit));
        self.fresh.push(id);
        for name in aliases.into_iter().chain([name.clone(), canonical]) {
            self.call(id, name);
        }
        self.actions.push(Action::UnitNew(self.name(id)));
        self.report_load(id);
        id
    }

    /// Has `name` lead to `unit`.
    fn call(&mut self, unit: UnitId, name: Name) {
        if self.names.insert(name.clone(), unit) != Some(unit) {
            self.units[unit].names.push(name);
        }
    }

    fn read(&self, name: &Name) -> Unit {
        let mut unit = if name.kind() == Kind::Scope
            && self
                .find(name)
                .is_some_and(|id| self.transient.contains(&id))
        {
            // A reload keeps the existing scope's process state.
            self.loader.load_fragment(name)
        } else {
            self.loader.load(name)
        };
        if unit.load == Load::Loaded {
            unit.add_defaults(self.barriers, &|name| {
                self.loader.exists(name) || self.is_mounted(name)
            });
        }
        unit
    }

    /// Whether a mount without a file is there, so that what needs its path
    /// is ordered with it.
    fn is_mounted(&self, name: &Name) -> bool {
        self.names.get(name).is_some_and(
            |unit| matches!(&self.units[*unit].state, State::Mount(mount) if mount.present),
        )
    }

    fn report_load(&mut self, unit: UnitId) {
        if self.units[unit].unit.transient {
            self.transient.insert(unit);
            self.suspects.insert(unit);
        } else {
            self.transient.remove(&unit);
        }
        self.unit_changed(unit);
        let loaded = &self.units[unit].unit;
        let mut lines = Vec::new();
        if let Load::Bad(problem) = &loaded.load {
            lines.push((3, format!("unit cannot be used: {problem}")));
        }
        for notice in &loaded.notices {
            if notice.kind != crate::config::NoticeKind::NotApplied {
                let text = format!("{}:{}: {}", notice.file, notice.line, notice.text);
                lines.push((4, text));
            }
        }
        let name = loaded.name.clone();
        for (priority, text) in lines {
            self.log(Some(name.clone()), priority, text);
        }
    }

    /// Turns a unit's dependencies into edges, with their inverses, loading
    /// the units at the other end.
    fn link_one(&mut self, unit: UnitId) {
        self.link_device(unit);
        for (dep, names) in self.units[unit].unit.deps.clone() {
            for name in names {
                let other = self.add(&name);
                self.add_edge(unit, dep, other);
            }
        }
    }

    fn add_edge(&mut self, unit: UnitId, dep: Dep, other: UnitId) {
        if unit == other {
            return;
        }
        for (from, dep, to) in [(unit, dep, other), (other, dep.inverse(), unit)] {
            let edges = self.units[from].edges.entry(dep).or_default();
            if !edges.contains(&to) {
                edges.push(to);
                self.unit_changed(from);
            }
        }
    }

    /// A target comes after the units it pulls in, unless either side does
    /// without default dependencies or the order is given the other way.
    fn order_target(&mut self, unit: UnitId) {
        let is_target = |entry: &Entry| entry.unit.name.kind() == Kind::Target;
        let mut pairs = Vec::new();
        for dep in [Dep::Requires, Dep::Wants, Dep::Requisite, Dep::BindsTo] {
            if is_target(&self.units[unit]) {
                pairs.extend(self.edges(unit, dep).iter().map(|&other| (unit, other)));
            }
            let pulls = self.edges(unit, dep.inverse()).iter();
            pairs.extend(pulls.map(|&target| (target, unit)));
        }
        for (target, other) in pairs {
            let applies = is_target(&self.units[target])
                && self.units[target].unit.default_dependencies
                && self.units[other].unit.default_dependencies
                && self.units[other].unit.load == Load::Loaded
                && !self.edges(target, Dep::Before).contains(&other);
            if applies {
                self.add_edge(target, Dep::After, other);
            }
        }
    }

    fn edges(&self, unit: UnitId, dep: Dep) -> &[UnitId] {
        self.units[unit].edges.get(&dep).map_or(&[], Vec::as_slice)
    }

    /// The units at the other end of any of `deps`.
    fn related(&self, unit: UnitId, deps: &[Dep]) -> Vec<UnitId> {
        deps.iter()
            .flat_map(|dep| self.edges(unit, *dep).iter().copied())
            .collect()
    }

    /// Reads every unit's files again, keeping where each unit stands.
    fn reload_files(&mut self) {
        self.zone_changed();
        self.loader.rescan();
        self.files_changed = false;
        let mut limits = Vec::new();
        let mut managed_oom = Vec::new();
        let mut slice_filter_changed = false;
        let mut read_mounts = false;
        let mut waits = Vec::new();
        let units = self.units.ids();
        for &unit in &units {
            if self.find(self.name_of(unit)) != Some(unit) {
                continue;
            }
            self.unit_changed(unit);
            self.units[unit].edges.clear();
            let name = self.units[unit].unit.name.clone();
            let fresh = self.read(&name);
            // A unit that runs keeps the settings it runs with if its files
            // are gone. One that never had any, such as a mount of somebody
            // else's, misses nothing.
            let running = !self.active(unit).is_down();
            if fresh.load == Load::Loaded || !running {
                for alias in &fresh.aliases {
                    if !self.names.contains_key(alias) {
                        self.call(unit, alias.clone());
                    }
                }
                let limited = running && self.units[unit].unit.resources != fresh.resources;
                let notify_oom = running && fresh.can_set_managed_oom();
                slice_filter_changed |= name.kind() == Kind::Slice
                    && self.units[unit].unit.resources.ip != fresh.resources.ip;
                let mut cut = false;
                let entry = &mut self.units[unit];
                match (&mut entry.state, &entry.unit.body, &fresh.body) {
                    (State::Service(state), Body::Service(old), Body::Service(new)) => {
                        let of = service::commands_of;
                        state.runs.keep(|phase| of(old, phase) == of(new, phase));
                        let phase = state.phase;
                        cut = state.find_command(of(old, phase), of(new, phase));
                    }
                    (State::Socket(state), Body::Socket(old), Body::Socket(new)) => {
                        let of = socket::commands_of;
                        state.runs.keep(|phase| of(old, phase) == of(new, phase));
                    }
                    (State::Timer(state), Body::Timer(old), Body::Timer(new)) => {
                        state.loaded_anew();
                        if old != new {
                            waits.push(unit);
                        }
                    }
                    (State::Path(_), Body::Path(old), Body::Path(new)) if old != new => {
                        waits.push(unit);
                    }
                    _ => {}
                }
                entry.unit = fresh;
                // The lists may be other ones now.
                entry.tested = Default::default();
                self.update_bus_watch(unit);
                self.report_load(unit);
                if cut {
                    let text = "no command follows the one that runs, which its files do not have any more";
                    self.log_unit(unit, 4, text);
                }
                if limited {
                    limits.push(unit);
                }
                if notify_oom {
                    managed_oom.push(unit);
                }
            } else if self.units[unit].unit.source.is_some() {
                // A mount without a file is what the kernel says it is.
                let mounted = self.mounts.contains_key(&name);
                if mounted && fresh.load == Load::NotFound {
                    read_mounts = true;
                }
                self.units[unit].unit.load = fresh.load;
            }
        }
        for &unit in &units {
            if self.find(self.name_of(unit)) == Some(unit) {
                self.link_one(unit);
            }
        }
        self.link_new();
        for &unit in &units {
            self.order_target(unit);
        }
        for unit in waits {
            self.wait_anew(unit);
        }
        // One whose files are gone stays only while something counts on it,
        // as one that was only looked at does. What counted on it may not say
        // so any more.
        let gone = units.into_iter().filter(|&unit| {
            let entry = self.units.get(unit);
            entry.is_some_and(|entry| entry.unit.load == Load::NotFound || self.is_passing(unit))
        });
        let gone: Vec<UnitId> = gone.collect();
        self.suspects.extend(gone);
        if read_mounts {
            self.actions.push(Action::ReadMounts);
        }
        if slice_filter_changed {
            limits.extend(self.filtered_by_slices());
            limits.sort_unstable();
            limits.dedup();
        }
        for id in limits {
            self.actions.push(Action::Limit(Box::new(self.group(id))));
        }
        for id in managed_oom {
            self.actions.push(Action::ManagedOomUpdate(id));
        }
        // Jobs may have nothing to wait for any more, or each other.
        self.untangle();
        self.queue.extend(self.jobs.keys());
    }

    fn name(&self, unit: UnitId) -> Name {
        self.units[unit].unit.name.clone()
    }

    // States.

    fn active(&self, unit: UnitId) -> Active {
        match &self.units[unit].state {
            State::Plain { up } | State::Device { present: up, .. } => match up {
                true => Active::Active,
                false => Active::Inactive,
            },
            State::Service(service) => service.active(),
            State::Scope(scope) => scope.active(),
            State::Socket(socket) => socket.active(),
            State::Mount(mount) => mount.active(),
            State::Automount(automount) => automount.active(),
            State::Timer(timer) => timer.active(),
            State::Path(path) => path.active(),
        }
    }

    /// The state of the unit's type, such as `running` or `mounted`.
    fn sub_state(&self, unit: UnitId) -> &'static str {
        match &self.units[unit].state {
            State::Plain { up: true } => "active",
            State::Device { present: true, .. } => "plugged",
            State::Plain { .. } | State::Device { .. } => "dead",
            State::Service(service) => service.sub_state(),
            State::Scope(scope) => scope.sub_state(),
            State::Socket(socket) => socket.sub_state(),
            State::Mount(mount) => mount.sub_state(self.name_of(unit).kind()),
            State::Automount(automount) => automount.sub_state(),
            State::Timer(timer) => timer.sub_state(),
            State::Path(path) => path.sub_state(),
        }
    }

    fn set_plain(&mut self, unit: UnitId, up: bool) {
        let before = self.active(unit);
        if let State::Plain { up: state } = &mut self.units[unit].state {
            *state = up;
        }
        if self.name_of(unit).kind() == Kind::Slice {
            match up {
                true => {
                    let group = self.group(unit);
                    self.actions.push(Action::Limit(Box::new(group)));
                }
                false => self.release_group(unit, Vec::new()),
            }
        }
        self.changed(unit, before, true);
    }

    /// How the last run of a unit ended, for those whose end is nothing but
    /// their change of state.
    fn result(&self, unit: UnitId) -> Option<&'static str> {
        Some(match &self.units[unit].state {
            State::Scope(scope) => scope.outcome.as_str(),
            State::Socket(socket) => socket.result(),
            State::Mount(mount) => mount.outcome.as_str(),
            State::Automount(automount) => automount.result(),
            State::Timer(_) => self.timer_result(unit),
            State::Path(path) => path.failed.unwrap_or("success"),
            State::Service(_) | State::Plain { .. } | State::Device { .. } => return None,
        })
    }

    /// Follows up on a unit's state having changed from `before`: ends or
    /// fails its job, and lets the change spread to the units tied to it.
    /// `reloaded` says whether a reload that ended went well.
    fn changed(&mut self, unit: UnitId, before: Active, reloaded: bool) {
        self.unit_changed(unit);
        self.suspect(unit);
        let after = self.active(unit);
        if after.is_down() && (!before.is_down() || after == Active::Failed) && before != after {
            if let Some(result) = self.result(unit) {
                self.log_end(unit, result);
            }
        }
        if before != after
            && (after.is_down() || after.is_up())
            && self.units[unit].unit.can_set_managed_oom()
        {
            self.actions.push(Action::ManagedOomUpdate(unit));
        }
        let clock = self.clock;
        let times = &mut self.units[unit].times;
        times.state_change = clock;
        if before.is_down() && !after.is_down() {
            times.inactive_exit = clock;
        }
        if !before.is_down() && after.is_down() {
            times.inactive_enter = clock;
            self.reconsider_deferred = true;
        }
        if !before.is_up() && after.is_up() {
            times.active_enter = clock;
        }
        if before.is_up() && !after.is_up() {
            times.active_exit = clock;
        }
        self.thaw_ended(unit);

        let unexpected = self.job_follows(unit, after, reloaded);
        if unexpected && before != after {
            let down = |active: Active| {
                active.is_down() || matches!(active, Active::Deactivating | Active::Maintenance)
            };
            let (was_down, is_down) = (down(before), down(after));
            if was_down && !is_down {
                self.pull_along(unit);
            } else if !was_down && is_down {
                self.drag_down(unit);
            }
        }
        if before != after {
            // A service that starts again by itself has told of the end of its
            // last run when the job for the next one takes it down once more.
            let between_runs = match &self.units[unit].state {
                State::Service(service) => service.is_between_runs(),
                _ => false,
            };
            if after == Active::Failed {
                let action = self.units[unit].unit.failure_action;
                self.emergency(unit, action, "failed");
                self.start_related(unit, Dep::OnFailure);
            }
            let ended = !before.is_down() && before != Active::Maintenance;
            if after == Active::Inactive && ended && !between_runs {
                let action = self.units[unit].unit.success_action;
                self.emergency(unit, action, "ended");
                self.start_related(unit, Dep::OnSuccess);
            }
            for other in self.related(
                unit,
                &[
                    Dep::Requires,
                    Dep::Requisite,
                    Dep::Wants,
                    Dep::BindsTo,
                    Dep::Upholds,
                    Dep::BoundBy,
                ],
            ) {
                self.doubts.push_back(other);
            }
            self.doubts.push_back(unit);
        }
        self.tell_triggers(unit);
        self.queue_neighbours(unit);
    }

    /// Lets the sockets, timers, paths and automounts that start a unit follow
    /// it.
    fn tell_triggers(&mut self, unit: UnitId) {
        for trigger in self.related(unit, &[Dep::TriggeredBy]) {
            match self.units[trigger].state {
                State::Socket(_) => self.socket_service_changed(trigger, unit),
                State::Timer(_) => self.timer_unit_changed(trigger, unit),
                State::Path(_) => self.path_unit_changed(trigger, unit),
                State::Automount(_) => self.automount_unit_changed(trigger, unit),
                _ => {}
            }
        }
    }

    /// A start may end without the unit changing its state: a condition did
    /// not hold, what it needs failed, it took too long or was canceled. What
    /// triggered it then waits for the next occasion. A mount may also have
    /// been there already, for which somebody waits at its automount.
    fn job_ended(&mut self, unit: UnitId) {
        let is_mount = matches!(self.units[unit].state, State::Mount(_));
        if self.active(unit).is_down() || is_mount {
            self.tell_triggers(unit);
        }
    }

    /// A unit came up without a job: start what it needs, stop what it
    /// conflicts with.
    fn pull_along(&mut self, unit: UnitId) {
        let ends = |active: Active| active.is_down() || active == Active::Deactivating;
        // What is only wanted gives way to a job in place.
        for (deps, mode) in [
            (&[Dep::Requires, Dep::BindsTo][..], JobMode::Replace),
            (&[Dep::Wants], JobMode::Fail),
        ] {
            for other in self.related(unit, deps) {
                let ordered = self.edges(unit, Dep::After).contains(&other);
                let exists = self.units[other].unit.load != Load::NotFound;
                if !ordered && exists && ends(self.active(other)) {
                    self.enqueue(other, Request::Start, mode);
                }
            }
        }
        for other in self.related(unit, &[Dep::Conflicts, Dep::ConflictedBy]) {
            if !ends(self.active(other)) {
                self.enqueue(other, Request::Stop, JobMode::Replace);
            }
        }
    }

    /// A unit went down without a job: stop what cannot be without it.
    fn drag_down(&mut self, unit: UnitId) {
        for other in self.related(unit, &[Dep::BoundBy, Dep::PropagatesStopTo]) {
            let active = self.active(other);
            if !active.is_down() && active != Active::Deactivating {
                self.enqueue(other, Request::Stop, JobMode::Replace);
            }
        }
    }

    fn start_related(&mut self, unit: UnitId, dep: Dep) {
        let settings = &self.units[unit].unit;
        let mode = match dep {
            Dep::OnSuccess => settings.on_success_job_mode,
            _ => settings.on_failure_job_mode,
        };
        let others = self.related(unit, &[dep]);
        if others.is_empty() {
            return;
        }
        if !self.count_favour(unit) {
            let text = format!("{}= dependencies triggered too often", dep.as_str());
            self.log_unit(unit, 4, text);
            return;
        }
        self.log_unit(
            unit,
            5,
            format!("Triggering {}= dependencies.", dep.as_str()),
        );
        for other in others {
            self.enqueue(other, Request::Start, mode);
        }
    }

    /// Stops a unit that nothing needs, or that has lost what it is bound
    /// to, and starts one that others hold up.
    fn resolve_doubt(&mut self, unit: UnitId) {
        if self.units[unit].job.is_some() || self.units[unit].doubt_at.is_some() {
            return;
        }
        let Some((request, why)) = self.doubt_about(unit) else {
            return;
        };
        // Two units may each undo what the other asks for.
        if !self.count_favour(unit) {
            let text = "started or stopped too often by others, leaving it alone for a while";
            self.log_unit(unit, 4, text);
            self.units[unit].doubt_at = Some(self.clock.monotonic + FAVOUR_INTERVAL);
            return;
        }
        self.log_unit(unit, 6, why);
        self.enqueue(unit, request, JobMode::Fail);
    }

    /// Counts what the manager does for or because of `unit` with nobody
    /// asking, and says whether it has not been doing so over and over.
    fn count_favour(&mut self, unit: UnitId) -> bool {
        let now = self.clock.monotonic;
        let favours = &mut self.units[unit].favours;
        favours.retain(|at| now.saturating_sub(*at) < FAVOUR_INTERVAL);
        let few = favours.len() < FAVOUR_BURST;
        if few {
            favours.push_back(now);
        }
        few
    }

    /// What the units around `unit` ask of it as it stands, and why.
    fn doubt_about(&self, unit: UnitId) -> Option<(Request, &'static str)> {
        let any = |deps: &[Dep], holds: &dyn Fn(UnitId) -> bool| {
            self.related(unit, deps).into_iter().any(holds)
        };
        // Nothing could be done to it until it is thawed.
        if self.is_frozen(unit) {
            return None;
        }
        let active = self.active(unit);
        if active.is_down() {
            let held = any(&[Dep::UpheldBy], &|other| self.active(other).is_up());
            return held.then_some((Request::Start, "another unit holds it up, starting"));
        }
        if !active.is_up() {
            return None;
        }
        let needed_by = [
            Dep::RequiredBy,
            Dep::RequisiteOf,
            Dep::WantedBy,
            Dep::BoundBy,
            Dep::UpheldBy,
        ];
        let needs =
            |other: UnitId| self.units[other].job.is_some() || !self.active(other).is_down();
        if self.units[unit].unit.stop_when_unneeded && !any(&needed_by, &needs) {
            return Some((Request::Stop, "nothing needs it any more, stopping"));
        }
        let lost = any(&[Dep::BindsTo], &|other| {
            self.units[other].job.is_none() && self.active(other).is_down()
        });
        lost.then_some((Request::Stop, "what it is bound to is gone, stopping"))
    }

    fn emergency(&mut self, unit: UnitId, action: EmergencyAction, why: &str) {
        let target = match action {
            EmergencyAction::None => return,
            EmergencyAction::Poweroff => "poweroff.target",
            EmergencyAction::Reboot => "reboot.target",
            EmergencyAction::Kexec => "kexec.target",
            EmergencyAction::Halt => "halt.target",
            force => {
                self.log_unit(unit, 5, format!("unit {why}, ending the system"));
                self.actions.push(Action::System(force));
                return;
            }
        };
        self.log_unit(unit, 5, format!("unit {why}, starting {target}"));
        let target = self.unit(&Name::new(target));
        self.enqueue(target, Request::Start, JobMode::ReplaceIrreversibly);
    }

    fn reset_failed(&mut self, names: &[Name]) {
        let units: Vec<UnitId> = match names {
            [] => (self.units.ids().into_iter())
                .filter(|&id| self.find(self.name_of(id)) == Some(id))
                .collect(),
            names => names.iter().map(|name| self.ask(name)).collect(),
        };
        for unit in units {
            self.unit_changed(unit);
            self.units[unit].starts.clear();
            self.units[unit].limited = false;
            let before = self.active(unit);
            match &mut self.units[unit].state {
                State::Service(service) => service.reset_failed(),
                State::Scope(scope) => scope.reset_failed(),
                State::Socket(socket) => socket.reset_failed(),
                State::Mount(mount) => mount.reset_failed(),
                State::Automount(automount) => automount.reset_failed(),
                State::Timer(timer) => timer.reset_failed(),
                State::Path(path) => path.reset_failed(),
                _ => {}
            }
            if self.active(unit) != before {
                self.changed(unit, before, true);
            }
        }
    }

    // Starting and stopping, whatever the type.

    /// Begins to start a unit whose job may run.
    fn start(&mut self, unit: UnitId) -> Result<(), JobResult> {
        if self.starts_inhibited {
            return Err(JobResult::Dependency);
        }
        match self.active(unit) {
            Active::Active | Active::Reloading => return Err(JobResult::Done),
            _ if self.units[unit].checking => return Ok(()),
            _ => {}
        }
        // Starting what is on its way up already does nothing more, and what
        // is on its way down has to get there first.
        if let Some(progress) = self.start_under_way(unit) {
            return progress;
        }
        // Its conditions are about the first run, and may well speak against the
        // next, as one that asks for a file not to be there yet.
        if let State::Service(service) = &self.units[unit].state {
            if service.starts_again() {
                return self.start_body(unit);
            }
        }
        let Unit {
            conditions,
            asserts,
            ..
        } = &self.units[unit].unit;
        if conditions.is_empty() && asserts.is_empty() {
            let (clock, entry) = (self.clock, &mut self.units[unit]);
            entry.conditions = Some(true);
            entry.unmet = None;
            entry.asserts = Some(true);
            entry.times.condition = clock;
            entry.times.assert = clock;
            return self.start_body(unit);
        }
        let action = Action::Check {
            unit,
            conditions: conditions.clone(),
            asserts: asserts.clone(),
        };
        self.units[unit].checking = true;
        self.actions.push(action);
        Ok(())
    }

    fn start_limited(&mut self, unit: UnitId) {
        self.log_unit(unit, 4, "Start request repeated too quickly.");
        let before = self.active(unit);
        self.units[unit].limited = true;
        match &mut self.units[unit].state {
            State::Service(_) => self.service_limited(unit),
            State::Scope(scope) => scope.limited(),
            State::Socket(_) => self.socket_limited(unit),
            State::Mount(_) => self.mount_limited(unit),
            State::Automount(automount) => automount.limited(),
            State::Timer(timer) => timer.fail(),
            State::Path(path) => path.fail("start-limit-hit"),
            State::Plain { .. } | State::Device { .. } => {}
        }
        if before != self.active(unit) {
            self.changed(unit, before, true);
        }
        let action = self.units[unit].unit.start_limit_action;
        self.emergency(unit, action, "hit its start limit");
    }

    fn start_under_way(&self, unit: UnitId) -> Option<Result<(), JobResult>> {
        match &self.units[unit].state {
            State::Service(service) => service.start_under_way(),
            _ => match self.active(unit) {
                Active::Activating => Some(Ok(())),
                Active::Deactivating | Active::Maintenance => Some(Err(JobResult::Again)),
                _ => None,
            },
        }
    }

    fn checked(&mut self, unit: UnitId, conditions: Tested, asserts: Option<Tested>) {
        self.unit_changed(unit);
        let (clock, entry) = (self.clock, &mut self.units[unit]);
        entry.checking = false;
        let unmet = conditions.unmet.map(|index| &entry.unit.conditions[index]);
        entry.unmet = unmet.cloned().map(Box::new);
        let holds = entry.unmet.is_none();
        entry.conditions = Some(holds);
        entry.times.condition = clock;
        entry.tested[0] = conditions.results;
        let asserted = asserts.as_ref().map(|asserts| asserts.unmet.is_none());
        if let Some(asserts) = asserts {
            entry.asserts = asserted;
            entry.times.assert = clock;
            entry.tested[1] = asserts.results;
        }
        let Some(job) = self.units[unit].job else {
            return;
        };
        if !matches!(self.jobs[&job].kind, JobKind::Start) {
            return;
        }
        let result = if !holds {
            Err(JobResult::Done)
        } else if asserted == Some(false) {
            Err(JobResult::Assert)
        } else {
            self.start_body(unit)
        };
        if let Err(result) = result {
            self.finish_job(job, result);
        }
    }

    /// Starts a unit whose conditions and assertions hold.
    ///
    /// A start that they skip does not count against the unit's limit: until
    /// `sysinit.target` is up, every service that requires it pulls in what it
    /// wants once more.
    fn start_body(&mut self, unit: UnitId) -> Result<(), JobResult> {
        let lost = self.related(unit, &[Dep::BindsTo]).into_iter().any(|to| {
            self.edges(unit, Dep::After).contains(&to)
                && !matches!(self.active(to), Active::Active | Active::Reloading)
        });
        if lost {
            return Err(JobResult::Dependency);
        }
        let has_limit = !matches!(
            self.units[unit].state,
            State::Plain { .. } | State::Device { .. }
        );
        if has_limit && !self.count_start(unit) {
            self.start_limited(unit);
            return Err(JobResult::Failed);
        }
        self.unit_changed(unit);
        self.units[unit].refused.clear();
        self.report_not_applied(unit);
        self.new_invocation(unit);
        let entry = &mut self.units[unit];
        let fields = entry.unit.exec().map(|exec| &exec.log_extra_fields);
        entry.log_fields = fields.cloned().unwrap_or_default();
        match &self.units[unit].state {
            State::Plain { .. } => self.set_plain(unit, true),
            State::Device { .. } => self.find_device(unit),
            State::Service(_) => self.service_start(unit),
            State::Scope(_) => self.scope_start(unit)?,
            State::Socket(_) => self.socket_start(unit)?,
            State::Mount(_) => self.mount_start(unit),
            State::Automount(_) => self.automount_start(unit)?,
            State::Timer(_) => self.timer_start(unit),
            State::Path(_) => self.path_start(unit),
        }
        Ok(())
    }

    /// Returns true on the first refusal, so the caller can log it once.
    pub fn refused(&mut self, unit: UnitId, setting: &'static str) -> bool {
        let refused = &mut self.units[unit].refused;
        if refused.contains(&setting) {
            return false;
        }
        refused.push(setting);
        true
    }

    /// Says once what the unit asks for and will not get.
    fn report_not_applied(&mut self, unit: UnitId) {
        if !self.units[unit].invocation.is_empty() {
            return;
        }
        let keys = self.units[unit].unit.not_applied().join(", ");
        if !keys.is_empty() {
            self.log_unit(unit, 5, format!("settings not applied: {keys}"));
        }
    }

    fn new_invocation(&mut self, unit: UnitId) {
        self.invocations += 1;
        // splitmix64, to spread a counter over the bits.
        let mix = |value: u64| {
            let value = (value ^ value >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let value = (value ^ value >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
            value ^ value >> 31
        };
        let high = mix(self.seed.wrapping_add(self.invocations));
        let low = mix(high.wrapping_add(0x9e37_79b9_7f4a_7c15));
        self.units[unit].invocation = format!("{high:016x}{low:016x}");
    }

    /// Counts a start against the limit and says whether it is within it. The
    /// first start begins an interval, and the first one after that the next.
    fn count_start(&mut self, unit: UnitId) -> bool {
        let now = self.clock.monotonic;
        let entry = &mut self.units[unit];
        let interval = entry.unit.start_limit_interval;
        let burst = entry.unit.start_limit_burst as usize;
        if interval == 0 || burst == 0 {
            return true;
        }
        let first = entry.starts.front().copied().unwrap_or(now);
        if now.saturating_sub(first) > interval {
            entry.starts.clear();
        }
        if entry.starts.len() >= burst {
            return false;
        }
        entry.starts.push_back(now);
        entry.limited = false;
        true
    }

    /// Begins to stop a unit whose job may run.
    fn stop(&mut self, unit: UnitId) -> Result<(), JobResult> {
        if self.active(unit).is_down() {
            if let State::Service(service) = &mut self.units[unit].state {
                service.give_up_restart();
            }
            return Err(JobResult::Done);
        }
        match &self.units[unit].state {
            State::Plain { .. } => self.set_plain(unit, false),
            State::Device { .. } => {
                // The manager cannot unplug a device, only forget it.
                let before = self.active(unit);
                self.kept.retain(|&kept| kept != unit);
                self.units[unit].state = State::Device {
                    present: false,
                    watching: false,
                    disk: None,
                };
                self.changed(unit, before, true);
            }
            State::Service(_) => self.service_stop(unit),
            State::Scope(_) => self.scope_stop(unit),
            State::Socket(_) => self.socket_stop(unit),
            State::Mount(_) => self.mount_stop(unit),
            State::Automount(_) => self.automount_stop(unit),
            State::Timer(_) => self.timer_stop(unit),
            State::Path(_) => self.path_stop(unit),
        }
        Ok(())
    }

    /// The units that run and whose packets the rules of slices are about.
    pub(super) fn filtered_by_slices(&self) -> Vec<UnitId> {
        let mut units = self.units.ids();
        units.retain(|&unit| {
            let kind = self.name_of(unit).kind();
            let has_group = matches!(
                kind,
                Kind::Service | Kind::Scope | Kind::Socket | Kind::Mount | Kind::Swap
            );
            has_group && !self.active(unit).is_down()
        });
        units
    }

    /// Whether the limits for the start and the stop of the system apply.
    fn starts_or_stops(&self) -> bool {
        self.boot.finish == Clock::default() || self.is_stopping()
    }

    /// Writes the groups of the units with such limits again when a start or
    /// a stop of the system begins or ends.
    fn follow_startup(&mut self) {
        let startup = self.starts_or_stops();
        if std::mem::replace(&mut self.startup_limits, startup) == startup {
            return;
        }
        let units = self.units.iter();
        let limited: Vec<UnitId> = units
            .filter(|(_, entry)| entry.unit.resources.startup != Startup::default())
            .map(|(unit, _)| unit)
            .collect();
        for unit in limited {
            if !self.active(unit).is_down() {
                self.actions.push(Action::Limit(Box::new(self.group(unit))));
            }
        }
    }

    /// The group of `unit` with the limits that apply at this moment. The
    /// rules of its slices are folded into it, so that a local allow can
    /// override a parent's denial: separate cgroup programs would combine
    /// with AND.
    pub fn group(&self, unit: UnitId) -> Group {
        let mut group = self.units[unit].unit.group();
        if self.starts_or_stops() {
            group.resources.use_startup();
        }
        if group.name.kind() != Kind::Slice {
            let path = crate::defaults::group_path(&group.slice, &group.name);
            for part in std::iter::once("-.slice")
                .chain(path.split('/').filter(|part| part.ends_with(".slice")))
            {
                if let Some(parent) = Name::parse(part).and_then(|name| self.find(&name)) {
                    let filter = &self.units[parent].unit.resources.ip;
                    group.resources.ip.deny.extend_from_slice(&filter.deny);
                    group.resources.ip.allow.extend_from_slice(&filter.allow);
                }
            }
        }
        group
    }

    /// Asks for a process of `unit`.
    #[allow(clippy::too_many_arguments)]
    fn spawn(&mut self, unit: UnitId, role: Role, task: Task, exec: Rc<Exec>, with: SpawnWith) {
        let entry = &self.units[unit];
        let mut environment = with.environment;
        environment.push(("INVOCATION_ID".to_string(), entry.invocation.clone()));
        let task = match task {
            Task::Run(command) if command.shell => Task::Run(command.through_shell()),
            task => task,
        };
        self.actions.push(Action::Spawn(Box::new(Spawn {
            unit,
            group: self.group(unit),
            role,
            task,
            exec,
            environment,
            streams: with.streams,
            sockets: with.sockets,
            connection: with.connection,
            non_blocking: with.non_blocking,
            notify: with.notify,
            report_exec: with.report_exec,
            fresh_credentials: with.fresh_credentials,
            rooted: with.rooted,
            joins: self.joins(unit),
        })));
    }

    /// The units `unit` is tied to with `JoinsNamespaceOf=`, over others too.
    fn joins(&self, unit: UnitId) -> Vec<Name> {
        let mut tied = vec![unit];
        let mut next = 0;
        while next < tied.len() {
            for &other in self.edges(tied[next], Dep::JoinsNamespaceOf) {
                if !tied.contains(&other) {
                    tied.push(other);
                }
            }
            next += 1;
        }
        tied[1..].iter().map(|&unit| self.name(unit)).collect()
    }

    fn spawned(&mut self, unit: UnitId, role: Role, pid: Result<Pid, String>) {
        if let Err(problem) = &pid {
            self.log_unit(unit, 3, format!("cannot start a process: {problem}"));
        }
        let pid = pid.ok();
        match self.units[unit].state {
            State::Service(_) => self.service_spawned(unit, role, pid),
            State::Socket(_) => self.socket_spawned(unit, pid),
            State::Mount(_) => self.mount_spawned(unit, pid),
            _ => {}
        }
    }

    /// Gives up the cgroup of a unit with no processes, and its runtime
    /// directories unless `RuntimeDirectoryPreserve=` keeps them.
    fn release(&mut self, unit: UnitId, exec: &Exec, restarting: bool) {
        let keep = match exec.runtime_preserve {
            Preserve::No => false,
            Preserve::Yes => true,
            Preserve::Restart => restarting,
        };
        let runtime = &exec.directories[0].list;
        let directories = match keep {
            true => Vec::new(),
            false => runtime
                .iter()
                .flat_map(|directory| directory.links.iter().chain([&directory.path]))
                .map(|path| (DirectoryKind::Runtime, path.clone()))
                .collect(),
        };
        self.release_group(unit, directories);
    }

    fn release_group(&mut self, unit: UnitId, directories: Vec<(DirectoryKind, String)>) {
        self.units[unit].occupied = true;
        let name = self.name(unit);
        self.actions.push(Action::Release {
            unit,
            name,
            directories,
        });
    }
}

impl Unit {
    fn group(&self) -> Group {
        Group {
            name: self.name.clone(),
            slice: self.slice(),
            resources: self.resources.clone(),
        }
    }
}

/// What a process gets beyond its unit's settings.
struct SpawnWith {
    streams: StandardStreams,
    environment: Vec<(String, String)>,
    sockets: Vec<Name>,
    connection: Option<u64>,
    non_blocking: bool,
    notify: bool,
    report_exec: bool,
    fresh_credentials: bool,
    rooted: bool,
}

impl Default for SpawnWith {
    fn default() -> SpawnWith {
        SpawnWith {
            environment: Vec::new(),
            streams: StandardStreams::default(),
            sockets: Vec::new(),
            connection: None,
            non_blocking: false,
            notify: false,
            report_exec: false,
            fresh_credentials: true,
            rooted: true,
        }
    }
}

/// How often the manager starts or stops a unit for the sake of others.
const FAVOUR_BURST: usize = 16;
const FAVOUR_INTERVAL: Usec = 10 * crate::value::SEC;

impl State {
    fn initial(unit: &Unit) -> State {
        match &unit.body {
            Body::Service(_) => State::Service(Box::default()),
            Body::Scope(_) => State::Scope(Box::default()),
            Body::Socket(_) => State::Socket(Box::default()),
            Body::Mount(_) | Body::Swap(_) => State::Mount(Box::default()),
            Body::Automount(_) => State::Automount(Box::default()),
            Body::Timer(_) => State::Timer(Box::default()),
            Body::Path(_) => State::Path(Box::default()),
            Body::Plain if unit.name.kind() == Kind::Device => State::Device {
                present: false,
                watching: false,
                disk: None,
            },
            Body::Provided => State::Plain { up: true },
            Body::Plain => State::Plain { up: false },
        }
    }
}

impl<F> fmt::Debug for Manager<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let jobs = self.jobs.values().map(|job| {
            (
                &self.units[job.unit].unit.name,
                job.kind,
                job.state == JobState::Running,
            )
        });
        f.debug_list().entries(jobs).finish()
    }
}
