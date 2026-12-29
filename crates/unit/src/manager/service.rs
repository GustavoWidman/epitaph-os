//! The state machine of a service, with the states of `systemctl`.

use std::rc::Rc;

use super::runs::Runs;
use super::{
    Action, Active, Clock, JobKind, JobResult, Manager, Notification, Pid, Request, Role, Spawn,
    SpawnWith, State, Task, UnitId, Whom,
};
use crate::config::exec::{Command, Preserve};
use crate::config::resources::OomPolicy;
use crate::config::service::{KillMode, NotifyAccess, Restart, RestartMode, Service, Type};
use crate::config::{Body, Dep, JobMode, Load};
use crate::load::Files;
use crate::name::Name;
use crate::value::{format_span, Exit, Usec, INFINITY, MSEC, SEC, SIGCONT, SIGHUP, SIGKILL};

/// By how much a look at a watchdog comes late if the machine stood still, as
/// it does while another kernel begins. The service had no chance to say that
/// it lives, and gets its whole time again.
const AWAY: Usec = SEC / 10;

/// The watchdog of a service that runs. The manager also looks at it halfway,
/// as the machine may go on just before the end. A service that says twice in
/// its time that it lives is not looked at.
#[derive(Clone, Copy, Debug)]
struct Watched {
    look: Usec,
    end: Usec,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Phase {
    #[default]
    Dead,
    Condition,
    StartPre,
    Start,
    StartPost,
    Running,
    /// Every process has ended and the service still counts as up.
    Exited,
    Reload,
    /// The reload signal was sent; `RELOADING=1` has to follow.
    ReloadSignal,
    /// It said `RELOADING=1`; `READY=1` has to follow.
    ReloadNotify,
    Stop,
    StopWatchdog,
    StopSigterm,
    StopSigkill,
    StopPost,
    FinalSigterm,
    FinalSigkill,
    Failed,
    /// Waiting for `RestartSec=` to pass.
    AutoRestart,
    /// A process removes its directories.
    Cleaning,
}

/// Why a service is not all right.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Outcome {
    #[default]
    Success,
    Resources,
    Protocol,
    Timeout,
    ExitCode,
    Signal,
    CoreDump,
    Watchdog,
    OutOfMemory,
    StartLimit,
    /// `ExecCondition=` said not to start.
    Condition,
}

impl Outcome {
    /// What the end of a process that was to succeed comes to.
    fn of(exit: Exit) -> Outcome {
        match exit {
            Exit::SUCCESS => Outcome::Success,
            Exit::Status(_) => Outcome::ExitCode,
            Exit::Signal { core: true, .. } => Outcome::CoreDump,
            Exit::Signal { .. } => Outcome::Signal,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Resources => "resources",
            Outcome::Protocol => "protocol",
            Outcome::Timeout => "timeout",
            Outcome::ExitCode => "exit-code",
            Outcome::Signal => "signal",
            Outcome::CoreDump => "core-dump",
            Outcome::Watchdog => "watchdog",
            Outcome::OutOfMemory => "oom-kill",
            Outcome::StartLimit => "start-limit-hit",
            Outcome::Condition => "exec-condition",
        }
    }
}

/// What a service said last of what it does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Said {
    #[default]
    Nothing,
    Ready,
    Reloading,
    Stopping,
}

#[derive(Debug, Default)]
pub(super) struct ServiceState {
    pub phase: Phase,
    pub streams: super::StandardStreams,
    pub outcome: Outcome,
    /// How the last removal of its directories went.
    pub clean_outcome: Outcome,
    reload_failed: bool,
    said: Said,
    /// When the manager last asked for a reload.
    reload_asked: Usec,
    pub main: Option<Pid>,
    /// The main process that ended, until there is another.
    pub last_main: Option<Pid>,
    pub control: Option<Pid>,
    /// Commands are run one after another; this is the one that runs.
    command: usize,
    pub runs: Runs<Phase>,
    /// How the main process ended, and when it ran.
    pub main_exit: Option<Exit>,
    pub main_started: Clock,
    pub main_exited: Clock,
    deadline: Option<Usec>,
    /// When to look for its PID file again, and how long it was till then.
    pid_file_at: Option<Usec>,
    pid_file_wait: Usec,
    /// The end of the main process, until its PID file was looked at.
    leaving: Option<(Pid, Exit, bool)>,
    watchdog: Usec,
    watched: Option<Watched>,
    runtime_deadline: Option<Usec>,
    bus_name: Option<String>,
    bus_owned: bool,
    bus_grace: Option<Usec>,
    pub restarts: u32,
    /// A `systemctl stop` is not undone by `Restart=`, and a `systemctl
    /// restart` not done twice.
    stopped_on_purpose: bool,
    /// A restart is due, so this failure is not the last word.
    restart_due: bool,
    /// The job for that restart is there.
    restart_queued: bool,
    pub status: Option<String>,
    /// The connection an `Accept=yes` instance serves.
    pub connection: Option<u64>,
    /// What its processes are told of the timer or path that it runs for.
    trigger: Vec<(String, String)>,
    /// What `NOTIFYACCESS=` of this run made of `NotifyAccess=`.
    notify_access: Option<NotifyAccess>,
    /// How many notifications of this run the log has complaints about.
    complaints: u8,
}

/// The most complaints about the notifications of one run. Its processes
/// send as many as they like, and the log would keep nothing else.
const MOST_COMPLAINTS: u8 = 10;

/// The commands of a phase.
impl Phase {
    /// The setting that has the commands of the phase.
    fn setting(self) -> &'static str {
        match self {
            Phase::Condition => "ExecCondition",
            Phase::StartPre => "ExecStartPre",
            Phase::Start => "ExecStart",
            Phase::StartPost => "ExecStartPost",
            Phase::Reload => "ExecReload",
            Phase::Stop => "ExecStop",
            Phase::StopPost => "ExecStopPost",
            _ => "n/a",
        }
    }
}

pub(super) fn commands_of(service: &Service, phase: Phase) -> &[Command] {
    match phase {
        Phase::Condition => &service.condition,
        Phase::StartPre => &service.start_pre,
        Phase::Start => &service.start,
        Phase::StartPost => &service.start_post,
        Phase::Reload => &service.reload,
        Phase::Stop => &service.stop,
        Phase::StopPost => &service.stop_post,
        _ => &[],
    }
}

impl ServiceState {
    /// Looks for the command that runs, which was in the list `old`, in the
    /// list `new` that takes its place, so that the commands behind it there
    /// follow. If it is not in there, none does, and the result is whether
    /// some would have.
    pub fn find_command(&mut self, old: &[Command], new: &[Command]) -> bool {
        if old.is_empty() || old == new {
            return false;
        }
        let what = |command: &Command| (command.program.clone(), command.arguments.clone());
        let place = old.get(self.command).map(what).and_then(|runs| {
            let is_same = |&place: &usize| new.get(place).map(what).as_ref() == Some(&runs);
            std::iter::once(self.command)
                .chain(0..new.len())
                .find(is_same)
        });
        let follows = self.command + 1 < old.len();
        self.command = place.unwrap_or(new.len());
        place.is_none() && follows
    }

    /// Who may speak for the service, which can change that itself.
    pub fn notify_access(&self, service: &Service) -> NotifyAccess {
        self.notify_access
            .unwrap_or_else(|| service.notify_access())
    }

    pub fn active(&self) -> Active {
        match self.phase {
            Phase::Dead => Active::Inactive,
            Phase::Failed => Active::Failed,
            Phase::Condition
            | Phase::StartPre
            | Phase::Start
            | Phase::StartPost
            | Phase::AutoRestart => Active::Activating,
            Phase::Running | Phase::Exited => Active::Active,
            Phase::Reload | Phase::ReloadSignal | Phase::ReloadNotify => Active::Reloading,
            Phase::Cleaning => Active::Maintenance,
            _ => Active::Deactivating,
        }
    }

    pub fn sub_state(&self) -> &'static str {
        match self.phase {
            Phase::Dead => "dead",
            Phase::Condition => "condition",
            Phase::StartPre => "start-pre",
            Phase::Start => "start",
            Phase::StartPost => "start-post",
            Phase::Running if self.bus_grace.is_some() => "running-revalidating",
            Phase::Running => "running",
            Phase::Exited => "exited",
            Phase::Reload => "reload",
            Phase::ReloadSignal => "reload-signal",
            Phase::ReloadNotify => "reload-notify",
            Phase::Stop => "stop",
            Phase::StopWatchdog => "stop-watchdog",
            Phase::StopSigterm => "stop-sigterm",
            Phase::StopSigkill => "stop-sigkill",
            Phase::StopPost => "stop-post",
            Phase::FinalSigterm => "final-sigterm",
            Phase::FinalSigkill => "final-sigkill",
            Phase::Failed => "failed",
            Phase::AutoRestart => "auto-restart",
            Phase::Cleaning => "cleaning",
        }
    }

    pub fn deadline(&self) -> Option<Usec> {
        [
            self.deadline,
            self.pid_file_at,
            self.watched.map(|watched| watched.look),
            self.runtime_deadline,
            self.bus_grace,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn will_restart(&self) -> bool {
        self.restart_due
    }

    /// Whether the job that starts it again by itself has it.
    pub fn is_between_runs(&self) -> bool {
        self.restart_due && self.restart_queued
    }

    /// Whether a start is the next run of one that began already.
    pub fn starts_again(&self) -> bool {
        self.awaits_restart() || self.is_between_runs()
    }

    /// Somebody stopped it before the job that starts it again got to it.
    pub fn give_up_restart(&mut self) {
        self.restart_due = false;
    }

    pub fn awaits_restart(&self) -> bool {
        self.phase == Phase::AutoRestart
    }

    pub fn reset_failed(&mut self) {
        if self.phase == Phase::Failed {
            self.phase = Phase::Dead;
        }
        self.outcome = Outcome::Success;
        self.clean_outcome = Outcome::Success;
        self.restarts = 0;
    }

    pub fn start_under_way(&self) -> Option<Result<(), JobResult>> {
        match self.phase {
            Phase::Dead | Phase::Failed => None,
            // The restart the manager itself asked for stops the unit first,
            // so a start that finds it waiting is somebody else's.
            Phase::AutoRestart => None,
            Phase::Cleaning => Some(Err(JobResult::Again)),
            phase if phase.is_stopping() => Some(Err(JobResult::Again)),
            _ => Some(Ok(())),
        }
    }
}

impl Phase {
    fn has_main_program(self) -> bool {
        matches!(
            self,
            Phase::Start
                | Phase::StartPost
                | Phase::Running
                | Phase::Reload
                | Phase::ReloadSignal
                | Phase::ReloadNotify
        )
    }

    fn is_stopping(self) -> bool {
        matches!(
            self,
            Phase::Stop
                | Phase::StopWatchdog
                | Phase::StopSigterm
                | Phase::StopSigkill
                | Phase::StopPost
                | Phase::FinalSigterm
                | Phase::FinalSigkill
        )
    }
}

impl<F: Files> Manager<F> {
    /// Record work completed before the first transaction. Keep the real
    /// unit for reload, stop and subsequent starts, without pulling in its
    /// dependencies as a state change during normal operation would.
    pub fn completed_oneshot(&mut self, name: &Name, success: bool) -> bool {
        let unit = self.unit(name);
        let entry = &mut self.units[unit];
        let Body::Service(service) = &entry.unit.body else {
            return false;
        };
        if entry.unit.load != Load::Loaded
            || service.kind != Type::Oneshot
            || !service.remain_after_exit
        {
            return false;
        }
        entry.times.inactive_exit = self.clock;
        if success {
            entry.times.active_enter = self.clock;
        } else {
            entry.times.inactive_enter = self.clock;
        }
        self.new_invocation(unit);
        let state = self.service_state_mut(unit);
        if success {
            state.phase = Phase::Exited;
        } else {
            state.phase = Phase::Failed;
            state.outcome = Outcome::ExitCode;
        }
        true
    }

    fn service(&self, unit: UnitId) -> &Service {
        match &self.units[unit].unit.body {
            Body::Service(service) => service,
            _ => unreachable!("{} is no service", self.units[unit].unit.name),
        }
    }

    fn service_state(&self, unit: UnitId) -> &ServiceState {
        match &self.units[unit].state {
            State::Service(state) => state,
            _ => unreachable!("{} is no service", self.units[unit].unit.name),
        }
    }

    pub(super) fn service_state_mut(&mut self, unit: UnitId) -> &mut ServiceState {
        self.unit_changed(unit);
        match &mut self.units[unit].state {
            State::Service(state) => state,
            _ => unreachable!("not a service"),
        }
    }

    pub(super) fn can_reload(&self, unit: UnitId) -> bool {
        let config = &self.units[unit].unit;
        match &config.body {
            Body::Service(service) => {
                !service.reload.is_empty() || service.kind == Type::NotifyReload
            }
            Body::Mount(_) => config.source.is_some() || config.transient,
            // Others can pass it on.
            _ => !self.related(unit, &[Dep::PropagatesReloadTo]).is_empty(),
        }
    }

    /// Enters a phase, with the time it may take.
    fn set_phase(&mut self, unit: UnitId, phase: Phase, timeout: Usec) {
        let now = self.clock.monotonic;
        let before = self.active(unit);
        let state = self.service_state_mut(unit);
        state.phase = phase;
        state.deadline = match timeout {
            INFINITY => None,
            timeout => Some(now.saturating_add(timeout)),
        };
        state.pid_file_at = None;
        if !phase.has_main_program() {
            state.watched = None;
            state.runtime_deadline = None;
        }
        if phase != Phase::Running {
            state.bus_grace = None;
        }
        let is_over = state.active() != Active::Reloading;
        let reloaded = !is_over || !std::mem::take(&mut state.reload_failed);
        self.update_bus_watch(unit);
        self.changed(unit, before, reloaded);
    }

    /// The connection may come up long after the service started.
    pub fn bus_names(&self) -> impl Iterator<Item = (UnitId, &str)> {
        self.units.iter().filter_map(|(unit, entry)| {
            let name = match &entry.state {
                State::Service(state) => &state.bus_name,
                State::Scope(state) if !state.active().is_down() => &state.controller,
                _ => return None,
            };
            Some((unit, name.as_deref()?))
        })
    }

    pub(super) fn update_bus_watch(&mut self, unit: UnitId) {
        let entry = &mut self.units[unit];
        let (State::Service(state), Body::Service(service)) = (&mut entry.state, &entry.unit.body)
        else {
            return;
        };
        let name = service
            .bus_name
            .as_ref()
            .filter(|_| state.phase.has_main_program());
        if service.kind != Type::Dbus {
            state.bus_grace = None;
        }
        if name != state.bus_name.as_ref() {
            state.bus_name = name.cloned();
            state.bus_owned = false;
            state.bus_grace = None;
            self.actions.push(Action::WatchBusName {
                unit,
                name: name.cloned(),
            });
        }
    }

    pub(super) fn service_bus_name(
        &mut self,
        unit: UnitId,
        owner: Option<String>,
        from_signal: bool,
    ) {
        let state = self.service_state(unit);
        if state.bus_name.is_none() {
            return;
        }
        let phase = state.phase;
        let need_pid = state.main.is_none();
        let owned = owner.is_some();
        self.service_state_mut(unit).bus_owned = owned;
        if let Some(owner) = owner.filter(|_| need_pid) {
            self.actions.push(Action::BusNamePid { unit, owner });
        }
        if self.service(unit).kind != Type::Dbus {
            return;
        }
        match phase {
            Phase::Start if owned => self.start_commands(unit, Phase::StartPost),
            Phase::Running if owned => self.service_state_mut(unit).bus_grace = None,
            Phase::Running if from_signal => self.exited_or_stop(unit),
            Phase::Running => self.revalidate_bus_name(unit),
            _ => {}
        }
    }

    pub(super) fn service_bus_pid(&mut self, unit: UnitId, pid: Pid) {
        let state = self.service_state(unit);
        if state.bus_owned && state.main.is_none() && state.control != Some(pid) {
            self.lead(unit, pid);
        }
    }

    fn revalidate_bus_name(&mut self, unit: UnitId) {
        // Repeated reconnects must not keep extending the grace period.
        let until = self.clock.monotonic.saturating_add(2 * SEC);
        self.service_state_mut(unit).bus_grace.get_or_insert(until);
    }

    // Starting.

    pub(super) fn service_start(&mut self, unit: UnitId) {
        let watchdog = self.service(unit).watchdog;
        let job = self.units[unit].job.and_then(|job| self.jobs.get(&job));
        let trigger = job.and_then(|job| job.trigger.clone());
        let state = self.service_state_mut(unit);
        let restarts = match state.phase {
            _ if state.restart_queued && state.restart_due => state.restarts,
            // Somebody would not wait for it.
            Phase::AutoRestart => state.restarts + 1,
            _ => 0,
        };
        let connection = state.connection.take();
        // A service that is restarted still runs for what started it.
        let earlier = std::mem::take(&mut state.trigger);
        let trigger = trigger.unwrap_or(if restarts > 0 { earlier } else { Vec::new() });
        *state = ServiceState {
            phase: state.phase,
            streams: std::mem::take(&mut state.streams),
            clean_outcome: state.clean_outcome,
            restarts,
            connection,
            watchdog,
            trigger,
            ..ServiceState::default()
        };
        self.start_commands(unit, Phase::Condition);
    }

    /// Runs the commands of `phase`, or goes on to the next if it has none.
    fn start_commands(&mut self, unit: UnitId, phase: Phase) {
        if phase == Phase::StartPost {
            // The service has come up. The time it took for that is no matter
            // of its watchdog.
            self.arm_watchdog(unit);
        }
        let service = self.service(unit);
        let timeout = service.start_timeout();
        let commands = match phase {
            Phase::Condition => &service.condition,
            Phase::StartPre => &service.start_pre,
            Phase::StartPost => &service.start_post,
            _ => unreachable!("not a phase before or after the start"),
        };
        match commands.first().cloned() {
            Some(command) => {
                self.service_state_mut(unit).command = 0;
                self.set_phase(unit, phase, timeout);
                self.run_control(unit, command);
            }
            None => self.after_commands(unit, phase),
        }
    }

    fn after_commands(&mut self, unit: UnitId, phase: Phase) {
        match phase {
            Phase::Condition => self.start_commands(unit, Phase::StartPre),
            Phase::StartPre => self.start_main(unit),
            _ => self.enter_running(unit, Outcome::Success),
        }
    }

    fn start_main(&mut self, unit: UnitId) {
        let service = self.service(unit);
        let kind = service.kind;
        let timeout = service.start_timeout();
        let command = service.start.first().cloned();
        self.service_state_mut(unit).command = 0;
        let Some(command) = command else {
            // A oneshot service with nothing to run.
            self.start_commands(unit, Phase::StartPost);
            return;
        };
        self.set_phase(unit, Phase::Start, timeout);
        match kind {
            Type::Forking => self.run_control(unit, command),
            _ => self.run_main(unit, command),
        }
    }

    fn run_main(&mut self, unit: UnitId, command: Command) {
        self.run_service(unit, Role::Main, command);
    }

    fn run_control(&mut self, unit: UnitId, command: Command) {
        self.run_service(unit, Role::Control, command);
    }

    /// What a unit that `OnFailure=` or `OnSuccess=` names is told of the
    /// service that names it. Where two units name it, there is no telling
    /// which of them it runs for, and it is told of neither.
    fn monitored(&self, unit: UnitId) -> Vec<(String, String)> {
        let sources = self.related(unit, &[Dep::OnFailureOf, Dep::OnSuccessOf]);
        let &[source] = sources.as_slice() else {
            return Vec::new();
        };
        let State::Service(state) = &self.units[source].state else {
            return Vec::new();
        };
        let mut environment = Vec::new();
        let mut set = |name: &str, value: String| environment.push((name.to_string(), value));
        set("MONITOR_SERVICE_RESULT", state.outcome.as_str().to_string());
        if let Some(exit) = state.main_exit {
            set("MONITOR_EXIT_CODE", exit.code().to_string());
            set("MONITOR_EXIT_STATUS", exit.status());
        }
        let invocation = self.invocation(source);
        if !invocation.is_empty() {
            set("MONITOR_INVOCATION_ID", invocation.to_string());
        }
        set("MONITOR_UNIT", self.name_of(source).to_string());
        environment
    }

    fn run_service(&mut self, unit: UnitId, role: Role, command: Command) {
        let service = self.service(unit);
        let mut exec = service.exec.clone();
        let phase = self.service_state(unit).phase;
        if !matches!(phase, Phase::Condition | Phase::StartPre | Phase::Start) {
            exec.leave_terminal();
        }
        let exec = Rc::new(exec);
        let report_exec = role == Role::Main && service.kind == Type::Exec;
        let notify = self.service_state(unit).notify_access(service) != NotifyAccess::None;
        let mut environment = match self.service_state(unit).phase {
            Phase::StartPre | Phase::Start => self.monitored(unit),
            _ => Vec::new(),
        };
        let state = self.service_state(unit);
        environment.extend_from_slice(&state.trigger);
        let mut set = |name: &str, value: String| environment.push((name.to_string(), value));
        if let Some(pid) = state.main {
            set("MAINPID", pid.to_string());
        }
        if let Some(path) = &service.pid_file {
            set("PIDFILE", path.clone());
        }
        if state.watchdog > 0 && role == Role::Main {
            set("WATCHDOG_USEC", state.watchdog.to_string());
        }
        // Programs look for it before they store a descriptor.
        if service.fd_store_max > 0 {
            set("FDSTORE", service.fd_store_max.to_string());
        }
        if matches!(state.phase, Phase::Stop | Phase::StopPost) {
            set("SERVICE_RESULT", state.outcome.as_str().to_string());
            if let Some(exit) = state.main_exit {
                set("EXIT_CODE", exit.code().to_string());
                set("EXIT_STATUS", exit.status());
            }
        }
        let connection = state.connection.filter(|_| role == Role::Main);
        let sockets = match role {
            Role::Main if connection.is_none() => self.sockets_for(unit),
            _ => Vec::new(),
        };
        let rooted = !exec.sandbox.root_start_only || state.phase == Phase::Start;
        // Each pre-command may update the sources for the next. The first
        // ExecStart fixes their contents for the rest of the activation.
        let fresh_credentials = match state.phase {
            Phase::Condition | Phase::Start => state.command == 0,
            Phase::StartPre => true,
            Phase::StartPost => {
                state.command == 0
                    && service.start.is_empty()
                    && service.start_pre.is_empty()
                    && service.condition.is_empty()
            }
            _ => false,
        };
        let non_blocking = self.service(unit).non_blocking;
        self.spawn(
            unit,
            role,
            Task::Run(command),
            exec,
            SpawnWith {
                streams: state.streams.clone(),
                environment,
                sockets,
                connection,
                non_blocking,
                notify,
                report_exec,
                fresh_credentials,
                rooted,
            },
        );
    }

    /// The sockets whose descriptors a service inherits: those that trigger
    /// it and those `Sockets=` names.
    fn sockets_for(&self, unit: UnitId) -> Vec<Name> {
        let mut sockets: Vec<Name> = self.service(unit).socket_names().collect();
        for trigger in self.related(unit, &[Dep::TriggeredBy]) {
            let name = self.name(trigger);
            if matches!(self.units[trigger].state, State::Socket(_)) && !sockets.contains(&name) {
                sockets.push(name);
            }
        }
        sockets.retain(|name| {
            self.names
                .get(name)
                .is_some_and(|unit| !self.active(*unit).is_down())
        });
        sockets
    }

    pub(super) fn service_spawned(&mut self, unit: UnitId, role: Role, pid: Option<Pid>) {
        let now = self.clock;
        let Some(pid) = pid else {
            let phase = self.service_state(unit).phase;
            self.spawn_failed(unit, phase);
            return;
        };
        let kind = self.service(unit).kind;
        let known = !self.phase_commands(unit).is_empty();
        let state = self.service_state_mut(unit);
        if known {
            state.runs.started(state.phase, state.command, pid, now);
        }
        match role {
            Role::Control => state.control = Some(pid),
            Role::Main => {
                state.main = Some(pid);
                state.main_exit = None;
                state.main_started = now;
                state.main_exited = Clock::default();
            }
        }
        if role == Role::Control {
            return;
        }
        if matches!(kind, Type::Simple | Type::Idle) {
            self.start_commands(unit, Phase::StartPost);
        }
    }

    fn spawn_failed(&mut self, unit: UnitId, phase: Phase) {
        let is_first = self.service_state(unit).command == 0;
        match phase {
            Phase::Reload => {
                self.service_state_mut(unit).reload_failed = true;
                self.reload_commanded(unit);
            }
            Phase::Stop => self.enter_signal(unit, Phase::StopSigterm, Outcome::Resources),
            Phase::StopPost => self.enter_signal(unit, Phase::FinalSigterm, Outcome::Resources),
            Phase::Cleaning => self.cleaned(unit, Outcome::Resources),
            // Nothing runs yet that would have to end.
            Phase::Condition | Phase::StartPre if is_first => {
                self.enter_dead(unit, Outcome::Resources, true);
            }
            Phase::StartPost if is_first => self.enter_stop(unit, Outcome::Resources),
            _ => self.enter_signal(unit, Phase::StopSigterm, Outcome::Resources),
        }
    }

    pub(super) fn service_executed(&mut self, unit: UnitId, pid: Pid) {
        let State::Service(state) = &self.units[unit].state else {
            return;
        };
        if state.main == Some(pid)
            && state.phase == Phase::Start
            && self.service(unit).kind == Type::Exec
        {
            self.start_commands(unit, Phase::StartPost);
        }
    }

    fn arm_watchdog(&mut self, unit: UnitId) {
        let now = self.clock.monotonic;
        let frozen = self.is_frozen(unit);
        let state = self.service_state_mut(unit);
        let is_watched = state.watchdog > 0 && !frozen;
        state.watched = is_watched.then(|| Watched {
            look: now.saturating_add(state.watchdog / 2),
            end: now.saturating_add(state.watchdog),
        });
    }

    /// Stops the watchdog of a service that freezes, and gives one that is
    /// thawed its whole time again.
    pub(super) fn watchdog_follows_freezer(&mut self, unit: UnitId) {
        let State::Service(state) = &self.units[unit].state else {
            return;
        };
        let running = state.phase == Phase::Running && state.watched.is_none();
        if self.is_frozen(unit) {
            self.service_state_mut(unit).watched = None;
        } else if running {
            self.arm_watchdog(unit);
        }
    }

    fn enter_running(&mut self, unit: UnitId, outcome: Outcome) {
        let now = self.clock.monotonic;
        self.note(unit, outcome);
        let service = self.service(unit);
        let kind = service.kind;
        let runtime_max = service.runtime_max;
        let runs = self.main_lives(unit);
        let state = self.service_state(unit);
        if state.outcome != Outcome::Success {
            self.enter_signal(unit, Phase::StopSigterm, outcome);
        } else if runs {
            let first = self.service_state(unit).runtime_deadline.is_none();
            if first && runtime_max != INFINITY {
                let at = now.saturating_add(runtime_max);
                self.service_state_mut(unit).runtime_deadline = Some(at);
            }
            if self.service_state(unit).watched.is_none() {
                self.arm_watchdog(unit);
            }
            match self.service_state(unit).said {
                Said::Reloading => return self.reloads_by_itself(unit),
                Said::Stopping => return self.stops_by_itself(unit),
                Said::Nothing | Said::Ready => {}
            }
            self.set_phase(unit, Phase::Running, INFINITY);
            // The name may have gone away during ExecStartPost or ExecReload.
            if kind == Type::Dbus && !self.service_state(unit).bus_owned {
                self.revalidate_bus_name(unit);
            }
        } else {
            self.exited_or_stop(unit);
        }
    }

    fn exited_or_stop(&mut self, unit: UnitId) {
        if self.service(unit).remain_after_exit {
            self.set_phase(unit, Phase::Exited, INFINITY);
        } else {
            self.enter_stop(unit, Outcome::Success);
        }
    }

    /// Whether the main process lives. Where nobody knows it, as after a
    /// daemon forked away without a PID file, the unit's other processes do.
    fn main_lives(&self, unit: UnitId) -> bool {
        let state = self.service_state(unit);
        state.main.is_some()
            || state.main_exit.is_none() && self.service(unit).kind == Type::Forking
    }

    /// The service said `STOPPING=1`, so it needs no signal to end.
    fn stops_by_itself(&mut self, unit: UnitId) {
        let timeout = self.service(unit).stop_timeout;
        self.set_phase(unit, Phase::StopSigterm, timeout);
    }

    // Reloading.

    /// The service said `RELOADING=1` though nobody asked for it.
    fn reloads_by_itself(&mut self, unit: UnitId) {
        let timeout = self.service(unit).start_timeout();
        self.set_phase(unit, Phase::ReloadNotify, timeout);
        self.reload_others(unit);
    }

    fn reload_others(&mut self, unit: UnitId) {
        for other in self.related(unit, &[Dep::PropagatesReloadTo]) {
            if self.active(other).is_up() {
                self.enqueue(other, Request::Reload, JobMode::Fail);
            }
        }
    }

    pub(super) fn reload(&mut self, unit: UnitId) -> Result<(), JobResult> {
        let state = match &self.units[unit].state {
            State::Service(state) => state,
            State::Mount(_) => return self.mount_reload(unit),
            // The jobs of the units it is passed on to are on their way.
            _ if self.active(unit) == Active::Active => return Err(JobResult::Done),
            _ => return Err(JobResult::Invalid),
        };
        match state.phase {
            Phase::Running | Phase::Exited => {}
            _ if self.active(unit) == Active::Reloading => return Err(JobResult::Again),
            _ => return Err(JobResult::Invalid),
        }
        let service = self.service(unit);
        let (signal, timeout) = (service.reload_signal, service.start_timeout());
        let command = service.reload.first().cloned();
        let by_signal = service.kind == Type::NotifyReload;
        let hears = state.main.filter(|_| by_signal);
        if hears.is_none() && command.is_none() {
            return Err(JobResult::Skipped);
        }
        // The service begins with it while the commands run.
        if let Some(pid) = hears {
            self.signal(unit, Whom::Process(pid), signal, Vec::new());
        }
        let now = self.clock.monotonic;
        let state = self.service_state_mut(unit);
        (state.command, state.reload_asked) = (0, now);
        match command {
            Some(command) => {
                self.set_phase(unit, Phase::Reload, timeout);
                self.run_control(unit, command);
            }
            None => self.set_phase(unit, Phase::ReloadSignal, timeout),
        }
        Ok(())
    }

    /// The commands of `ExecReload=` are done. If the service says that it
    /// still reloads, the reload is over when it says that it is ready.
    fn reload_commanded(&mut self, unit: UnitId) {
        let state = self.service_state(unit);
        if state.said == Said::Reloading && self.main_lives(unit) {
            self.await_ready(unit);
        } else {
            self.enter_running(unit, Outcome::Success);
        }
    }

    /// Waits for the end of the reload for as long as it has left.
    fn await_ready(&mut self, unit: UnitId) {
        let deadline = self.service_state(unit).deadline;
        self.set_phase(unit, Phase::ReloadNotify, INFINITY);
        self.service_state_mut(unit).deadline = deadline;
    }

    // Stopping.

    /// Whether the unit is to start again once it has stopped.
    fn is_restarting(&self, unit: UnitId) -> bool {
        self.units[unit]
            .job
            .is_some_and(|job| self.jobs[&job].kind == JobKind::Restart)
    }

    pub(super) fn service_stop(&mut self, unit: UnitId) {
        let restarting = self.is_restarting(unit);
        let state = self.service_state_mut(unit);
        state.stopped_on_purpose = true;
        match state.phase {
            // How the last run ended is told already.
            Phase::AutoRestart => {
                state.restart_due = restarting && state.restart_queued;
                self.set_phase(unit, Phase::Dead, INFINITY);
            }
            Phase::Condition
            | Phase::StartPre
            | Phase::Start
            | Phase::StartPost
            | Phase::Reload
            | Phase::ReloadSignal
            | Phase::ReloadNotify
            | Phase::StopWatchdog => {
                self.enter_signal(unit, Phase::StopSigterm, Outcome::Success);
            }
            Phase::Running | Phase::Exited => self.enter_stop(unit, Outcome::Success),
            Phase::Cleaning => self.abort_cleaning(unit),
            _ => {}
        }
    }

    /// Keeps the first thing that went wrong.
    fn note(&mut self, unit: UnitId, outcome: Outcome) {
        let state = self.service_state_mut(unit);
        if state.outcome == Outcome::Success {
            state.outcome = outcome;
        }
    }

    fn enter_stop(&mut self, unit: UnitId, outcome: Outcome) {
        self.note(unit, outcome);
        let service = self.service(unit);
        let timeout = service.stop_timeout;
        match service.stop.first().cloned() {
            Some(command) => {
                self.service_state_mut(unit).command = 0;
                self.set_phase(unit, Phase::Stop, timeout);
                self.run_control(unit, command);
            }
            None => self.enter_signal(unit, Phase::StopSigterm, Outcome::Success),
        }
    }

    fn enter_stop_post(&mut self, unit: UnitId, outcome: Outcome) {
        self.note(unit, outcome);
        let service = self.service(unit);
        let timeout = service.stop_timeout;
        match service.stop_post.first().cloned() {
            Some(command) => {
                self.service_state_mut(unit).command = 0;
                self.set_phase(unit, Phase::StopPost, timeout);
                self.run_control(unit, command);
            }
            None => self.enter_signal(unit, Phase::FinalSigterm, Outcome::Success),
        }
    }

    /// Signals the processes as `KillMode=` says and waits for them in
    /// `phase`.
    fn enter_signal(&mut self, unit: UnitId, phase: Phase, outcome: Outcome) {
        self.note(unit, outcome);
        let service = self.service(unit);
        let kill = service.kill.clone();
        let timeout = match phase {
            Phase::StopWatchdog => service.abort_timeout.unwrap_or(service.stop_timeout),
            _ => service.stop_timeout,
        };
        let restarting = self.is_restarting(unit);
        let hard = matches!(phase, Phase::StopSigkill | Phase::FinalSigkill);
        // It is for shells, which `SIGTERM` does not end. A daemon would take
        // it for a reload just when it is to end for another reason.
        let hangs_up = kill.send_sighup
            && kill.signal != SIGHUP
            && (phase == Phase::FinalSigterm || phase == Phase::StopSigterm && !restarting);
        let signal = match phase {
            Phase::StopSigkill | Phase::FinalSigkill => kill.final_signal,
            Phase::StopWatchdog => kill.watchdog_signal,
            _ if restarting => kill.restart_signal.unwrap_or(kill.signal),
            _ => kill.signal,
        };
        self.set_phase(unit, phase, timeout);
        let state = self.service_state(unit);
        let known: Vec<Pid> = state.main.into_iter().chain(state.control).collect();
        let whom = match kill.mode {
            KillMode::None => None,
            KillMode::ControlGroup => Some(Whom::All),
            KillMode::Mixed if hard => Some(Whom::All),
            // The last processes are the unit's leftovers, which only the
            // final kill of `mixed` is for.
            KillMode::Mixed | KillMode::Process if known.is_empty() => None,
            KillMode::Mixed | KillMode::Process => Some(Whom::These(known)),
        };
        match whom {
            Some(whom) => {
                let mut then = Vec::new();
                if !hard {
                    if hangs_up {
                        then.push(SIGHUP);
                    }
                    then.push(SIGCONT);
                }
                self.signal(unit, whom, signal, then);
            }
            None => self.service_nothing_to_kill(unit),
        }
    }

    pub(super) fn signal(&mut self, unit: UnitId, whom: Whom, signal: i32, then: Vec<i32>) {
        let name = self.name(unit);
        self.actions.push(Action::Signal {
            unit,
            name,
            whom,
            signal,
            then,
            request: None,
        });
    }

    /// Nothing was left to signal, or nobody is to be.
    pub(super) fn service_nothing_to_kill(&mut self, unit: UnitId) {
        let kill = &self.service(unit).kill;
        // `mixed` spared all but the main process up to here.
        let spared = kill.mode == KillMode::Mixed && kill.send_sigkill;
        match self.service_state(unit).phase {
            Phase::StopWatchdog | Phase::StopSigterm if spared => {
                self.enter_signal(unit, Phase::StopSigkill, Outcome::Success);
            }
            Phase::FinalSigterm if spared => {
                self.enter_signal(unit, Phase::FinalSigkill, Outcome::Success);
            }
            Phase::StopWatchdog | Phase::StopSigterm | Phase::StopSigkill => {
                self.enter_stop_post(unit, Outcome::Success);
            }
            Phase::FinalSigterm | Phase::FinalSigkill => {
                self.enter_dead(unit, Outcome::Success, true);
            }
            // A reload signal that found nobody: the exit is on its way.
            _ => {}
        }
    }

    fn enter_dead(&mut self, unit: UnitId, outcome: Outcome, allow_restart: bool) {
        self.note(unit, outcome);
        let restart = allow_restart && self.should_restart(unit);
        let now = self.clock.monotonic;
        let state = self.service_state_mut(unit);
        state.restart_due = restart;
        state.main = None;
        state.control = None;
        state.status = None;
        state.complaints = 0;
        state.notify_access = None;
        let failed = !matches!(state.outcome, Outcome::Success | Outcome::Condition);
        let connection = state.connection.take();
        let phase = if failed { Phase::Failed } else { Phase::Dead };
        let outcome = state.outcome;
        if let Some(connection) = connection {
            self.actions.push(Action::CloseConnection(connection));
        }
        self.log_end(unit, outcome.as_str());
        let service = self.service(unit);
        let exec = service.exec.clone();
        let restarts = restart || self.is_restarting(unit);
        let keeps_descriptors = service.fd_store_max == 0
            || match service.fd_store_preserve {
                Preserve::No => false,
                Preserve::Yes => true,
                Preserve::Restart => restarts,
            };
        // Whoever reads it next must not take it for that of another run.
        if let Some(path) = self.service(unit).pid_file.clone() {
            self.actions.push(Action::RemovePidFile { path });
        }
        if exec.has_terminal() {
            let path = exec.tty_path.clone();
            let reset = exec.tty_reset;
            self.actions.push(Action::TakeTerminal { path, reset });
        }
        self.release(unit, &exec, restarts);
        if !keeps_descriptors {
            let name = self.name(unit);
            self.actions.push(Action::ForgetDescriptors { name });
        }
        if !restart {
            self.set_phase(unit, phase, INFINITY);
            return;
        }
        if self.service(unit).restart_mode != RestartMode::Direct {
            self.set_phase(unit, phase, INFINITY);
        }
        let delay = self.service(unit).delay(self.service_state(unit).restarts);
        self.set_phase(unit, Phase::AutoRestart, INFINITY);
        self.service_state_mut(unit).deadline = Some(now.saturating_add(delay));
    }

    fn should_restart(&self, unit: UnitId) -> bool {
        let state = self.service_state(unit);
        let service = self.service(unit);
        // A stop, whether asked for or a side effect of another, stands.
        let stopping = self.units[unit]
            .job
            .is_some_and(|job| self.jobs[&job].kind == JobKind::Stop);
        if state.stopped_on_purpose || stopping || state.outcome == Outcome::StartLimit {
            return false;
        }
        if let Some(exit) = state.main_exit {
            if exit.is_in(&service.restart_prevent) {
                return false;
            }
            if exit.is_in(&service.restart_force) {
                // A oneshot service that did its work is done.
                return service.kind != Type::Oneshot || state.outcome != Outcome::Success;
            }
        }
        let outcome = state.outcome;
        match service.restart {
            Restart::No => false,
            Restart::Always => outcome != Outcome::Condition,
            Restart::OnSuccess => outcome == Outcome::Success,
            Restart::OnFailure => !matches!(outcome, Outcome::Success | Outcome::Condition),
            Restart::OnAbnormal => !matches!(
                outcome,
                Outcome::Success | Outcome::ExitCode | Outcome::Condition
            ),
            Restart::OnWatchdog => outcome == Outcome::Watchdog,
            Restart::OnAbort => matches!(outcome, Outcome::Signal | Outcome::CoreDump),
        }
    }

    pub(super) fn service_limited(&mut self, unit: UnitId) {
        self.service_state_mut(unit).outcome = Outcome::StartLimit;
        self.enter_dead(unit, Outcome::StartLimit, false);
    }

    // Cleaning.

    /// Goes to the phase in which a process removes the directories of the
    /// service, which is down.
    pub(super) fn service_clean(&mut self, unit: UnitId) {
        let timeout = self.service(unit).exec.timeout_clean;
        let state = self.service_state_mut(unit);
        state.clean_outcome = Outcome::Success;
        // systemd applies `Restart=` to one that it had to end early, which
        // would start a service that somebody stopped.
        state.stopped_on_purpose = true;
        self.set_phase(unit, Phase::Cleaning, timeout);
    }

    fn cleaned(&mut self, unit: UnitId, outcome: Outcome) {
        if outcome != Outcome::Success {
            let text = format!(
                "removing its directories failed with result '{}'",
                outcome.as_str()
            );
            self.log_unit(unit, 4, text);
        }
        self.service_state_mut(unit).clean_outcome = outcome;
        self.enter_dead(unit, Outcome::Success, false);
    }

    fn abort_cleaning(&mut self, unit: UnitId) {
        let timeout = self.service(unit).stop_timeout;
        let control = self.service_state(unit).control;
        self.set_phase(unit, Phase::FinalSigkill, timeout);
        // It is a process of the manager's, not one in the unit's group.
        match control {
            Some(pid) => {
                self.note(unit, Outcome::Signal);
                self.signal(unit, Whom::Process(pid), SIGKILL, Vec::new());
            }
            None => self.service_nothing_to_kill(unit),
        }
    }

    // What happens to its processes.

    pub(super) fn service_exited(&mut self, unit: UnitId, pid: Pid, exit: Exit, starved: bool) {
        let starved = starved && self.ran_out_of_memory(unit);
        let now = self.clock;
        let state = self.service_state_mut(unit);
        state.runs.ended(pid, exit, now);
        if state.main == Some(pid) {
            // A daemon that replaces itself names its successor there.
            if state.phase.has_main_program() && self.read_pid_file(unit) {
                self.service_state_mut(unit).leaving = Some((pid, exit, starved));
            } else {
                self.main_gone(unit, pid, exit, starved);
            }
        } else if state.control == Some(pid) {
            self.service_state_mut(unit).control = None;
            self.control_exited(unit, exit, starved);
        } else if state.main.is_none() && state.control.is_none() && state.phase.is_stopping() {
            // It counted as somebody left to wait for, maybe after the group
            // had told that it was empty. Zero only asks who is left now.
            self.signal(unit, Whom::All, 0, Vec::new());
        }
    }

    fn main_gone(&mut self, unit: UnitId, pid: Pid, exit: Exit, starved: bool) {
        let now = self.clock;
        let state = self.service_state_mut(unit);
        state.main = None;
        state.last_main = Some(pid);
        state.main_exit = Some(exit);
        state.main_exited = now;
        self.main_exited(unit, exit, starved);
    }

    /// The main process, which was another's child, is gone, and nobody says
    /// how it ended. What runs on in the service may still be cleaning up
    /// after it, so its end is that of the last process.
    pub(super) fn service_vanished(&mut self, unit: UnitId, pid: Pid) {
        let now = self.clock;
        let State::Service(state) = &mut self.units[unit].state else {
            return;
        };
        if state.main != Some(pid) {
            return;
        }
        state.main = None;
        state.last_main = Some(pid);
        state.main_exited = now;
        let alone = state.control.is_none();
        match state.phase {
            Phase::StopWatchdog | Phase::StopSigterm | Phase::StopSigkill if alone => {
                self.enter_stop_post(unit, Outcome::Success);
            }
            Phase::FinalSigterm | Phase::FinalSigkill => self.settle(unit),
            _ => {}
        }
    }

    /// Says that a process of the service was ended for lack of memory.
    /// Returns whether that is the service's end as well.
    fn ran_out_of_memory(&mut self, unit: UnitId) -> bool {
        self.log_unit(unit, 4, "ran out of memory, so the kernel ended a process");
        self.units[unit].unit.resources.oom_policy() != OomPolicy::Continue
    }

    /// A process the manager does not know was ended for lack of memory.
    pub(super) fn service_starved(&mut self, unit: UnitId) {
        if self.ran_out_of_memory(unit) {
            self.end_for_memory(unit);
        }
    }

    /// Others than the kernel ended processes of the service to free memory.
    pub(super) fn service_short_of_memory(&mut self, unit: UnitId) {
        if self.units[unit].unit.resources.oom_policy() != OomPolicy::Continue {
            self.end_for_memory(unit);
        }
    }

    fn end_for_memory(&mut self, unit: UnitId) {
        let outcome = Outcome::OutOfMemory;
        let at_once = self.units[unit].unit.resources.oom_policy() == OomPolicy::Kill;
        match self.service_state(unit).phase {
            Phase::Dead | Phase::Failed | Phase::AutoRestart | Phase::Cleaning => {}
            Phase::StopSigkill | Phase::FinalSigkill => self.note(unit, outcome),
            Phase::StopPost | Phase::FinalSigterm => {
                self.enter_signal(unit, Phase::FinalSigkill, outcome);
            }
            Phase::StopWatchdog | Phase::StopSigterm => {
                self.enter_signal(unit, Phase::StopSigkill, outcome);
            }
            _ if at_once => self.enter_signal(unit, Phase::StopSigkill, outcome),
            Phase::Condition | Phase::StartPre | Phase::Start | Phase::StartPost | Phase::Stop => {
                self.enter_signal(unit, Phase::StopSigterm, outcome)
            }
            Phase::Running
            | Phase::Exited
            | Phase::Reload
            | Phase::ReloadSignal
            | Phase::ReloadNotify => self.enter_stop(unit, outcome),
        }
    }

    fn judge(&self, unit: UnitId, command: Option<&Command>, exit: Exit) -> Outcome {
        let service = self.service(unit);
        let phase = self.service_state(unit).phase;
        // The programs of a oneshot service, and all control processes but the
        // starter of a daemon, are meant to end by themselves.
        let is_main = command.is_none() || phase == Phase::Start;
        let long_running = is_main && service.kind != Type::Oneshot;
        let ignored = command.is_some_and(|command| command.ignore_failure);
        if ignored || exit.is_clean(&service.success, long_running) {
            return Outcome::Success;
        }
        match exit {
            Exit::Status(1..=254) if phase == Phase::Condition => Outcome::Condition,
            exit => Outcome::of(exit),
        }
    }

    pub(super) fn main_exited(&mut self, unit: UnitId, exit: Exit, starved: bool) {
        let service = self.service(unit);
        let kind = service.kind;
        // Only a oneshot service has several. Of the others the index is that
        // of the commands beside the daemon.
        let index = match kind {
            Type::Oneshot => self.service_state(unit).command,
            _ => 0,
        };
        let command = service.start.get(index).cloned();
        let ignored = command
            .as_ref()
            .is_some_and(|command| command.ignore_failure);
        let outcome = match self.judge(unit, None, exit) {
            _ if starved => Outcome::OutOfMemory,
            outcome if ignored && outcome != Outcome::Success => Outcome::Success,
            outcome => outcome,
        };
        let good = outcome == Outcome::Success;
        self.log_exit(unit, "Main process", "ExecStart", exit, good);
        let phase = self.service_state(unit).phase;
        // The programs of a oneshot service run one after another.
        let next = (kind == Type::Oneshot && phase == Phase::Start && outcome == Outcome::Success)
            .then(|| self.service(unit).start.get(index + 1).cloned())
            .flatten();
        if let Some(next) = next {
            self.service_state_mut(unit).command += 1;
            self.run_main(unit, next);
            return;
        }
        self.note(unit, outcome);
        match phase {
            Phase::Start if kind == Type::Oneshot => {
                if outcome == Outcome::Success {
                    self.start_commands(unit, Phase::StartPost);
                } else {
                    self.enter_signal(unit, Phase::StopSigterm, outcome);
                }
            }
            Phase::Start if kind == Type::Dbus => self.enter_running(unit, outcome),
            Phase::Start if matches!(kind, Type::Notify | Type::NotifyReload) => {
                let service = self.service(unit);
                let access = self.service_state(unit).notify_access(service);
                let others_speak = access != NotifyAccess::Main;
                if outcome == Outcome::Success && service.remain_after_exit && others_speak {
                    return;
                }
                // Ended before it was ready.
                if outcome == Outcome::Success {
                    self.log_unit(unit, 4, "ended before it said it was ready");
                }
                let outcome = match outcome {
                    Outcome::Success => Outcome::Protocol,
                    outcome => outcome,
                };
                self.enter_signal(unit, Phase::StopSigterm, outcome);
            }
            Phase::Start => {
                // `exec` whose program could not be run.
                if outcome == Outcome::Success {
                    self.start_commands(unit, Phase::StartPost);
                } else {
                    self.enter_signal(unit, Phase::StopSigterm, outcome);
                }
            }
            Phase::StartPost | Phase::Reload => {
                // The control process has the last word.
            }
            Phase::Running => self.enter_running(unit, outcome),
            // Nobody is left to say that the reload is over.
            Phase::ReloadSignal | Phase::ReloadNotify => self.enter_stop(unit, outcome),
            Phase::Stop => {}
            Phase::StopWatchdog | Phase::StopSigterm | Phase::StopSigkill
                if self.service_state(unit).control.is_none() =>
            {
                self.enter_stop_post(unit, outcome);
            }
            Phase::FinalSigterm | Phase::FinalSigkill => self.settle(unit),
            _ => {}
        }
    }

    /// The commands of the phase the service is in.
    fn phase_commands(&self, unit: UnitId) -> &[Command] {
        commands_of(self.service(unit), self.service_state(unit).phase)
    }

    fn control_exited(&mut self, unit: UnitId, exit: Exit, starved: bool) {
        let phase = self.service_state(unit).phase;
        if phase == Phase::Cleaning {
            // A service whose directories could not be removed has failed.
            let outcome = Outcome::of(exit);
            self.note(unit, outcome);
            self.cleaned(unit, outcome);
            return;
        }
        let index = self.service_state(unit).command;
        let commands = self.phase_commands(unit);
        let current = commands.get(index).cloned();
        let next = commands.get(index + 1).cloned();
        let outcome = match &current {
            Some(_) if starved => Outcome::OutOfMemory,
            Some(command) => self.judge(unit, Some(command), exit),
            // A process of a phase that is over.
            None => Outcome::Success,
        };
        let process = match phase {
            Phase::Condition => "Condition check process",
            _ => "Control process",
        };
        let good = matches!(outcome, Outcome::Success | Outcome::Condition);
        self.log_exit(unit, process, phase.setting(), exit, good);
        if phase == Phase::Condition {
            self.units[unit].conditions = Some(outcome != Outcome::Condition);
        }
        if outcome != Outcome::Success {
            // Its phase says below what follows.
        } else if let (Some(next), true) = (next, phase != Phase::Start) {
            self.service_state_mut(unit).command += 1;
            self.run_control(unit, next);
            return;
        }
        let good = outcome == Outcome::Success;
        match phase {
            Phase::Condition | Phase::StartPre if good => self.after_commands(unit, phase),
            Phase::Condition | Phase::StartPre => {
                self.enter_signal(unit, Phase::StopSigterm, outcome);
            }
            Phase::Start if good => self.daemon_forked(unit),
            Phase::Start => self.enter_signal(unit, Phase::StopSigterm, outcome),
            Phase::StartPost | Phase::Reload if good && self.seek_main(unit) => {}
            Phase::StartPost if good => self.enter_running(unit, Outcome::Success),
            Phase::StartPost => self.enter_signal(unit, Phase::StopSigterm, outcome),
            Phase::Reload if good => self.reload_commanded(unit),
            Phase::Reload => {
                self.service_state_mut(unit).reload_failed = true;
                self.reload_commanded(unit);
            }
            Phase::Stop => self.enter_signal(unit, Phase::StopSigterm, outcome),
            Phase::StopWatchdog | Phase::StopSigterm | Phase::StopSigkill
                if self.service_state(unit).main.is_none() =>
            {
                self.enter_stop_post(unit, outcome);
            }
            Phase::StopPost => self.enter_signal(unit, Phase::FinalSigterm, outcome),
            Phase::FinalSigterm | Phase::FinalSigkill => {
                self.note(unit, outcome);
                self.settle(unit);
            }
            _ => {}
        }
    }

    /// The first process of a `forking` service ended, which says the daemon
    /// it left behind is up.
    fn daemon_forked(&mut self, unit: UnitId) {
        if !self.seek_main(unit) {
            self.start_commands(unit, Phase::StartPost);
        }
    }

    /// Asks for the main process that a command left. Returns whether there
    /// will be an answer.
    fn seek_main(&mut self, unit: UnitId) -> bool {
        self.read_pid_file(unit) || self.guess_main(unit)
    }

    fn guess_main(&mut self, unit: UnitId) -> bool {
        let state = self.service_state(unit);
        let known = state.main.is_some() || state.main_exit.is_some();
        let guesses = !known && self.service(unit).guess_main_pid;
        if guesses {
            self.actions.push(Action::GuessMain { unit });
        }
        guesses
    }

    pub(super) fn service_main_guessed(&mut self, unit: UnitId, pid: Option<Pid>) {
        let State::Service(state) = &self.units[unit].state else {
            return;
        };
        let phase = state.phase;
        let waits = matches!(phase, Phase::Start | Phase::StartPost | Phase::Reload);
        if state.control.is_some() || state.main.is_some() || !waits {
            return;
        }
        if let Some(pid) = pid {
            self.lead(unit, pid);
        }
        match phase {
            Phase::Start => self.start_commands(unit, Phase::StartPost),
            Phase::StartPost => self.enter_running(unit, Outcome::Success),
            _ => self.reload_commanded(unit),
        }
    }

    /// Asks for what the PID file says. Returns whether there is to be one.
    fn read_pid_file(&mut self, unit: UnitId) -> bool {
        let path = self.service(unit).pid_file.clone();
        let read = path.map(|path| Action::ReadPidFile { unit, path });
        let any = read.is_some();
        self.actions.extend(read);
        any
    }

    pub(super) fn service_pid_file(&mut self, unit: UnitId, pid: Option<Pid>) {
        let State::Service(state) = &mut self.units[unit].state else {
            return;
        };
        let leaving = state.leaving.take();
        let (phase, busy) = (state.phase, state.control.is_some());
        let former = leaving.map(|(former, ..)| former).or(state.main);
        let new = pid.filter(|pid| Some(*pid) != former);
        let waits = matches!(phase, Phase::Start | Phase::StartPost | Phase::Reload);
        if leaving.is_none() && (busy || !waits) {
            return;
        }
        if let Some(new) = new {
            self.lead(unit, new);
        }
        match (leaving, new) {
            (Some(_), Some(_)) => return,
            (Some((former, exit, starved)), None) => {
                self.main_gone(unit, former, exit, starved);
                return;
            }
            _ => {}
        }
        let state = self.service_state(unit);
        let known = state.main.is_some() || state.main_exit.is_some();
        match phase {
            // Its commands may be what writes the file.
            Phase::Start if known || !self.service(unit).start_post.is_empty() => {
                self.start_commands(unit, Phase::StartPost);
            }
            Phase::Start | Phase::StartPost if !known => self.await_pid_file(unit),
            Phase::Reload if self.guess_main(unit) => {}
            Phase::Reload => self.reload_commanded(unit),
            _ => self.enter_running(unit, Outcome::Success),
        }
    }

    /// Some daemons write their PID file after the parent has gone. Looks for
    /// it at growing intervals, for as long as the start may take.
    fn await_pid_file(&mut self, unit: UnitId) {
        let now = self.clock.monotonic;
        let state = self.service_state_mut(unit);
        state.pid_file_wait = (2 * state.pid_file_wait).clamp(10 * MSEC, SEC);
        state.pid_file_at = Some(now.saturating_add(state.pid_file_wait));
    }

    /// Makes a process that the manager did not start the main one.
    fn lead(&mut self, unit: UnitId, pid: Pid) {
        let now = self.clock;
        let state = self.service_state_mut(unit);
        state.main = Some(pid);
        state.main_started = now;
        state.main_exit = None;
        state.main_exited = Clock::default();
    }

    /// The last process of the service's cgroup is gone.
    pub(super) fn service_empty(&mut self, unit: UnitId) {
        let state = self.service_state(unit);
        // Its exit, when it comes, says more.
        if state.main.is_some() || state.control.is_some() {
            return;
        }
        match state.phase {
            phase @ (Phase::Start | Phase::StartPost) if state.pid_file_at.is_some() => {
                self.log_unit(unit, 4, "ended without writing its PID file");
                match phase {
                    Phase::Start => self.enter_stop_post(unit, Outcome::Protocol),
                    _ => self.enter_stop(unit, Outcome::Protocol),
                }
            }
            Phase::Start if self.service(unit).kind == Type::Forking => {
                // Waiting for the PID file's answer.
            }
            Phase::Start
                if matches!(self.service(unit).kind, Type::Notify | Type::NotifyReload) =>
            {
                // Nobody is left to say that it is ready.
                self.enter_stop_post(unit, Outcome::Protocol);
            }
            Phase::Running | Phase::ReloadSignal | Phase::ReloadNotify => {
                // A daemon whose main process nobody knew, or nobody reaped.
                let state = self.service_state_mut(unit);
                state.main_exit.get_or_insert(Exit::SUCCESS);
                self.enter_running(unit, Outcome::Success);
            }
            Phase::StopWatchdog | Phase::StopSigterm | Phase::StopSigkill => {
                self.enter_stop_post(unit, Outcome::Success);
            }
            Phase::FinalSigterm | Phase::FinalSigkill => {
                self.enter_dead(unit, Outcome::Success, true);
            }
            _ => {}
        }
    }

    /// Nothing known is left in a final phase. What else is in the cgroup
    /// ends the phase through [`Event::Empty`] or its timeout.
    ///
    /// [`Event::Empty`]: super::Event::Empty
    fn settle(&mut self, unit: UnitId) {
        let state = self.service_state(unit);
        if state.main.is_some() || state.control.is_some() {
            return;
        }
        let hard = state.phase == Phase::FinalSigkill;
        match self.service(unit).kill.mode {
            KillMode::ControlGroup => {
                // Ask again who is left.
                let signal = match hard {
                    true => self.service(unit).kill.final_signal,
                    false => self.service(unit).kill.signal,
                };
                self.signal(unit, Whom::All, signal, Vec::new());
            }
            KillMode::Mixed => self.signal(unit, Whom::All, SIGKILL, Vec::new()),
            KillMode::Process | KillMode::None => self.enter_dead(unit, Outcome::Success, true),
        }
    }

    // Notifications.

    /// Whether `NotifyAccess=` lets a process of the unit speak for it.
    pub fn takes_notifications(&self, unit: UnitId, pid: Pid) -> bool {
        let State::Service(state) = &self.units[unit].state else {
            return false;
        };
        match state.notify_access(self.service(unit)) {
            NotifyAccess::None => false,
            NotifyAccess::Main => state.main == Some(pid),
            NotifyAccess::Exec => state.main == Some(pid) || state.control == Some(pid),
            NotifyAccess::All => true,
        }
    }

    /// Logs what is wrong with a notification.
    fn complain(&mut self, unit: UnitId, text: String) {
        let State::Service(state) = &mut self.units[unit].state else {
            return;
        };
        if state.complaints < MOST_COMPLAINTS {
            state.complaints += 1;
            self.log_unit(unit, 4, text);
        }
    }

    pub(super) fn service_notified(&mut self, unit: UnitId, pid: Pid, message: &Notification) {
        if !matches!(self.units[unit].state, State::Service(_)) {
            return;
        }
        if !self.takes_notifications(unit, pid) {
            let text = format!("ignored a notification from process {pid}, which may not send any");
            self.complain(unit, text);
            return;
        }
        if let Some(problem) = &message.problem {
            self.complain(unit, problem.clone());
        }
        let now = self.clock.monotonic;
        let kind = self.service(unit).kind;
        let notifies = matches!(kind, Type::Notify | Type::NotifyReload);
        let state = self.service_state_mut(unit);
        if let Some(main) = message.main_pid {
            let takes_it = matches!(
                state.phase,
                Phase::Start
                    | Phase::StartPost
                    | Phase::Running
                    | Phase::Reload
                    | Phase::ReloadSignal
                    | Phase::ReloadNotify
                    | Phase::Stop
                    | Phase::StopSigterm
            );
            // The end of a control process means something else.
            if takes_it && state.main != Some(main) && state.control != Some(main) {
                self.lead(unit, main);
            }
        }
        let state = self.service_state_mut(unit);
        if let Some(status) = &message.status {
            state.status = Some(status.clone()).filter(|status| !status.is_empty());
        }
        if let Some(extra) = message.extend_timeout {
            for deadline in [&mut state.deadline, &mut state.runtime_deadline]
                .into_iter()
                .flatten()
            {
                *deadline = (*deadline).max(now.saturating_add(extra));
            }
            if let Some(watched) = &mut state.watched {
                watched.end = watched.end.max(now.saturating_add(extra));
            }
        }
        if let Some(watchdog) = message.watchdog_usec {
            state.watchdog = watchdog;
        }
        // A service that stops has a timeout, which its watchdog must not put
        // off.
        let watched = state.phase.has_main_program();
        if watched && (message.watchdog || message.watchdog_usec.is_some()) {
            self.arm_watchdog(unit);
        }
        let said = match message {
            Notification { stopping: true, .. } => Said::Stopping,
            Notification { ready: true, .. } => Said::Ready,
            Notification {
                reloading: true, ..
            } => Said::Reloading,
            _ => Said::Nothing,
        };
        let state = self.service_state_mut(unit);
        if said != Said::Nothing {
            state.said = said;
        }
        // A reload that began before the signal says nothing of what the
        // signal asks for.
        let is_answer = message.monotonic.is_some_and(|at| at >= state.reload_asked);
        match (said, state.phase) {
            (Said::Stopping, Phase::Running | Phase::ReloadSignal | Phase::ReloadNotify) => {
                self.stops_by_itself(unit);
            }
            (Said::Ready, Phase::Start) if notifies => self.start_commands(unit, Phase::StartPost),
            (Said::Ready, Phase::ReloadNotify) => self.enter_running(unit, Outcome::Success),
            // It says at once that the reload began and ended.
            (Said::Ready, Phase::ReloadSignal) if message.reloading && is_answer => {
                self.enter_running(unit, Outcome::Success);
            }
            (Said::Ready, Phase::Running) if message.reloading => self.reload_others(unit),
            (Said::Reloading, Phase::ReloadSignal) if is_answer => self.await_ready(unit),
            (Said::Reloading, Phase::Running) => self.reloads_by_itself(unit),
            // What counts once the commands of its phase are done.
            _ => {}
        }
        if let Some(access) = message.notify_access {
            self.service_state_mut(unit).notify_access = Some(access);
        }
        let state = self.service_state_mut(unit);
        if message.restart_reset && matches!(state.phase, Phase::Running | Phase::Stop) {
            let restarts = std::mem::take(&mut state.restarts);
            let text = format!("Got RESTART_RESET=1, resetting restart counter from {restarts}.");
            self.log_unit(unit, 5, text);
        }
        let watched = self.service_state(unit).phase.has_main_program();
        if message.watchdog_trigger && watched {
            self.watchdog_failed(unit);
        }
    }

    fn watchdog_failed(&mut self, unit: UnitId) {
        let limit = format_span(self.service_state(unit).watchdog);
        self.log_unit(unit, 3, format!("Watchdog timeout (limit {limit})!"));
        self.service_state_mut(unit).watched = None;
        self.enter_signal(unit, Phase::StopWatchdog, Outcome::Watchdog);
    }

    // Timeouts.

    pub(super) fn service_timeout(&mut self, unit: UnitId) {
        let now = self.clock.monotonic;
        let due = |at: Option<Usec>| at.is_some_and(|at| at <= now);
        let watched = self.service_state(unit).watched;
        if let Some(Watched { look, end }) = watched.filter(|it| it.look <= now) {
            if now - look > AWAY {
                self.arm_watchdog(unit);
            } else if look == end {
                self.watchdog_failed(unit);
                return;
            } else {
                self.service_state_mut(unit).watched = Some(Watched { look: end, end });
            }
        }
        let state = self.service_state(unit);
        if due(state.bus_grace) {
            self.log_unit(unit, 4, "bus name still unowned after 2s");
            self.exited_or_stop(unit);
            return;
        }
        if due(state.runtime_deadline) {
            let text = "Service reached runtime time limit. Stopping.";
            self.log_unit(unit, 4, text);
            self.service_state_mut(unit).runtime_deadline = None;
            self.enter_stop(unit, Outcome::Timeout);
            return;
        }
        if due(state.pid_file_at) && !due(state.deadline) {
            self.service_state_mut(unit).pid_file_at = None;
            self.read_pid_file(unit);
            return;
        }
        let phase = state.phase;
        let sigkill = self.service(unit).kill.send_sigkill;
        self.service_state_mut(unit).deadline = None;
        let name = self.service_state(unit).sub_state();
        let late = |then: &str| format!("State '{name}' timed out. {then}");
        match phase {
            Phase::Condition | Phase::StartPre | Phase::Start | Phase::StartPost => {
                let text = format!("{name} operation timed out. Terminating.");
                self.log_unit(unit, 4, text);
                self.enter_signal(unit, Phase::StopSigterm, Outcome::Timeout);
            }
            Phase::Reload | Phase::ReloadSignal | Phase::ReloadNotify => {
                let text = "Reload operation timed out. Killing reload process.";
                self.log_unit(unit, 4, text);
                let state = self.service_state_mut(unit);
                state.reload_failed = true;
                // Nobody waits for the end of this reload any more.
                state.said = Said::Nothing;
                if let Some(pid) = state.control.take() {
                    self.signal(unit, Whom::Process(pid), SIGKILL, Vec::new());
                }
                self.enter_running(unit, Outcome::Success);
            }
            Phase::Cleaning => {
                self.log_unit(unit, 4, "Cleaning timed out. killing.");
                self.service_state_mut(unit).clean_outcome = Outcome::Timeout;
                self.abort_cleaning(unit);
            }
            Phase::Stop => {
                self.log_unit(unit, 4, "Stopping timed out. Terminating.");
                self.enter_signal(unit, Phase::StopSigterm, Outcome::Timeout);
            }
            Phase::StopWatchdog | Phase::StopSigterm if sigkill => {
                self.log_unit(unit, 4, late("Killing."));
                self.enter_signal(unit, Phase::StopSigkill, Outcome::Timeout);
            }
            Phase::StopWatchdog | Phase::StopSigterm | Phase::StopSigkill => {
                let text = match phase {
                    Phase::StopSigkill => "Processes still around after SIGKILL. Ignoring.".into(),
                    _ => late("Skipping SIGKILL."),
                };
                self.log_unit(unit, 4, text);
                self.enter_stop_post(unit, Outcome::Timeout);
            }
            Phase::StopPost => {
                self.log_unit(unit, 4, late("Terminating."));
                self.enter_signal(unit, Phase::FinalSigterm, Outcome::Timeout);
            }
            Phase::FinalSigterm if sigkill => {
                self.log_unit(unit, 4, late("Killing."));
                self.enter_signal(unit, Phase::FinalSigkill, Outcome::Timeout);
            }
            Phase::FinalSigterm | Phase::FinalSigkill => {
                let text = match phase {
                    Phase::FinalSigkill => {
                        "Processes still around after final SIGKILL. Entering failed mode.".into()
                    }
                    _ => late("Skipping SIGKILL. Entering failed mode."),
                };
                self.log_unit(unit, 4, text);
                // Whom SIGKILL was kept from may well go on running.
                self.enter_dead(unit, Outcome::Timeout, phase == Phase::FinalSigkill);
            }
            Phase::AutoRestart => {
                let stopping = self.units[unit]
                    .job
                    .is_some_and(|job| self.jobs[&job].kind == JobKind::Stop);
                if !stopping {
                    let state = self.service_state_mut(unit);
                    state.restarts += 1;
                    state.restart_queued = true;
                    let count = state.restarts;
                    self.log_restart(unit, count);
                    let queued = match self.service(unit).restart_mode {
                        RestartMode::Direct => self.start_again(unit),
                        _ => self.enqueue(unit, Request::Restart, JobMode::Replace),
                    };
                    if !queued {
                        self.service_state_mut(unit).restart_due = false;
                        self.enter_dead(unit, Outcome::Resources, false);
                    }
                }
            }
            _ => {}
        }
    }
}

impl Spawn {
    /// The command, if it is one.
    pub fn command(&self) -> Option<&Command> {
        match &self.task {
            Task::Run(command) => Some(command),
            _ => None,
        }
    }
}
