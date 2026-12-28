//! The state machine of a socket unit, and the services it starts.

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use super::runs::Runs;
use super::{
    Action, Active, JobResult, Manager, Pid, Request, Role, SpawnWith, State, Task, UnitId, Whom,
};
use crate::config::exec::Command;
use crate::config::socket::{Defer, Listen, Socket};
use crate::config::{Body, Dep, JobMode};
use crate::load::Files;
use crate::name::{Kind, Name};
use crate::value::{Exit, ExitSet, Usec, INFINITY, SIGKILL, SIGTERM};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Phase {
    #[default]
    Dead,
    StartPre,
    /// The sockets are being opened.
    Opening,
    StartPost,
    Listening,
    Deferred,
    /// Its service has the sockets, or every connection allowed is taken.
    Running,
    StopPre,
    StopPost,
    /// What is left of its processes is being ended.
    FinalSigterm,
    FinalSigkill,
    Failed,
    /// A process removes its directories.
    Cleaning,
}

/// Source of an accepted connection, independent of its ephemeral port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    Ip(std::net::IpAddr),
    User(u32),
}

#[derive(Debug, Default)]
pub(super) struct SocketState {
    phase: Phase,
    failed: Option<&'static str>,
    /// What went wrong when its directories were removed last.
    clean_failed: Option<&'static str>,
    pub control: Option<Pid>,
    command: usize,
    pub runs: Runs<Phase>,
    pub deadline: Option<Usec>,
    /// How many connections it accepted, and how many are open.
    pub accepted: u64,
    pub connections: u32,
    /// Connections turned away by a limit.
    pub refused: u32,
    peers: HashMap<UnitId, Peer>,
    /// When it last started its service, against `TriggerLimitBurst=`.
    triggers: VecDeque<Usec>,
    /// When there was something on the sockets, against `PollLimitBurst=`.
    polls: VecDeque<Usec>,
}

/// The commands of a phase.
pub(super) fn commands_of(socket: &Socket, phase: Phase) -> &[Command] {
    match phase {
        Phase::StartPre => &socket.start_pre,
        Phase::StartPost => &socket.start_post,
        Phase::StopPre => &socket.stop_pre,
        Phase::StopPost => &socket.stop_post,
        _ => &[],
    }
}

impl SocketState {
    pub fn is_opening(&self) -> bool {
        self.phase == Phase::Opening
    }

    pub fn active(&self) -> Active {
        match self.phase {
            Phase::Dead => Active::Inactive,
            Phase::Failed => Active::Failed,
            Phase::StartPre | Phase::Opening | Phase::StartPost => Active::Activating,
            Phase::Listening | Phase::Deferred | Phase::Running => Active::Active,
            Phase::Cleaning => Active::Maintenance,
            _ => Active::Deactivating,
        }
    }

    pub fn sub_state(&self) -> &'static str {
        match self.phase {
            Phase::Dead => "dead",
            Phase::StartPre => "start-pre",
            Phase::Opening => "start-chown",
            Phase::StartPost => "start-post",
            Phase::Listening => "listening",
            Phase::Deferred => "deferred",
            Phase::Running => "running",
            Phase::StopPre => "stop-pre",
            Phase::StopPost => "stop-post",
            Phase::FinalSigterm => "final-sigterm",
            Phase::FinalSigkill => "final-sigkill",
            Phase::Failed => "failed",
            Phase::Cleaning => "cleaning",
        }
    }

    pub fn result(&self) -> &'static str {
        self.failed.unwrap_or("success")
    }

    pub fn clean_result(&self) -> &'static str {
        self.clean_failed.unwrap_or("success")
    }

    pub fn reset_failed(&mut self) {
        if self.phase == Phase::Failed {
            self.phase = Phase::Dead;
        }
        self.failed = None;
        self.clean_failed = None;
    }
}

impl<F: Files> Manager<F> {
    fn socket(&self, unit: UnitId) -> &Socket {
        match &self.units[unit].unit.body {
            Body::Socket(socket) => socket,
            _ => unreachable!("{} is no socket", self.units[unit].unit.name),
        }
    }

    fn socket_state(&mut self, unit: UnitId) -> &mut SocketState {
        self.unit_changed(unit);
        match &mut self.units[unit].state {
            State::Socket(state) => state,
            _ => unreachable!("not a socket"),
        }
    }

    fn set_socket_phase(&mut self, unit: UnitId, phase: Phase) {
        let before = self.active(unit);
        let timeout = if phase == Phase::Deferred {
            self.deferred.push(unit);
            self.socket(unit).defer_max
        } else {
            if self.socket_state(unit).phase == Phase::Deferred {
                self.deferred.retain(|id| *id != unit);
            }
            match phase {
                Phase::Cleaning => self.socket(unit).exec.timeout_clean,
                _ => self.socket(unit).timeout,
            }
        };
        let now = self.clock.monotonic;
        let timed = !matches!(
            phase,
            Phase::Dead | Phase::Listening | Phase::Running | Phase::Failed
        );
        let state = self.socket_state(unit);
        let watched = state.phase == Phase::Listening;
        let watch = phase == Phase::Listening;
        state.phase = phase;
        // One that rests goes on resting when a connection ends.
        if !(watch && watched) {
            state.deadline = (timed && timeout != INFINITY).then(|| now.saturating_add(timeout));
        }
        if watch != watched {
            let socket = self.socket(unit);
            if watch && socket.flush_pending && !socket.accept {
                let name = self.name(unit);
                self.actions.push(Action::FlushSocket { name });
            }
            self.watch_socket(unit, watch);
        }
        self.changed(unit, before, true);
    }

    pub(super) fn socket_start(&mut self, unit: UnitId) -> Result<(), JobResult> {
        let is_up = |service: &UnitId| match &self.units[*service].state {
            State::Service(state) if state.awaits_restart() => false,
            _ => !self.active(*service).is_down(),
        };
        let services = self.related(unit, &[Dep::Triggers]);
        let up = services.into_iter().find(is_up);
        if let Some(service) = up.filter(|_| !self.socket(unit).accept) {
            // It may well listen there itself.
            let text = format!("{} is up already, not listening", self.name(service));
            self.log_unit(unit, 3, text);
            return Err(JobResult::Failed);
        }
        let state = self.socket_state(unit);
        state.failed = None;
        state.runs = Runs::default();
        self.socket_commands(unit, Phase::StartPre);
        Ok(())
    }

    fn socket_commands(&mut self, unit: UnitId, phase: Phase) {
        match commands_of(self.socket(unit), phase).first().cloned() {
            Some(command) => {
                self.socket_state(unit).command = 0;
                self.set_socket_phase(unit, phase);
                self.run_socket(unit, command);
            }
            None => self.after_socket_commands(unit, phase),
        }
    }

    fn run_socket(&mut self, unit: UnitId, command: Command) {
        let exec = Rc::new(self.socket(unit).exec.clone());
        let task = Task::Run(command);
        self.spawn(unit, Role::Control, task, exec, SpawnWith::default());
    }

    fn after_socket_commands(&mut self, unit: UnitId, phase: Phase) {
        match phase {
            Phase::StartPre => {
                self.set_socket_phase(unit, Phase::Opening);
                let action = Action::Listen {
                    unit,
                    name: self.name(unit),
                    socket: Box::new(self.socket(unit).clone()),
                    joins: self.joins(unit),
                };
                self.actions.push(action);
            }
            Phase::StartPost => self.socket_settled(unit),
            Phase::StopPre => {
                let socket = self.socket(unit);
                let remove = match socket.remove_on_stop {
                    true => socket
                        .listen
                        .iter()
                        .filter_map(Listen::path)
                        .map(str::to_string)
                        .chain(socket.symlinks.iter().cloned())
                        .collect(),
                    false => Vec::new(),
                };
                let name = self.name(unit);
                self.actions.push(Action::CloseSocket { name, remove });
                self.socket_commands(unit, Phase::StopPost);
            }
            _ => {
                self.set_socket_phase(unit, Phase::FinalSigterm);
                self.signal(unit, Whom::All, SIGTERM, Vec::new());
            }
        }
    }

    /// Goes back to listening, or to leaving the sockets to the service that
    /// runs.
    fn socket_settled(&mut self, unit: UnitId) {
        // With Accept= the manager goes on taking connections, if only to
        // close those beyond the limit.
        let busy = !self.socket(unit).accept
            && (self.related(unit, &[Dep::Triggers]).into_iter())
                .any(|service| !self.active(service).is_down());
        let phase = if busy {
            Phase::Running
        } else {
            Phase::Listening
        };
        self.set_socket_phase(unit, phase);
    }

    pub(super) fn socket_spawned(&mut self, unit: UnitId, pid: Option<Pid>) {
        match pid {
            Some(pid) => {
                let now = self.clock;
                let state = self.socket_state(unit);
                state.control = Some(pid);
                state.runs.started(state.phase, state.command, pid, now);
            }
            None if self.socket_state(unit).phase == Phase::Cleaning => {
                self.socket_cleaned(unit, Some("resources"));
            }
            None => self.socket_command_ended(unit, Some("resources")),
        }
    }

    pub(super) fn socket_exited(&mut self, unit: UnitId, pid: Pid, exit: Exit) {
        let now = self.clock;
        self.socket_state(unit).runs.ended(pid, exit, now);
        if self.socket_state(unit).control != Some(pid) {
            return;
        }
        self.socket_state(unit).control = None;
        let (phase, index) = {
            let state = self.socket_state(unit);
            (state.phase, state.command)
        };
        let command = commands_of(self.socket(unit), phase).get(index);
        let failure = match exit {
            Exit::Status(_) => "exit-code",
            Exit::Signal { core: true, .. } => "core-dump",
            Exit::Signal { .. } => "signal",
        };
        if phase == Phase::Cleaning {
            let failure = (exit != Exit::SUCCESS).then_some(failure);
            self.socket_state(unit).failed = failure;
            self.socket_cleaned(unit, failure);
            return;
        }
        let good = exit.is_clean(&ExitSet::default(), false)
            || command.is_none_or(|command| command.ignore_failure);
        let next = commands_of(self.socket(unit), phase)
            .get(index + 1)
            .cloned();
        let setting = match phase {
            Phase::StartPre => "ExecStartPre",
            Phase::StartPost => "ExecStartPost",
            Phase::StopPre => "ExecStopPre",
            Phase::StopPost => "ExecStopPost",
            _ => "n/a",
        };
        self.log_exit(unit, "Control process", setting, exit, good);
        if !good {
            self.socket_command_ended(unit, Some(failure));
        } else if let Some(next) = next {
            self.socket_state(unit).command += 1;
            self.run_socket(unit, next);
        } else {
            self.socket_command_ended(unit, None);
        }
    }

    fn socket_command_ended(&mut self, unit: UnitId, failure: Option<&'static str>) {
        let phase = self.socket_state(unit).phase;
        if let Some(failure) = failure {
            self.socket_state(unit).failed.get_or_insert(failure);
        }
        match (phase, failure) {
            (Phase::FinalSigterm | Phase::FinalSigkill, _) => {
                self.signal(unit, Whom::All, SIGKILL, Vec::new());
            }
            // Nothing is open that ExecStopPre= and ExecStopPost= are for.
            (Phase::StartPre, Some(_)) => self.after_socket_commands(unit, Phase::StopPost),
            (Phase::StartPost, Some(_)) => self.socket_commands(unit, Phase::StopPre),
            _ => self.after_socket_commands(unit, phase),
        }
    }

    pub(super) fn socket_listening(&mut self, unit: UnitId, result: Result<(), String>) {
        if self.socket_state(unit).phase != Phase::Opening {
            return;
        }
        match result {
            Ok(()) => self.socket_commands(unit, Phase::StartPost),
            Err(problem) => {
                self.log_unit(unit, 3, format!("cannot listen: {problem}"));
                self.socket_state(unit).failed = Some("resources");
                self.socket_commands(unit, Phase::StopPre);
            }
        }
    }

    /// Goes to the phase in which a process removes the directories of the
    /// socket, which is down.
    pub(super) fn socket_clean(&mut self, unit: UnitId) {
        self.socket_state(unit).clean_failed = None;
        self.set_socket_phase(unit, Phase::Cleaning);
    }

    fn socket_cleaned(&mut self, unit: UnitId, failure: Option<&'static str>) {
        if let Some(failure) = failure {
            let text = format!("removing its directories failed with result '{failure}'");
            self.log_unit(unit, 4, text);
        }
        let state = self.socket_state(unit);
        state.clean_failed = failure;
        let phase = match state.failed {
            Some(_) => Phase::Failed,
            None => Phase::Dead,
        };
        self.set_socket_phase(unit, phase);
    }

    fn abort_socket_cleaning(&mut self, unit: UnitId) {
        let control = self.socket_state(unit).control;
        self.set_socket_phase(unit, Phase::FinalSigkill);
        match control {
            Some(pid) => {
                self.socket_state(unit).failed.get_or_insert("signal");
                self.signal(unit, Whom::Process(pid), SIGKILL, Vec::new());
            }
            None => self.socket_nothing_to_kill(unit),
        }
    }

    pub(super) fn socket_stop(&mut self, unit: UnitId) {
        if self.socket_state(unit).phase == Phase::Cleaning {
            self.abort_socket_cleaning(unit);
            return;
        }
        if let Some(pid) = self.socket_state(unit).control.take() {
            self.signal(unit, Whom::Process(pid), SIGKILL, Vec::new());
        }
        match self.active(unit) {
            Active::Deactivating => {}
            // ExecStopPre= is for a socket that was up.
            Active::Activating => self.after_socket_commands(unit, Phase::StopPre),
            _ => self.socket_commands(unit, Phase::StopPre),
        }
    }

    pub(super) fn socket_limited(&mut self, unit: UnitId) {
        self.socket_state(unit).failed = Some("start-limit-hit");
        self.set_socket_phase(unit, Phase::Failed);
    }

    pub(super) fn socket_nothing_to_kill(&mut self, unit: UnitId) {
        if matches!(
            self.socket_state(unit).phase,
            Phase::FinalSigterm | Phase::FinalSigkill
        ) {
            let failed = self.socket_state(unit).failed.is_some();
            let exec = self.socket(unit).exec.clone();
            self.release(unit, &exec, false);
            let phase = if failed { Phase::Failed } else { Phase::Dead };
            self.set_socket_phase(unit, phase);
        }
    }

    pub(super) fn socket_empty(&mut self, unit: UnitId) {
        if self.socket_state(unit).control.is_none() {
            self.socket_nothing_to_kill(unit);
        }
    }

    pub(super) fn socket_timeout(&mut self, unit: UnitId) {
        if self.socket_state(unit).phase == Phase::Listening {
            self.socket_state(unit).deadline = None;
            self.watch_socket(unit, true);
            return;
        }
        let text = match self.socket_state(unit).phase {
            Phase::Cleaning => "Cleaning timed out. killing.",
            Phase::StartPre | Phase::Opening | Phase::StartPost => {
                "Starting timed out. Terminating."
            }
            _ => "Stopping timed out. Killing.",
        };
        self.log_unit(unit, 4, text);
        let state = self.socket_state(unit);
        if state.phase == Phase::Cleaning {
            state.clean_failed = Some("timeout");
            self.abort_socket_cleaning(unit);
            return;
        }
        state.failed.get_or_insert("timeout");
        state.deadline = None;
        let control = state.control.take();
        let phase = state.phase;
        match phase {
            Phase::FinalSigterm => {
                self.set_socket_phase(unit, Phase::FinalSigkill);
                self.signal(unit, Whom::All, SIGKILL, Vec::new());
            }
            Phase::FinalSigkill => self.socket_nothing_to_kill(unit),
            Phase::Deferred => self.socket_commands(unit, Phase::StopPre),
            _ => {
                if let Some(pid) = control {
                    self.signal(unit, Whom::Process(pid), SIGKILL, Vec::new());
                }
                match phase {
                    Phase::StartPre | Phase::StopPost => {
                        self.after_socket_commands(unit, Phase::StopPost);
                    }
                    Phase::StopPre => self.after_socket_commands(unit, Phase::StopPre),
                    _ => self.socket_commands(unit, Phase::StopPre),
                }
            }
        }
    }

    // Traffic.

    pub(super) fn socket_ready(&mut self, unit: UnitId) {
        let State::Socket(state) = &self.units[unit].state else {
            return;
        };
        if state.phase != Phase::Listening {
            return;
        }
        // A unit on its way down gets no more work.
        let stopping = self.units[unit]
            .job
            .is_some_and(|job| self.jobs[&job].kind.is_stop());
        if stopping {
            // What waits would keep the sockets ready until they close.
            let name = self.name(unit);
            self.actions.push(Action::FlushSocket { name });
            return;
        }
        if !self.count_poll(unit) {
            return;
        }
        if !self.count_trigger(unit) {
            self.log_unit(unit, 3, "triggered too often, refusing to listen on");
            self.socket_state(unit).failed = Some("trigger-limit-hit");
            self.socket_commands(unit, Phase::StopPre);
            return;
        }
        if self.socket(unit).accept {
            let name = self.name(unit);
            let identify = self.socket(unit).max_connections_per_source > 0;
            self.actions.push(Action::Accept {
                unit,
                name,
                identify,
            });
            return;
        }
        self.trigger_socket(unit);
    }

    pub(super) fn retry_sockets(&mut self) {
        for unit in self.deferred.clone() {
            self.trigger_socket(unit);
        }
    }

    fn trigger_socket(&mut self, unit: UnitId) {
        let Some(service) = self.related(unit, &[Dep::Triggers]).first().copied() else {
            self.log_unit(unit, 4, "there is no service to start");
            self.socket_state(unit).failed = Some("resources");
            self.socket_commands(unit, Phase::StopPre);
            return;
        };
        let defer = self.socket(unit).defer;
        let pending = self.units[service].job.is_some_and(|id| {
            matches!(
                self.jobs[&id].kind,
                super::JobKind::Start | super::JobKind::Restart
            )
        });
        let active = self.active(service);
        let started = if active.is_up() || active == Active::Activating || pending {
            true
        } else if defer == Defer::No {
            self.enqueue(service, Request::Start, JobMode::Replace)
        } else {
            match self.try_plan(service, super::JobKind::Start, JobMode::Fail, true) {
                Ok(_) => true,
                Err(super::Refusal::Destructive(..))
                    if defer == Defer::Patient || !self.jobs.is_empty() =>
                {
                    // Keep the original deadline and leave the input queued.
                    if self.socket_state(unit).phase != Phase::Deferred {
                        self.set_socket_phase(unit, Phase::Deferred);
                    }
                    return;
                }
                Err(super::Refusal::Destructive(..)) => false,
                Err(error) => {
                    self.log_unit(unit, 4, error.to_string());
                    false
                }
            }
        };
        if started {
            self.set_socket_phase(unit, Phase::Running);
        } else {
            self.socket_state(unit).failed = Some("resources");
            self.socket_commands(unit, Phase::StopPre);
        }
    }

    fn count_trigger(&mut self, unit: UnitId) -> bool {
        let now = self.clock.monotonic;
        let socket = self.socket(unit);
        let limit = socket.trigger_limit;
        limit.count(&mut self.socket_state(unit).triggers, now)
    }

    /// Whether what is on the sockets may be dealt with at once. If there was
    /// something too often, nobody looks at them until the interval ends.
    fn count_poll(&mut self, unit: UnitId) -> bool {
        let now = self.clock.monotonic;
        let limit = self.socket(unit).poll_limit;
        let state = self.socket_state(unit);
        let is_within = limit.count(&mut state.polls, now);
        if !is_within {
            let begin = state.polls.front().copied().unwrap_or(now);
            state.deadline = Some(begin.saturating_add(limit.interval).saturating_add(1));
            self.watch_socket(unit, false);
        }
        is_within
    }

    fn watch_socket(&mut self, unit: UnitId, on: bool) {
        let name = self.name(unit);
        self.actions.push(Action::WatchSocket { unit, name, on });
    }

    /// Which limit a connection from `peer` is beyond.
    fn connection_problem(&mut self, unit: UnitId, peer: Option<Peer>) -> Option<String> {
        let limit = self.socket(unit).max_connections;
        let per_source = self.socket(unit).max_connections_per_source;
        let state = self.socket_state(unit);
        let open = state.connections;
        if open >= limit {
            return Some(format!(
                "Too many incoming connections ({open}), dropping connection."
            ));
        }
        let from = |source| state.peers.values().filter(|p| **p == source).count();
        let is_beyond =
            per_source > 0 && peer.is_none_or(|source| from(source) >= per_source as usize);
        is_beyond.then(|| format!("refusing connection from {peer:?}"))
    }

    /// Starts an instance of the service for one connection.
    pub(super) fn socket_accepted(&mut self, unit: UnitId, connection: u64, peer: Option<Peer>) {
        if let Some(problem) = self.connection_problem(unit, peer) {
            let state = self.socket_state(unit);
            state.refused = state.refused.wrapping_add(1);
            self.log_unit(unit, 4, problem);
            self.actions.push(Action::CloseConnection(connection));
            return;
        }
        let state = self.socket_state(unit);
        let number = state.accepted;
        state.accepted += 1;
        let template = self.name(unit).prefix().to_string();
        let name = Name::parse(&format!(
            "{template}@{number}-{connection}.{}",
            Kind::Service.suffix()
        ));
        let started = name.is_some_and(|name| {
            let service = self.unit(&name);
            if let State::Service(state) = &mut self.units[service].state {
                state.connection = Some(connection);
            }
            self.add_edge(service, Dep::After, unit);
            self.add_edge(unit, Dep::Triggers, service);
            let started = self.enqueue(service, Request::Start, JobMode::Replace);
            if let (true, Some(peer)) = (started, peer) {
                self.socket_state(unit).peers.insert(service, peer);
            }
            self.suspect(service);
            started
        });
        if !started {
            self.actions.push(Action::CloseConnection(connection));
            return;
        }
        self.socket_state(unit).connections += 1;
        self.socket_settled(unit);
    }

    /// The service a socket starts changed its state.
    pub(super) fn socket_service_changed(&mut self, unit: UnitId, service: UnitId) {
        let down = self.active(service).is_down();
        let accept = self.socket(unit).accept;
        if accept {
            let ended = down && self.units[service].job.is_none();
            if ended {
                // It has one still if it never got to start.
                if let State::Service(state) = &mut self.units[service].state {
                    if let Some(connection) = state.connection.take() {
                        self.actions.push(Action::CloseConnection(connection));
                    }
                }
                self.forget(&[service].into());
                let state = self.socket_state(unit);
                state.connections = state.connections.saturating_sub(1);
                state.peers.remove(&service);
            }
        }
        if !matches!(
            self.socket_state(unit).phase,
            Phase::Running | Phase::Listening | Phase::Deferred
        ) {
            return;
        }
        let gave_up = self.units[service].limited;
        let restarting = matches!(&self.units[service].state,
            State::Service(state) if state.will_restart());
        // Its job says when it ends whether the unit came up.
        let starts = !accept && self.units[service].job.is_some();
        if down && gave_up && !accept {
            self.socket_state(unit).failed = Some("service-start-limit-hit");
            self.socket_commands(unit, Phase::StopPre);
        } else if down && !restarting && !starts || !down && !accept {
            self.socket_settled(unit);
        }
    }
}
