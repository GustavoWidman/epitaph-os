//! A scope has no main process. Once the initial processes have joined,
//! only the cgroup can tell us when the last one has left.

use std::os::fd::OwnedFd;
use std::rc::Rc;

use super::service::Outcome;
use super::{Action, Active, JobResult, Manager, Pid, Refusal, State, UnitId, Whom};
use crate::config::resources::OomPolicy;
use crate::config::service::KillMode;
use crate::config::Body;
use crate::load::Files;
use crate::name::Name;
use crate::value::{Usec, SIGCONT, SIGHUP};

/// Keep the supervisor's reference until adoption, even if the start job
/// has to wait for dependencies. A simulated supervisor needs only the PID.
#[derive(Clone, Debug)]
pub struct Process {
    pub pid: Pid,
    pub pidfd: Option<Rc<OwnedFd>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Dead,
    Running,
    Abandoned,
    StopSigterm,
    StopSigkill,
    Failed,
}

#[derive(Default)]
pub(super) struct ScopeState {
    phase: Phase,
    pub outcome: Outcome,
    pub deadline: Option<Usec>,
    pub pending: Vec<Process>,
    /// The bus name of who stops the scope in a way of its own.
    pub controller: Option<String>,
}

impl ScopeState {
    pub fn active(&self) -> Active {
        match self.phase {
            Phase::Dead => Active::Inactive,
            Phase::Running | Phase::Abandoned => Active::Active,
            Phase::StopSigterm | Phase::StopSigkill => Active::Deactivating,
            Phase::Failed => Active::Failed,
        }
    }

    pub fn sub_state(&self) -> &'static str {
        match self.phase {
            Phase::Dead => "dead",
            Phase::Running => "running",
            Phase::Abandoned => "abandoned",
            Phase::StopSigterm => "stop-sigterm",
            Phase::StopSigkill => "stop-sigkill",
            Phase::Failed => "failed",
        }
    }

    pub fn reset_failed(&mut self) {
        if self.phase == Phase::Failed {
            *self = Self::default();
        }
    }

    pub fn limited(&mut self) {
        self.outcome = Outcome::StartLimit;
        self.phase = Phase::Failed;
    }
}

impl<F: Files> Manager<F> {
    fn scope_phase(&mut self, unit: UnitId, phase: Phase, timeout: Option<Usec>) {
        let State::Scope(state) = &mut self.units[unit].state else {
            return;
        };
        let before = state.active();
        state.phase = phase;
        state.deadline = timeout.map(|delay| self.clock.monotonic.saturating_add(delay));
        self.changed(unit, before, false);
    }

    pub(super) fn scope_start(&mut self, unit: UnitId) -> Result<(), JobResult> {
        let State::Scope(state) = &mut self.units[unit].state else {
            return Err(JobResult::Failed);
        };
        // A retained scope cannot be restarted with stale process numbers.
        if state.pending.is_empty() || state.phase == Phase::Failed {
            self.log_unit(unit, 3, "Scope has no PIDs. Refusing.");
            return Err(JobResult::Failed);
        }
        let processes = std::mem::take(&mut state.pending);
        let controller = state.controller.clone();
        let subgroup = self
            .config(unit)
            .resources
            .subgroup(true)
            .map(str::to_owned);
        self.actions.push(Action::Adopt {
            unit,
            processes,
            subgroup,
            client: None,
        });
        if controller.is_some() {
            let name = controller;
            self.actions.push(Action::WatchBusName { unit, name });
        }
        Ok(())
    }

    fn forget_controller(&mut self, unit: UnitId) {
        let State::Scope(state) = &mut self.units[unit].state else {
            return;
        };
        if state.controller.take().is_some() {
            self.actions.push(Action::WatchBusName { unit, name: None });
            self.unit_changed(unit);
        }
    }

    /// A controller that is gone cannot stop the scope any more.
    pub(super) fn scope_bus_name(&mut self, unit: UnitId, owner: Option<String>) {
        if owner.is_none() {
            self.forget_controller(unit);
        }
    }

    /// The connection to the system bus is gone. The next bus can give the
    /// name of a controller to somebody else.
    pub fn lost_bus(&mut self) {
        let scopes = self.units.iter();
        let scopes = scopes.filter(|(_, entry)| matches!(entry.state, State::Scope(_)));
        for unit in scopes.map(|(unit, _)| unit).collect::<Vec<_>>() {
            self.forget_controller(unit);
        }
    }

    pub(super) fn scope_adopted(&mut self, unit: UnitId, result: Result<(), Refusal>) {
        let Body::Scope(config) = &self.config(unit).body else {
            return;
        };
        match result {
            Ok(()) => self.scope_phase(unit, Phase::Running, Some(config.runtime_max)),
            Err(problem) => {
                self.log_unit(unit, 3, problem.to_string());
                self.scope_end(unit, Outcome::Resources);
            }
        }
    }

    pub(super) fn abandon(&mut self, name: &Name) -> Result<(), Refusal> {
        let unit = self
            .find(name)
            .ok_or_else(|| Refusal::NotLoaded(name.clone()))?;
        let State::Scope(state) = &self.units[unit].state else {
            return Err(Refusal::InvalidArgs("Unit is not a scope."));
        };
        match state.phase {
            Phase::Running => self.scope_phase(unit, Phase::Abandoned, None),
            Phase::Abandoned => {}
            _ => return Err(Refusal::ScopeNotRunning(name.clone())),
        }
        Ok(())
    }

    pub(super) fn scope_empty(&mut self, unit: UnitId) {
        if !self.active(unit).is_down() {
            self.scope_end(unit, Outcome::Success);
        }
    }

    fn scope_end(&mut self, unit: UnitId, result: Outcome) {
        let State::Scope(state) = &mut self.units[unit].state else {
            return;
        };
        if state.outcome == Outcome::Success {
            state.outcome = result;
        }
        let phase = if state.outcome == Outcome::Success {
            Phase::Dead
        } else {
            Phase::Failed
        };
        self.release_group(unit, Vec::new());
        self.forget_controller(unit);
        self.scope_phase(unit, phase, None);
    }

    pub(super) fn scope_starved(&mut self, unit: UnitId) {
        if self.config(unit).resources.oom_policy() == OomPolicy::Continue {
            return;
        }
        let State::Scope(state) = &mut self.units[unit].state else {
            return;
        };
        match state.phase {
            Phase::Running => self.scope_signal(unit, false, Outcome::OutOfMemory),
            Phase::StopSigterm => self.scope_signal(unit, true, Outcome::OutOfMemory),
            Phase::StopSigkill if state.outcome == Outcome::Success => {
                state.outcome = Outcome::OutOfMemory;
                self.unit_changed(unit);
            }
            _ => {}
        }
    }

    pub(super) fn scope_timeout(&mut self, unit: UnitId) {
        let State::Scope(state) = &self.units[unit].state else {
            return;
        };
        match state.phase {
            Phase::Running => self.scope_signal(unit, false, Outcome::Timeout),
            Phase::StopSigterm => self.scope_signal(unit, true, Outcome::Timeout),
            Phase::StopSigkill => self.scope_end(unit, Outcome::Timeout),
            _ => {}
        }
    }

    pub(super) fn scope_stop(&mut self, unit: UnitId) {
        self.scope_signal(unit, false, Outcome::Success);
    }

    /// Asks the controller to end the processes, if there is one, or signals
    /// them.
    fn scope_signal(&mut self, unit: UnitId, hard: bool, result: Outcome) {
        let has_bus = self.bus_running();
        let State::Scope(state) = &mut self.units[unit].state else {
            return;
        };
        if state.outcome == Outcome::Success {
            state.outcome = result;
        }
        let asked = state.controller.clone().filter(|_| !hard && has_bus);
        let Body::Scope(config) = &self.config(unit).body else {
            return;
        };
        let kill = &config.kill;
        if let Some(controller) = asked {
            self.scope_phase(unit, Phase::StopSigterm, Some(config.stop_timeout));
            return self.actions.push(Action::RequestStop { unit, controller });
        }
        // Without a main process, mixed mode goes straight to the final
        // signal. Process mode has nobody to signal at either step.
        let hard = hard || kill.mode == KillMode::Mixed;
        if matches!(kill.mode, KillMode::None | KillMode::Process) || hard && !kill.send_sigkill {
            return self.scope_end(unit, result);
        }
        let mut then = Vec::new();
        let (phase, signal) = if hard {
            (Phase::StopSigkill, kill.final_signal)
        } else {
            if kill.send_sighup {
                then.push(SIGHUP);
            }
            then.push(SIGCONT);
            (Phase::StopSigterm, kill.signal)
        };
        self.scope_phase(unit, phase, Some(config.stop_timeout));
        self.signal(unit, Whom::All, signal, then);
    }
}
