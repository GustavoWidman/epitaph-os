//! Automounts: directories whose mount unit is started for the first who
//! goes there, and stopped again once it is idle.
//!
//! Who goes there waits in the kernel, which names each request with a
//! token. A request is answered once the mount unit has settled, and that of
//! an automount that goes at once, so that nobody waits for good.

use abi::Errno;

use super::{Action, Active, JobResult, Manager, Request, State, UnitId};
use crate::config::{Automount, Body, Dep, JobMode, Load};
use crate::load::Files;
use crate::name::Kind;
use crate::value::Usec;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Dead,
    /// The directory is not there yet.
    Starting,
    /// Nobody has asked for the mount.
    Waiting,
    /// The mount is there or on its way.
    Running,
    Failed,
}

#[derive(Debug, Default)]
pub(super) struct AutomountState {
    phase: Phase,
    /// Why it failed.
    failure: Option<&'static str>,
    /// The tokens of those who wait for the mount.
    missing: Vec<u32>,
    /// The tokens of the kernel's wishes to have it unmounted.
    expiring: Vec<u32>,
    /// When to look next whether the mount is idle.
    pub deadline: Option<Usec>,
}

impl AutomountState {
    pub fn active(&self) -> Active {
        match self.phase {
            Phase::Dead => Active::Inactive,
            Phase::Starting => Active::Activating,
            Phase::Waiting | Phase::Running => Active::Active,
            Phase::Failed => Active::Failed,
        }
    }

    pub fn sub_state(&self) -> &'static str {
        match self.phase {
            Phase::Dead | Phase::Starting => "dead",
            Phase::Waiting => "waiting",
            Phase::Running => "running",
            Phase::Failed => "failed",
        }
    }

    pub fn result(&self) -> &'static str {
        self.failure.unwrap_or("success")
    }

    pub fn reset_failed(&mut self) {
        if self.phase == Phase::Failed {
            self.phase = Phase::Dead;
        }
        self.failure = None;
    }

    pub fn limited(&mut self) {
        self.phase = Phase::Failed;
        self.failure = Some("start-limit-hit");
    }

    /// Whether there is an autofs that the kernel asks about.
    fn is_up(&self) -> bool {
        matches!(self.phase, Phase::Waiting | Phase::Running)
    }
}

impl<F: Files> Manager<F> {
    fn automount(&self, unit: UnitId) -> &Automount {
        match &self.units[unit].unit.body {
            Body::Automount(automount) => automount,
            _ => unreachable!("{} is no automount", self.units[unit].unit.name),
        }
    }

    fn automount_state(&mut self, unit: UnitId) -> &mut AutomountState {
        self.unit_changed(unit);
        match &mut self.units[unit].state {
            State::Automount(state) => state,
            _ => unreachable!("not an automount"),
        }
    }

    fn set_automount_phase(&mut self, unit: UnitId, phase: Phase) {
        let before = self.active(unit);
        let state = self.automount_state(unit);
        state.phase = phase;
        if phase != Phase::Running {
            state.deadline = None;
        }
        self.changed(unit, before, true);
    }

    pub(super) fn automount_start(&mut self, unit: UnitId) -> Result<(), JobResult> {
        let mount = self.name_of(unit).with_kind(Kind::Mount);
        if self.mounts.contains_key(&mount) {
            let place = &self.automount(unit).place;
            let text = format!("{place} is already a mount point, refusing to start");
            self.log_unit(unit, 3, text);
            return Err(JobResult::Failed);
        }
        let triggered = self.related(unit, &[Dep::Triggers]).first().copied();
        if !triggered.is_some_and(|mount| self.units[mount].unit.load == Load::Loaded) {
            self.log_unit(unit, 3, format!("{mount} is not loaded, refusing to start"));
            return Err(JobResult::Failed);
        }
        let automount = Box::new(self.automount(unit).clone());
        self.actions.push(Action::Automount { unit, automount });
        *self.automount_state(unit) = AutomountState::default();
        self.set_automount_phase(unit, Phase::Starting);
        Ok(())
    }

    /// The autofs is there, or could not be.
    pub(super) fn automount_ready(&mut self, unit: UnitId, result: Result<(), String>) {
        let is_starting = self.automount_state(unit).phase == Phase::Starting;
        match result {
            Ok(()) if is_starting => self.set_automount_phase(unit, Phase::Waiting),
            // It was stopped meanwhile.
            Ok(()) => self.actions.push(Action::Unautomount { unit }),
            Err(problem) => {
                self.log_unit(unit, 3, format!("cannot set it up: {problem}"));
                if is_starting {
                    self.automount_state(unit).failure = Some("resources");
                    self.set_automount_phase(unit, Phase::Failed);
                }
            }
        }
    }

    pub(super) fn automount_stop(&mut self, unit: UnitId) {
        self.leave_automount(unit, Phase::Dead);
    }

    fn automount_failed(&mut self, unit: UnitId, why: &'static str) {
        self.automount_state(unit).failure = Some(why);
        self.leave_automount(unit, Phase::Failed);
    }

    fn leave_automount(&mut self, unit: UnitId, phase: Phase) {
        self.answer_missing(unit, Err(Errno::EHOSTDOWN));
        self.answer_expiring(unit, Err(Errno::EHOSTDOWN));
        self.actions.push(Action::Unautomount { unit });
        self.set_automount_phase(unit, phase);
    }

    fn answer_missing(&mut self, unit: UnitId, result: Result<(), Errno>) {
        let tokens = std::mem::take(&mut self.automount_state(unit).missing);
        self.answer_automount(unit, tokens, result);
    }

    fn answer_expiring(&mut self, unit: UnitId, result: Result<(), Errno>) {
        let tokens = std::mem::take(&mut self.automount_state(unit).expiring);
        self.answer_automount(unit, tokens, result);
    }

    fn answer_automount(&mut self, unit: UnitId, tokens: Vec<u32>, result: Result<(), Errno>) {
        if !tokens.is_empty() {
            self.actions.push(Action::AnswerAutomount {
                unit,
                tokens,
                result,
            });
        }
    }

    /// The kernel asks for the mount, or to have it unmounted if it
    /// `is_idle`.
    pub(super) fn automount_asked(&mut self, unit: UnitId, token: u32, is_idle: bool) {
        let state = self.automount_state(unit);
        if !state.is_up() {
            return self.answer_automount(unit, vec![token], Err(Errno::EHOSTDOWN));
        }
        match is_idle {
            true => state.expiring.push(token),
            false => state.missing.push(token),
        }
        if self.units[unit].unit.load != Load::Loaded {
            self.log_unit(unit, 3, "asked for its mount, but no longer loaded");
            return self.automount_failed(unit, "resources");
        }
        let job = self.units[unit].job.map(|job| self.jobs[&job].kind);
        if job.is_some_and(|kind| kind.is_stop()) {
            self.answer_missing(unit, Err(Errno::EHOSTDOWN));
            self.answer_expiring(unit, Err(Errno::EHOSTDOWN));
            return;
        }
        let Some(&mount) = self.related(unit, &[Dep::Triggers]).first() else {
            return self.automount_failed(unit, "resources");
        };
        let request = match is_idle {
            true => Request::Stop,
            false => Request::Start,
        };
        if !self.enqueue(mount, request, JobMode::Replace) {
            self.automount_failed(unit, "resources");
        } else if is_idle {
            self.automount_state(unit).deadline = None;
        } else {
            self.set_automount_phase(unit, Phase::Running);
        }
    }

    /// Nothing comes from the kernel any more: the autofs is gone.
    pub(super) fn automount_lost(&mut self, unit: UnitId) {
        if self.automount_state(unit).is_up() {
            self.log_unit(unit, 3, "unmounted by somebody else");
            self.automount_failed(unit, "unmounted");
        }
    }

    pub(super) fn automount_due(&mut self, unit: UnitId) {
        self.actions.push(Action::ExpireAutomount { unit });
        self.look_for_idle(unit);
    }

    fn look_for_idle(&mut self, unit: UnitId) {
        let interval = self.automount(unit).look_interval();
        let now = self.clock.monotonic;
        self.automount_state(unit).deadline = interval.map(|time| now.saturating_add(time));
    }

    /// The mount unit changed, or its job ended.
    pub(super) fn automount_unit_changed(&mut self, unit: UnitId, mount: UnitId) {
        if !self.automount_state(unit).is_up() {
            return;
        }
        if self.units[mount].limited {
            self.log_unit(unit, 3, "its mount was started too often");
            return self.automount_failed(unit, "mount-start-limit-hit");
        }
        // What the job makes of the mount is still to come.
        if self.units[mount].job.is_some() {
            return;
        }
        let gone = Err(Errno::ENODEV);
        match self.active(mount) {
            Active::Active | Active::Reloading => {
                self.answer_missing(unit, Ok(()));
                self.answer_expiring(unit, gone);
                self.look_for_idle(unit);
                self.set_automount_phase(unit, Phase::Running);
            }
            Active::Activating => self.answer_expiring(unit, gone),
            Active::Inactive => {
                self.answer_expiring(unit, Ok(()));
                self.wait_for_visitor(unit);
            }
            Active::Failed => {
                self.answer_expiring(unit, gone);
                self.wait_for_visitor(unit);
            }
            Active::Deactivating | Active::Maintenance => self.wait_for_visitor(unit),
        }
    }

    /// Those who wait get no mount, and the next one to come asks again.
    fn wait_for_visitor(&mut self, unit: UnitId) {
        self.answer_missing(unit, Err(Errno::ENODEV));
        self.set_automount_phase(unit, Phase::Waiting);
    }
}
