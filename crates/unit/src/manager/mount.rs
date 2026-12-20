//! The state machine of a mount. What the kernel's table says goes, however
//! a mount got there.

use std::rc::Rc;

use super::{Active, Manager, Mounted, Pid, Role, SpawnWith, State, Task, UnitId, Whom};
use crate::config::exec::Exec;
use crate::config::service::DEFAULT_TIMEOUT;
use crate::config::{Body, Load, Mount};
use crate::load::Files;
use crate::name::{Kind, Name};
use crate::value::{Exit, Usec, INFINITY, SIGKILL};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Dead,
    Mounting,
    Mounted,
    Unmounting,
    /// The process that mounts or unmounts is being killed.
    Killing,
    Failed,
}

#[derive(Debug, Default)]
pub(super) struct MountState {
    phase: Phase,
    /// Whether it is in the kernel's table.
    pub(super) present: bool,
    failed: bool,
    pub control: Option<Pid>,
    pub deadline: Option<Usec>,
}

impl MountState {
    pub fn active(&self) -> Active {
        match self.phase {
            Phase::Dead => Active::Inactive,
            Phase::Mounting => Active::Activating,
            Phase::Mounted => Active::Active,
            Phase::Unmounting | Phase::Killing => Active::Deactivating,
            Phase::Failed => Active::Failed,
        }
    }

    pub fn sub_state(&self) -> &'static str {
        match self.phase {
            Phase::Dead => "dead",
            Phase::Mounting => "mounting",
            Phase::Mounted => "mounted",
            Phase::Unmounting => "unmounting",
            Phase::Killing => "unmounting-sigkill",
            Phase::Failed => "failed",
        }
    }

    pub fn reset_failed(&mut self) {
        if self.phase == Phase::Failed {
            self.phase = Phase::Dead;
        }
        self.failed = false;
    }
}

impl<F: Files> Manager<F> {
    fn mount(&self, unit: UnitId) -> &Mount {
        match &self.units[unit].unit.body {
            Body::Mount(mount) => mount,
            _ => unreachable!("{} is no mount", self.units[unit].unit.name),
        }
    }

    fn mount_state(&mut self, unit: UnitId) -> &mut MountState {
        match &mut self.units[unit].state {
            State::Mount(state) => state,
            _ => unreachable!("not a mount"),
        }
    }

    fn set_mount_phase(&mut self, unit: UnitId, phase: Phase) {
        let before = self.active(unit);
        let timeout = self.mount(unit).timeout.unwrap_or(DEFAULT_TIMEOUT);
        let timed = matches!(phase, Phase::Mounting | Phase::Unmounting | Phase::Killing);
        let now = self.clock.monotonic;
        let state = self.mount_state(unit);
        state.phase = phase;
        state.deadline = (timed && timeout != INFINITY).then(|| now.saturating_add(timeout));
        self.changed(unit, before, true);
    }

    pub(super) fn mount_start(&mut self, unit: UnitId) {
        let mount = self.mount(unit).clone();
        self.mount_state(unit).failed = false;
        self.set_mount_phase(unit, Phase::Mounting);
        let task = Task::Mount {
            what: mount.what,
            place: mount.place,
            kind: mount.kind,
            options: mount.options,
            directory_mode: mount.directory_mode.unwrap_or(0o755),
        };
        self.run_mount(unit, task);
    }

    pub(super) fn mount_limited(&mut self, unit: UnitId) {
        self.mount_state(unit).failed = true;
        self.set_mount_phase(unit, Phase::Failed);
    }

    pub(super) fn mount_stop(&mut self, unit: UnitId) {
        if self.active(unit) == Active::Deactivating {
            return;
        }
        if let Some(pid) = self.mount_state(unit).control {
            // It is still being mounted.
            self.set_mount_phase(unit, Phase::Killing);
            self.signal(unit, Whom::Process(pid), SIGKILL, Vec::new());
            return;
        }
        let place = self.mount(unit).place.clone();
        self.set_mount_phase(unit, Phase::Unmounting);
        self.run_mount(unit, Task::Unmount { place });
    }

    fn run_mount(&mut self, unit: UnitId, task: Task) {
        let exec = Rc::new(Exec::default());
        self.spawn(unit, Role::Control, task, exec, SpawnWith::default());
    }

    pub(super) fn mount_spawned(&mut self, unit: UnitId, pid: Option<Pid>) {
        let state = self.mount_state(unit);
        state.control = pid;
        if pid.is_none() {
            state.failed = true;
            self.mount_settled(unit);
        }
    }

    pub(super) fn mount_exited(&mut self, unit: UnitId, pid: Pid, exit: Exit) {
        let state = self.mount_state(unit);
        if state.control != Some(pid) {
            return;
        }
        state.control = None;
        let good = exit == Exit::SUCCESS;
        match state.phase {
            // The kernel's table may take its time to show up here.
            Phase::Mounting => state.present = good,
            Phase::Unmounting => state.present = !good,
            _ => {}
        }
        if !good && state.phase != Phase::Killing {
            state.failed = true;
            self.log_unit(unit, 3, format!("mount process exited, {exit}"));
        }
        self.mount_settled(unit);
    }

    /// Takes the state that the kernel's table gives it.
    fn mount_settled(&mut self, unit: UnitId) {
        self.mount_state(unit).control = None;
        let name = self.name(unit);
        self.actions.push(super::Action::Release {
            name,
            directories: Vec::new(),
        });
        let state = self.mount_state(unit);
        let phase = match (state.present, state.failed) {
            (true, _) => Phase::Mounted,
            (false, true) => Phase::Failed,
            (false, false) => Phase::Dead,
        };
        self.set_mount_phase(unit, phase);
    }

    pub(super) fn mount_empty(&mut self, unit: UnitId) {
        let state = self.mount_state(unit);
        if state.phase == Phase::Killing && state.control.is_none() {
            self.mount_settled(unit);
        }
    }

    pub(super) fn mount_timeout(&mut self, unit: UnitId) {
        self.log_unit(unit, 4, "mounting or unmounting took too long");
        let state = self.mount_state(unit);
        state.failed = true;
        match (state.phase, state.control) {
            (Phase::Mounting | Phase::Unmounting, Some(pid)) => {
                self.set_mount_phase(unit, Phase::Killing);
                self.signal(unit, Whom::Process(pid), SIGKILL, Vec::new());
            }
            _ => self.mount_settled(unit),
        }
    }

    /// Takes over the kernel's table: units for the mounts there are, and
    /// the state of those that went.
    pub(super) fn mounts_changed(&mut self, mounts: &[Mounted]) {
        let mut present = Vec::new();
        for mounted in mounts {
            let Some(name) = Name::from_path(&mounted.place, Kind::Mount) else {
                continue;
            };
            let unit = self.unit(&name);
            let entry = &mut self.units[unit];
            if entry.unit.load == Load::NotFound {
                // Mounted by somebody else, or before the manager ran.
                entry.unit = crate::config::Unit::empty(name);
                if let Body::Mount(mount) = &mut entry.unit.body {
                    mount.what = mounted.what.clone();
                    mount.kind = mounted.kind.clone();
                    mount.options = mounted.options.clone();
                }
                // The mounts below every unit's files stay to the end.
                let stays = ["/", "/nix", "/usr", "/proc", "/sys", "/dev", "/run"]
                    .iter()
                    .any(|base| {
                        mounted.place == *base
                            || *base != "/" && mounted.place.starts_with(&format!("{base}/"))
                    });
                entry.unit.default_dependencies = !stays;
                entry.unit.ignore_on_isolate = true;
                entry.unit.add_defaults(self.barriers, &|_| false);
                self.unit_changed(unit);
                self.link(unit);
            }
            present.push(unit);
        }
        for unit in 0..self.units.len() {
            let State::Mount(state) = &mut self.units[unit].state else {
                continue;
            };
            let here = present.contains(&unit);
            state.present = here;
            match state.phase {
                Phase::Dead | Phase::Failed if here => self.set_mount_phase(unit, Phase::Mounted),
                Phase::Mounted if !here => self.set_mount_phase(unit, Phase::Dead),
                _ => {}
            }
        }
    }
}
