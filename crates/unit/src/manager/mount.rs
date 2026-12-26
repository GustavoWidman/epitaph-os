//! Mounts and swap areas share a control process, a timeout and a table
//! maintained by the kernel that also records changes made by others.

use std::collections::{hash_map::Entry, BTreeSet, HashMap};
use std::hash::Hash;
use std::rc::Rc;

use super::service::Outcome;
use super::{
    Active, JobResult, Manager, Pid, Role, SpawnWith, State, SwapArea, Task, UnitId, Whom,
};
use crate::config::exec::{Exec, Stream};
use crate::config::service::DEFAULT_TIMEOUT;
use crate::config::{Body, Load};
use crate::load::Files;
use crate::mount_table::{Changes, Mounted};
use crate::name::{Kind, Name};
use crate::value::{Exit, Usec, INFINITY, SIGKILL};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Dead,
    Mounting,
    Mounted,
    Remounting,
    /// The process that remounts is being killed.
    RemountKilling,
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
    pub outcome: Outcome,
    /// Priority reported by the kernel while a swap area is active.
    pub priority: Option<i32>,
    /// The kernel's path of a swap area while it is active.
    area: Option<String>,
    pub control: Option<Pid>,
    /// Whether a process ran since the unit's group was given back.
    ran: bool,
    pub deadline: Option<Usec>,
}

/// Counts one less of `key`.
fn take_one<K: Eq + Hash>(counts: &mut HashMap<K, u32>, key: K) {
    if let Entry::Occupied(mut count) = counts.entry(key) {
        *count.get_mut() -= 1;
        if *count.get() == 0 {
            count.remove();
        }
    }
}

impl MountState {
    pub fn active(&self) -> Active {
        match self.phase {
            Phase::Dead => Active::Inactive,
            Phase::Mounting => Active::Activating,
            Phase::Mounted => Active::Active,
            Phase::Remounting | Phase::RemountKilling => Active::Reloading,
            Phase::Unmounting | Phase::Killing => Active::Deactivating,
            Phase::Failed => Active::Failed,
        }
    }

    pub fn sub_state(&self, kind: Kind) -> &'static str {
        match self.phase {
            Phase::Dead => "dead",
            Phase::Mounting if kind == Kind::Swap => "activating",
            Phase::Mounted if kind == Kind::Swap => "active",
            Phase::Unmounting if kind == Kind::Swap => "deactivating",
            Phase::Killing if kind == Kind::Swap => "deactivating-sigkill",
            Phase::Mounting => "mounting",
            Phase::Mounted => "mounted",
            Phase::Remounting => "remounting",
            Phase::RemountKilling => "remounting-sigkill",
            Phase::Unmounting => "unmounting",
            Phase::Killing => "unmounting-sigkill",
            Phase::Failed => "failed",
        }
    }

    pub fn reset_failed(&mut self) {
        if self.phase == Phase::Failed {
            self.phase = Phase::Dead;
        }
        self.outcome = Outcome::Success;
    }
}

impl<F: Files> Manager<F> {
    fn mount_state(&mut self, unit: UnitId) -> &mut MountState {
        match &mut self.units[unit].state {
            State::Mount(state) => state,
            _ => unreachable!("not a mount"),
        }
    }

    fn set_mount_phase(&mut self, unit: UnitId, phase: Phase) {
        self.end_mount_phase(unit, phase, true);
    }

    /// `reloaded` says whether a remount that ended went well.
    fn end_mount_phase(&mut self, unit: UnitId, phase: Phase, reloaded: bool) {
        let before = self.active(unit);
        let timeout = match &self.units[unit].unit.body {
            Body::Mount(mount) => mount.timeout,
            Body::Swap(swap) => swap.timeout,
            _ => unreachable!(),
        }
        .unwrap_or(DEFAULT_TIMEOUT);
        let timed = !matches!(phase, Phase::Dead | Phase::Mounted | Phase::Failed);
        let now = self.clock.monotonic;
        let state = self.mount_state(unit);
        state.phase = phase;
        state.deadline = (timed && timeout != INFINITY).then(|| now.saturating_add(timeout));
        // The group of a mount may hold the program that serves its files.
        let is_over = matches!(phase, Phase::Dead | Phase::Failed);
        if is_over && std::mem::take(&mut state.ran) {
            self.release_group(unit, Vec::new());
        }
        self.changed(unit, before, reloaded);
    }

    pub(super) fn mount_start(&mut self, unit: UnitId) {
        let task = match &self.units[unit].unit.body {
            Body::Mount(mount) => Task::Mount {
                what: mount.what.clone(),
                place: mount.place.clone(),
                kind: mount.kind.clone(),
                options: mount.options.clone(),
                directory_mode: mount.directory_mode.unwrap_or(0o755),
                remount: false,
            },
            Body::Swap(swap) => Task::Swapon {
                what: swap.what.clone(),
                flags: swap.flags(),
            },
            _ => unreachable!(),
        };
        self.mount_state(unit).outcome = Outcome::Success;
        self.set_mount_phase(unit, Phase::Mounting);
        self.run_mount(unit, task);
    }

    /// Mounts it again with the options its file has by now.
    pub(super) fn mount_reload(&mut self, unit: UnitId) -> Result<(), JobResult> {
        match self.mount_state(unit).phase {
            Phase::Mounted => {}
            Phase::Remounting | Phase::RemountKilling => return Err(JobResult::Again),
            _ => return Err(JobResult::Invalid),
        }
        let Body::Mount(mount) = &self.units[unit].unit.body else {
            return Err(JobResult::Skipped);
        };
        let task = Task::Mount {
            what: mount.what.clone(),
            place: mount.place.clone(),
            kind: mount.kind.clone(),
            options: mount.options.clone(),
            directory_mode: mount.directory_mode.unwrap_or(0o755),
            remount: true,
        };
        self.set_mount_phase(unit, Phase::Remounting);
        self.run_mount(unit, task);
        Ok(())
    }

    pub(super) fn mount_limited(&mut self, unit: UnitId) {
        self.mount_state(unit).outcome = Outcome::StartLimit;
        self.set_mount_phase(unit, Phase::Failed);
    }

    pub(super) fn mount_stop(&mut self, unit: UnitId) {
        if self.active(unit) == Active::Deactivating {
            return;
        }
        if self.mount_state(unit).control.is_some() {
            // It is still being mounted.
            self.set_mount_phase(unit, Phase::Killing);
            self.signal(unit, Whom::All, SIGKILL, Vec::new());
            return;
        }
        let task = match &self.units[unit].unit.body {
            Body::Mount(mount) => Task::Unmount {
                place: mount.place.clone(),
            },
            Body::Swap(swap) => Task::Swapoff {
                what: match &self.units[unit].state {
                    State::Mount(state) => (state.area.clone())
                        .filter(|area| area.starts_with("/dev/"))
                        .unwrap_or_else(|| swap.what.clone()),
                    _ => unreachable!(),
                },
            },
            _ => unreachable!(),
        };
        self.mount_state(unit).outcome = Outcome::Success;
        self.set_mount_phase(unit, Phase::Unmounting);
        self.run_mount(unit, task);
    }

    fn run_mount(&mut self, unit: UnitId, task: Task) {
        self.mount_state(unit).ran = true;
        // What the `mount` program says, or one that it starts.
        let exec = Rc::new(Exec {
            stdout: Stream::Journal,
            ..Exec::default()
        });
        self.spawn(unit, Role::Control, task, exec, SpawnWith::default());
    }

    pub(super) fn mount_spawned(&mut self, unit: UnitId, pid: Option<Pid>) {
        let state = self.mount_state(unit);
        state.control = pid;
        if pid.is_none() {
            if state.phase == Phase::Remounting {
                self.remounted(unit, false);
                return;
            }
            state.outcome = Outcome::Resources;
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
        let phase = state.phase;
        let (process, up, down) = match self.name_of(unit).kind() {
            Kind::Swap => ("Swap process", "ExecActivate", "ExecDeactivate"),
            _ => ("Mount process", "ExecMount", "ExecUnmount"),
        };
        let state = self.mount_state(unit);
        match phase {
            phase @ (Phase::Remounting | Phase::RemountKilling) => {
                self.log_exit(unit, process, "ExecRemount", exit, good);
                self.remounted(unit, good && phase == Phase::Remounting);
                return;
            }
            // The kernel's table may take its time to show up here.
            Phase::Mounting if good => state.present = true,
            Phase::Unmounting if good => state.present = false,
            _ => {}
        }
        // It may have changed again before the next look at the table, which
        // then shows no difference.
        self.unsure_mounts.push(unit);
        let state = self.mount_state(unit);
        // Somebody else may have unmounted it first.
        let gone = state.phase == Phase::Unmounting && !state.present;
        if !good && !gone && state.phase != Phase::Killing {
            state.outcome = match exit {
                Exit::Status(_) => Outcome::ExitCode,
                Exit::Signal { core: true, .. } => Outcome::CoreDump,
                Exit::Signal { .. } => Outcome::Signal,
            };
        }
        if state.phase != Phase::Killing {
            let command = match state.phase {
                Phase::Unmounting => down,
                _ => up,
            };
            self.log_exit(unit, process, command, exit, good || gone);
        }
        self.mount_settled(unit);
    }

    /// A remount ended, whatever became of the mount meanwhile.
    fn remounted(&mut self, unit: UnitId, good: bool) {
        let phase = match self.mount_state(unit).present {
            true => Phase::Mounted,
            false => Phase::Dead,
        };
        self.end_mount_phase(unit, phase, good);
    }

    /// Takes the state that the kernel's table gives it.
    fn mount_settled(&mut self, unit: UnitId) {
        self.mount_state(unit).control = None;
        let state = self.mount_state(unit);
        let phase = match (state.present, state.outcome != Outcome::Success) {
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
        let swap = self.name_of(unit).kind() == Kind::Swap;
        let text = match self.mount_state(unit).phase {
            Phase::Mounting if swap => "Activation timed out. Stopping.",
            Phase::Unmounting if swap => "Deactivation timed out. Stopping.",
            Phase::Mounting => "Mounting timed out. Terminating.",
            Phase::Unmounting => "Unmounting timed out. Terminating.",
            Phase::Remounting => "Remounting timed out. Terminating remount process.",
            _ => "Mount process still around after SIGKILL. Ignoring.",
        };
        self.log_unit(unit, 4, text);
        let state = self.mount_state(unit);
        match (state.phase, state.control) {
            (Phase::Remounting, Some(pid)) => {
                self.set_mount_phase(unit, Phase::RemountKilling);
                self.signal(unit, Whom::Process(pid), SIGKILL, Vec::new());
                return;
            }
            (Phase::Remounting | Phase::RemountKilling, _) => {
                state.control = None;
                self.remounted(unit, false);
                return;
            }
            _ => state.outcome = Outcome::Timeout,
        }
        match (state.phase, state.control) {
            (Phase::Mounting | Phase::Unmounting, Some(_)) => {
                self.set_mount_phase(unit, Phase::Killing);
                self.signal(unit, Whom::All, SIGKILL, Vec::new());
            }
            _ => self.mount_settled(unit),
        }
    }

    /// Takes over what changed in the kernel's table: units for the mounts
    /// that came, and the state of those that came or went. Several mounts at
    /// one place are one unit, which is made for the first and there until
    /// the last goes. Their order in the table means nothing to it.
    pub(super) fn mounts_changed(&mut self, changes: Changes) {
        let mut changed: BTreeSet<UnitId> = self.unsure_mounts.drain(..).collect();
        if changes.whole {
            self.mounts.clear();
            self.sources.clear();
            changed.extend(self.units.ids());
        }
        for mounted in &changes.came {
            let Some(name) = Name::from_path(&mounted.place, Kind::Mount) else {
                continue;
            };
            changed.insert(self.mount_found(&name, mounted));
            *self.mounts.entry(name).or_default() += 1;
        }
        for mounted in &changes.gone {
            let Some(name) = Name::from_path(&mounted.place, Kind::Mount) else {
                continue;
            };
            changed.extend(self.find(&name));
            take_one(&mut self.mounts, name);
        }
        for mounted in changes.came {
            let source = (mounted.number, mounted.what);
            *self.sources.entry(source).or_default() += 1;
        }
        for mounted in changes.gone {
            take_one(&mut self.sources, (mounted.number, mounted.what));
        }
        for unit in changed {
            let is_mount = |entry: &super::Entry| entry.unit.name.kind() == Kind::Mount;
            if self.units.get(unit).is_some_and(is_mount) {
                let mut names = self.units[unit].names.iter();
                let here = names.any(|name| self.mounts.contains_key(name));
                self.table_says(unit, here);
            }
        }
        self.drop_unused_devices();
    }

    /// The unit of a mount in the table.
    fn mount_found(&mut self, name: &Name, mounted: &Mounted) -> UnitId {
        let unit = self.unit(name);
        let entry = &mut self.units[unit];
        if entry.unit.load != Load::NotFound {
            return unit;
        }
        // Mounted by somebody else, or before the manager ran.
        entry.unit = self.loader.empty(name.clone());
        entry.unit.source_path = Some("/proc/self/mountinfo".to_string());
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
        self.link_existing(unit);
        unit
    }

    pub(super) fn swaps_changed(&mut self, areas: Vec<SwapArea>) {
        let mut present = BTreeSet::new();
        for SwapArea {
            area,
            path: what,
            priority,
        } in areas
        {
            // The link that a unit names can go while the area is in use.
            let holder = self.units.ids().into_iter().find(|unit| {
                matches!(&self.units[*unit].state, State::Mount(state)
                    if state.area.as_ref() == Some(&area))
            });
            if let Some(unit) = holder.filter(|_| what == area) {
                self.mount_state(unit).priority = Some(priority);
                present.insert(unit);
                continue;
            }
            let Some(name) = Name::from_path(&what, Kind::Swap) else {
                continue;
            };
            let unit = self.unit(&name);
            if self.units[unit].unit.load == Load::NotFound {
                let mut config = self.loader.empty(name);
                if let Body::Swap(swap) = &mut config.body {
                    swap.what = what.clone();
                }
                config.add_defaults(self.barriers, &|name| {
                    self.loader.exists(name) || self.is_mounted(name)
                });
                self.units[unit].unit = config;
                self.unit_changed(unit);
                self.link_existing(unit);
            }
            // An externally activated device may precede its udev record.
            if what.starts_with("/dev/") {
                if let Some(device) = Name::from_path(&what, Kind::Device) {
                    if !self.devices.contains_key(&device) {
                        let id = self.unit(&device);
                        self.device_found(id, true);
                    }
                }
            }
            let state = self.mount_state(unit);
            state.priority = Some(priority);
            state.area = Some(area);
            present.insert(unit);
        }
        for unit in self.units.ids() {
            if self.units[unit].unit.name.kind() == Kind::Swap {
                self.table_says(unit, present.contains(&unit));
            }
        }
        self.drop_unused_devices();
    }

    /// The kernel's paths of the swap areas in use.
    pub(super) fn swap_areas(&self) -> impl Iterator<Item = &str> {
        self.units
            .ids()
            .into_iter()
            .filter_map(|unit| match &self.units[unit].state {
                State::Mount(state) => state.area.as_deref(),
                _ => None,
            })
    }

    /// The kernel's table was looked at, and has the mount or swap area if it
    /// is `here`.
    fn table_says(&mut self, unit: UnitId, here: bool) {
        let State::Mount(state) = &mut self.units[unit].state else {
            return;
        };
        state.present = here;
        if !here {
            state.priority = None;
            state.area = None;
        }
        match state.phase {
            Phase::Dead | Phase::Failed if here => {
                state.outcome = Outcome::Success;
                self.set_mount_phase(unit, Phase::Mounted);
            }
            Phase::Mounted if !here => {
                // An earlier try to unmount it does not matter now.
                state.outcome = Outcome::Success;
                self.set_mount_phase(unit, Phase::Dead);
            }
            _ => {}
        }
    }
}
