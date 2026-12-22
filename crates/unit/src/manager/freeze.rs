//! `systemctl freeze` and `thaw`: the kernel stops running the processes of
//! a unit's group, and of the groups below it, until they are thawed.

use super::{Action, Active, Manager, Refusal, UnitId};
use crate::config::Load;
use crate::load::Files;
use crate::name::{Kind, Name};

/// What a unit was asked to do. A slice above it may hold it frozen too.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Running,
    Freezing,
    Frozen,
    Thawing,
}

#[derive(Default)]
pub(super) struct Freezer {
    state: State,
    /// Who waits for the kernel to have done it.
    waiting: Option<u64>,
}

impl<F: Files> Manager<F> {
    /// The known slices that `unit` is in, the nearest last. The root slice
    /// cannot be frozen and is left out.
    fn slices_above(&self, unit: UnitId) -> Vec<UnitId> {
        let group = self.units[unit].unit.group();
        let path = crate::defaults::group_path(&group.slice, &group.name);
        let parts = path.split('/').filter(|part| part.ends_with(".slice"));
        parts
            .filter_map(|part| self.find(&Name::parse(part)?))
            .filter(|slice| *slice != unit)
            .collect()
    }

    fn set_freezer(&mut self, unit: UnitId, state: State) {
        let old = std::mem::replace(&mut self.units[unit].freezer.state, state);
        self.freezers_held += usize::from(state != State::Running);
        self.freezers_held -= usize::from(old != State::Running);
    }

    /// `FreezerState`.
    pub fn freezer_state(&self, unit: UnitId) -> &'static str {
        // Most systems never freeze anything, and then no unit needs a look
        // at the slices above it.
        if self.freezers_held == 0 {
            return "running";
        }
        match self.units[unit].freezer.state {
            State::Freezing => "freezing",
            State::Frozen => "frozen",
            State::Thawing => "thawing",
            State::Running if self.sliced(unit) => {
                let above = self.slices_above(unit);
                let is = |state| {
                    let mut above = above.iter();
                    above.any(|slice| self.units[*slice].freezer.state == state)
                };
                if is(State::Frozen) {
                    "frozen-by-parent"
                } else if is(State::Freezing) {
                    "freezing-by-parent"
                } else {
                    "running"
                }
            }
            State::Running => "running",
        }
    }

    /// Whether the unit has processes in a group of the manager's, which a
    /// slice can hold frozen.
    fn sliced(&self, unit: UnitId) -> bool {
        matches!(
            self.name_of(unit).kind(),
            Kind::Service | Kind::Scope | Kind::Slice | Kind::Socket | Kind::Mount | Kind::Swap
        )
    }

    pub(super) fn is_frozen(&self, unit: UnitId) -> bool {
        self.freezer_state(unit) != "running"
    }

    /// `CanFreeze`. A slice can only if all that is in it can: PID 1 waits
    /// for what it runs in a socket's group, which must not be frozen.
    pub fn can_freeze(&self, unit: UnitId) -> bool {
        let name = self.name_of(unit);
        match name.kind() {
            Kind::Service => true,
            Kind::Scope => name.as_str() != "init.scope",
            Kind::Slice => {
                name.as_str() != "-.slice"
                    && self.units.ids().into_iter().all(|other| {
                        self.units[other].unit.load != Load::Loaded
                            || matches!(
                                self.name_of(other).kind(),
                                Kind::Service | Kind::Scope | Kind::Slice
                            )
                            || !self.sliced(other)
                            || !self.slices_above(other).contains(&unit)
                    })
            }
            _ => false,
        }
    }

    /// The unit and, of a slice, all that is in it.
    fn frozen_along(&self, unit: UnitId) -> Vec<UnitId> {
        let ids = self.units.ids().into_iter();
        ids.filter(|&other| {
            other == unit
                || self.name_of(unit).kind() == Kind::Slice
                    && self.sliced(other)
                    && self.slices_above(other).contains(&unit)
        })
        .collect()
    }

    /// `FreezeUnit` and `ThawUnit`. The answer follows once the kernel has
    /// done it.
    pub(super) fn freeze_unit(
        &mut self,
        client: u64,
        name: &Name,
        freeze: bool,
    ) -> Result<(), Refusal> {
        let unit = self
            .find(name)
            .ok_or_else(|| Refusal::NotLoaded(name.clone()))?;
        self.validate_load(unit, true)?;
        if !self.can_freeze(unit) {
            return Err(Refusal::CannotFreeze);
        }
        if self.units[unit].job.is_some() {
            return Err(Refusal::PendingJob);
        }
        if self.active(unit) != Active::Active {
            return Err(Refusal::Inactive);
        }
        let shown = self.freezer_state(unit);
        let under_way = match freeze {
            true => matches!(shown, "freezing" | "freezing-by-parent"),
            false => shown == "thawing",
        };
        if under_way {
            return Err(Refusal::StillFreezing);
        }
        if !freeze && matches!(shown, "frozen-by-parent" | "freezing-by-parent") {
            return Err(Refusal::FrozenByParent);
        }
        let done = match freeze {
            true => self.units[unit].freezer.state == State::Frozen,
            false => shown == "running",
        };
        if done {
            self.actions.push(Action::Reply {
                client,
                result: Ok(()),
            });
            return Ok(());
        }
        self.cancel_freezer_request(unit);
        // A slice above keeps the unit frozen, so there is nothing to wait
        // for.
        let held = self
            .slices_above(unit)
            .into_iter()
            .any(|slice| self.units[slice].freezer.state != State::Running);
        let state = match freeze {
            true => State::Freezing,
            false if held => State::Running,
            false => State::Thawing,
        };
        self.set_freezer(unit, state);
        self.units[unit].freezer.waiting = (freeze || !held).then_some(client);
        if !freeze && held {
            self.actions.push(Action::Reply {
                client,
                result: Ok(()),
            });
        }
        self.apply_freezer(unit, freeze);
        Ok(())
    }

    fn apply_freezer(&mut self, unit: UnitId, frozen: bool) {
        let group = self.group(unit);
        self.actions.push(Action::Freeze {
            unit,
            group: Box::new(group),
            frozen,
        });
        self.freezer_changed(unit);
    }

    fn cancel_freezer_request(&mut self, unit: UnitId) {
        if let Some(client) = self.units[unit].freezer.waiting.take() {
            self.actions.push(Action::Reply {
                client,
                result: Err(Refusal::FreezeCancelled),
            });
        }
    }

    /// What became of an [`Action::Freeze`].
    pub(super) fn froze(&mut self, unit: UnitId, frozen: bool, result: Result<(), String>) {
        let state = self.units[unit].freezer.state;
        let asked = match frozen {
            true => State::Freezing,
            false => State::Thawing,
        };
        if state != asked {
            return;
        }
        let state = match frozen == result.is_ok() {
            true => State::Frozen,
            false => State::Running,
        };
        self.set_freezer(unit, state);
        if let Some(client) = self.units[unit].freezer.waiting.take() {
            let result = result.map_err(Refusal::FreezeFailed);
            self.actions.push(Action::Reply { client, result });
        }
        self.freezer_changed(unit);
    }

    /// A unit that is no longer up is thawed, so that what stops it can run.
    pub(super) fn thaw_ended(&mut self, unit: UnitId) {
        let up = matches!(self.active(unit), Active::Active | Active::Reloading);
        if !up && self.units[unit].freezer.state != State::Running {
            self.thaw_unasked(unit);
        }
    }

    /// While the system goes down, nothing stays frozen: a unit can only be
    /// stopped in order, and save what it holds, once it runs.
    pub(super) fn thaw_for_shutdown(&mut self) {
        if self.freezers_held == 0 || !self.is_stopping() {
            return;
        }
        for unit in self.units.ids() {
            if self.units[unit].freezer.state != State::Running {
                self.thaw_unasked(unit);
            }
        }
    }

    /// Thaws a unit without anybody having asked for it.
    fn thaw_unasked(&mut self, unit: UnitId) {
        self.cancel_freezer_request(unit);
        self.set_freezer(unit, State::Running);
        self.apply_freezer(unit, false);
    }

    /// A frozen service cannot feed its watchdog, and what is asked of a
    /// frozen unit of the manager's own accord waits until it is thawed.
    fn freezer_changed(&mut self, unit: UnitId) {
        for member in self.frozen_along(unit) {
            self.unit_changed(member);
            self.watchdog_follows_freezer(member);
            if !self.is_frozen(member) {
                self.doubts.push_back(member);
            }
        }
    }
}
