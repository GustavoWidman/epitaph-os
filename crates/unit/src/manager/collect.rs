//! Which units the manager stops knowing. systemd keeps a unit that runs,
//! that has processes, a job or a client's reference, or that another it keeps
//! depends on. Here that goes for transient units, for instances and units
//! without a file, for those that were loaded only because somebody asked about
//! them, and for what these depend on. Others stay once they are loaded, with
//! what there is to say about how they ended.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::{Action, Active, Manager, State, UnitId};
use crate::config::exec::Preserve;
use crate::config::Body;
use crate::load::Files;
use crate::name::Name;

impl<F: Files> Manager<F> {
    /// The unit called `name`, to look at. If nothing else needs it, it is
    /// gone after the next event.
    pub fn ask(&mut self, name: &Name) -> UnitId {
        let before = self.actions.len();
        let unit = self.look_up(name);
        self.suspect_new(before);
        unit
    }

    /// Has the units looked at that were loaded since there were `before`
    /// actions: the one asked for and what it depends on.
    pub(super) fn suspect_new(&mut self, before: usize) {
        for action in &self.actions[before..] {
            if let Action::UnitNew(name) = action {
                self.suspects.extend(self.names.get(name));
            }
        }
    }

    /// Whether units like this one get new names for as long as the machine
    /// runs, as mounts, devices, instances and transient units do. Of others
    /// with a file of their own there are only so many.
    pub(super) fn is_passing(&self, unit: UnitId) -> bool {
        let config = &self.units[unit].unit;
        config.source.is_none() || config.transient || config.name.instance().is_some()
    }

    /// Has a unit looked at that went down or was not to run at all.
    pub(super) fn suspect(&mut self, unit: UnitId) {
        let known = self.find(self.name_of(unit)) == Some(unit);
        if known && self.active(unit).is_down() && self.is_passing(unit) {
            self.suspects.insert(unit);
        }
    }

    /// Whether nothing happens with a unit and nobody holds on to it.
    fn is_idle(&self, unit: UnitId) -> bool {
        let entry = &self.units[unit];
        let ended = match self.active(unit) {
            Active::Inactive => true,
            Active::Failed => entry.unit.collect_failed,
            _ => false,
        };
        let holds_descriptors = matches!(
            (&entry.unit.body, &entry.state),
            (Body::Service(service), State::Service(_))
                if service.fd_store_preserve == Preserve::Yes
        );
        let has_job = entry.job.is_some() || entry.nop_job.is_some();
        // The kernel's table may have another mount there than the one that
        // its command took away.
        let mounted = entry.names.iter().any(|it| self.mounts.contains_key(it));
        ended && !mounted && !entry.occupied && !has_job && !holds_descriptors
    }

    /// Whether `unit` says that it depends on `other`. Edges also come from
    /// the other side.
    fn declares(&self, unit: UnitId, other: UnitId) -> bool {
        let is_other = |name: &Name| self.find(name) == Some(other);
        let wants = (self.devices.get(self.name_of(unit))).map_or(&[][..], |device| &device.wants);
        self.config(unit).deps.values().flatten().any(is_other) || wants.iter().any(is_other)
    }

    /// Adds the units that keep one of `idle` and are idle too: two that depend
    /// on each other may have ended one after the other.
    fn with_idle_dependents(&self, mut idle: BTreeSet<UnitId>) -> BTreeSet<UnitId> {
        let mut next: Vec<UnitId> = idle.iter().copied().collect();
        while let Some(unit) = next.pop() {
            for &other in self.units[unit].edges.values().flatten() {
                let may_go = self.is_passing(other) && self.is_idle(other);
                if may_go && self.declares(other, unit) && idle.insert(other) {
                    next.push(other);
                }
            }
        }
        idle
    }

    /// Of `idle`, those that no other unit depends on. A circle of them does
    /// not keep itself.
    fn unneeded(&self, mut idle: BTreeSet<UnitId>) -> BTreeSet<UnitId> {
        let is_needed = |&unit: &UnitId| {
            let mut others = self.units[unit].edges.values().flatten();
            others.any(|&other| !idle.contains(&other) && self.declares(other, unit))
        };
        let mut needed: Vec<UnitId> = idle.iter().copied().filter(is_needed).collect();
        while let Some(unit) = needed.pop() {
            if idle.remove(&unit) {
                let others = self.units[unit].edges.values().flatten();
                needed.extend(
                    others.filter(|other| idle.contains(other) && self.declares(unit, **other)),
                );
            }
        }
        idle
    }

    pub(super) fn collect(&mut self) {
        loop {
            let mut suspects = std::mem::take(&mut self.suspects);
            suspects.retain(|&unit| self.units.get(unit).is_some());
            for &unit in &suspects {
                self.drop_streams(unit);
            }
            let (idle, mut busy): (BTreeSet<UnitId>, BTreeSet<UnitId>) =
                suspects.into_iter().partition(|&unit| self.is_idle(unit));
            // Those are looked at again until they have ended. A passing one
            // that runs becomes a suspect when it goes down.
            busy.retain(|&unit| self.active(unit).is_down() || !self.is_passing(unit));
            self.suspects = busy;
            let mut idle = self.with_idle_dependents(idle);
            for (unit, _) in self.references.keys() {
                idle.remove(unit);
            }
            let gone = self.unneeded(idle);
            if gone.is_empty() {
                return;
            }
            for &unit in &gone {
                if self.transient.remove(&unit) {
                    self.actions.push(Action::RemoveTransient(self.name(unit)));
                }
            }
            self.forget(&gone);
        }
    }

    /// One that ended keeps its state for a client's reference, but not the
    /// pipes of whoever started it.
    fn drop_streams(&mut self, unit: UnitId) {
        let is_down = self.active(unit).is_down();
        let entry = &mut self.units[unit];
        if let State::Service(service) = &mut entry.state {
            if is_down && entry.job.is_none() && entry.nop_job.is_none() {
                service.streams = Default::default();
            }
        }
    }

    /// Takes units out of the graph. Their slots stay until everything that
    /// this event asks for is done.
    pub(super) fn forget(&mut self, gone: &BTreeSet<UnitId>) {
        self.references.retain(|(unit, _), _| !gone.contains(unit));
        let mut others = BTreeSet::new();
        let mut called = Vec::new();
        for &unit in gone {
            // What only they needed goes with them.
            for name in self.units[unit].unit.deps.values().flatten() {
                self.suspects.extend(self.names.get(name));
            }
            let entry = &mut self.units[unit];
            let edges = std::mem::take(&mut entry.edges);
            let names = std::mem::take(&mut entry.names);
            others.extend(edges.into_values().flatten());
            called.extend(names.into_iter().map(|name| (name, unit)));
        }
        for &unit in gone {
            others.remove(&unit);
            self.suspects.remove(&unit);
            self.actions.push(Action::UnitRemoved(self.name(unit)));
        }
        for unit in others {
            for edges in self.units[unit].edges.values_mut() {
                edges.retain(|edge| !gone.contains(edge));
            }
            self.unit_changed(unit);
        }
        for (name, unit) in called {
            // Another may have the name by now.
            if self.names.get(&name) == Some(&unit) {
                self.names.remove(&name);
            }
        }
        self.retired.extend(gone);
        self.hush(gone);
    }

    /// Says nothing of units that came and went before anybody heard of them.
    fn hush(&mut self, gone: &BTreeSet<UnitId>) {
        let names: HashSet<Name> = gone.iter().map(|&unit| self.name(unit)).collect();
        let mut came: HashMap<Name, usize> = HashMap::new();
        for (at, action) in self.actions.iter().enumerate() {
            match action {
                Action::UnitNew(name) if names.contains(name) => {
                    came.insert(name.clone(), at);
                }
                _ => {}
            }
        }
        if came.is_empty() {
            return;
        }
        let units: HashSet<UnitId> = (gone.iter().copied())
            .filter(|&unit| came.contains_key(self.name_of(unit)))
            .collect();
        let mut at = 0;
        self.actions.retain(|action| {
            let place = at;
            at += 1;
            match action {
                Action::UnitNew(name) | Action::UnitRemoved(name) => {
                    came.get(name).is_none_or(|&came| place < came)
                }
                Action::UnitChanged(unit) => !units.contains(unit),
                _ => true,
            }
        });
    }
}
