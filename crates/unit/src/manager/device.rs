//! Device jobs and changes reported by udev.

use std::collections::BTreeMap;

use super::{Action, Device, Manager, State, UnitId, Watch};
use crate::config::Dep;
use crate::load::Files;
use crate::name::Name;

impl<F: Files> Manager<F> {
    pub(super) fn update_devices(&mut self, devices: BTreeMap<Name, Device>) {
        if devices == self.devices {
            return;
        }
        let previous = std::mem::replace(&mut self.devices, devices);
        let mut changes = Vec::new();
        self.loader.refresh();
        for (name, old) in &previous {
            if self.devices.get(name) == Some(old) {
                continue;
            }
            let unit = self.add(name);
            self.unlink_device(unit, old);
            if !self.devices.contains_key(name) {
                self.suspects.insert(unit);
                changes.push((unit, false));
            }
        }
        let changed: Vec<_> = self
            .devices
            .iter()
            .filter(|(name, device)| previous.get(name) != Some(device))
            .map(|(name, device)| (name.clone(), device.ready))
            .collect();
        for (name, ready) in changed {
            let new = self.fresh.len();
            let unit = self.add(&name);
            if self.fresh.len() == new {
                self.link_device(unit);
            }
            self.unwatch_device(unit);
            changes.push((unit, ready));
        }
        self.link_new();
        for (unit, ready) in changes {
            let waiting = self.units[unit].job.is_some() && self.active(unit).is_down();
            // A device can already be up through its node when udev
            // supplies SYSTEMD_WANTS for the first time.
            let early = self.active(unit).is_up() && !previous.contains_key(self.name_of(unit));
            self.device_found(unit, ready);
            // Spontaneous arrivals already pull in dependencies via changed().
            if (waiting || early) && ready {
                self.pull_along(unit);
            }
        }
    }

    // A drop-in can supply the same edge independently, even under an alias.
    fn unlink_device(&mut self, unit: UnitId, old: &Device) {
        for want in &old.wants {
            let Some(other) = self.find(want) else {
                continue;
            };
            self.suspect(other);
            let pair = [
                (unit, Dep::Wants, other),
                (other, Dep::Wants.inverse(), unit),
            ];
            if pair.iter().any(|&(from, dep, to)| {
                self.units[from]
                    .unit
                    .deps(dep)
                    .iter()
                    .any(|n| self.find(n) == Some(to))
            }) {
                continue;
            }
            for (from, dep, to) in pair {
                if let Some(edges) = self.units[from].edges.get_mut(&dep) {
                    edges.retain(|&id| id != to);
                    self.unit_changed(from);
                }
            }
        }
    }

    pub(super) fn link_device(&mut self, unit: UnitId) {
        if let Some(device) = self.devices.get(self.name_of(unit)) {
            for want in device.wants.clone() {
                let other = self.add(&want);
                self.add_edge(unit, Dep::Wants, other);
            }
        }
    }

    pub(super) fn find_device(&mut self, unit: UnitId) {
        // A node may exist long before udev sets SYSTEMD_READY.
        if self.devices.contains_key(self.name_of(unit)) {
            return;
        }
        if let Some(path) = self.units[unit].unit.name.path() {
            self.actions.push(Action::FindDevice { unit, path });
        }
    }

    pub(super) fn device_node(&mut self, unit: UnitId, present: bool) {
        if self.devices.contains_key(self.name_of(unit)) {
            return;
        }
        self.device_found(unit, present);
        // Paths arms inotify before checking again, closing the race with
        // creation between the first lookup and the watch.
        if present || self.units[unit].job.is_none() {
            return;
        }
        if let Some(path) = self.name_of(unit).path() {
            if let State::Device { watching, .. } = &mut self.units[unit].state {
                *watching = true;
            }
            self.actions.push(Action::WatchPaths {
                unit,
                paths: vec![(Watch::Exists, path)],
            });
        }
    }

    pub(super) fn unwatch_device(&mut self, unit: UnitId) {
        if let State::Device { watching, .. } = &mut self.units[unit].state {
            if std::mem::take(watching) {
                self.actions.push(Action::UnwatchPaths { unit });
            }
        }
    }

    pub(super) fn device_found(&mut self, unit: UnitId, found: bool) {
        let before = self.active(unit);
        if let State::Device { present, .. } = &mut self.units[unit].state {
            *present = found;
        }
        if before != self.active(unit) {
            self.changed(unit, before, true);
        }
    }
}
