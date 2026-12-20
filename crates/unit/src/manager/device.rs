//! Device jobs and changes reported by udev.

use std::collections::BTreeMap;

use super::{Action, Device, Manager, State, UnitId, DEVICE_POLL};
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
        let first = self.units.len();
        for (name, old) in &previous {
            if self.devices.get(name) == Some(old) {
                continue;
            }
            let unit = self.add(name);
            self.unlink_device(unit, old);
            if !self.devices.contains_key(name) {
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
            let unit = self.add(&name);
            if unit < first {
                self.link_device(unit);
            }
            if let State::Device { look_at, .. } = &mut self.units[unit].state {
                *look_at = None;
            }
            changes.push((unit, ready));
        }
        self.link_new(first);
        for (unit, ready) in changes {
            let waiting = self.units[unit].job.is_some() && self.active(unit).is_down();
            self.device_found(unit, ready);
            // A waiting job predates the dependencies supplied by udev.
            // Spontaneous arrivals already pull them in via changed().
            if waiting && ready {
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
        let next = self.clock.monotonic + DEVICE_POLL;
        if let State::Device { look_at, .. } = &mut self.units[unit].state {
            *look_at = Some(next);
        }
        if let Some(path) = self.units[unit].unit.name.path() {
            self.actions.push(Action::FindDevice { unit, path });
        }
    }

    pub(super) fn device_found(&mut self, unit: UnitId, found: bool) {
        let before = self.active(unit);
        if let State::Device { present, look_at } = &mut self.units[unit].state {
            *present = found;
            if found {
                *look_at = None;
            }
        }
        if before != self.active(unit) {
            self.changed(unit, before, true);
        }
    }
}
