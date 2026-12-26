//! Device jobs and changes reported by udev.

use std::collections::BTreeMap;

use super::{Action, Device, Disk, Manager, State, UnitId, Watch};
use crate::config::Dep;
use crate::load::Files;
use crate::name::{Kind, Name};

/// The names of the devices that are only in one of the two or not the same in
/// both, in order.
fn differing(one: &BTreeMap<Name, Device>, two: &BTreeMap<Name, Device>) -> Vec<Name> {
    let (mut one, mut two) = (one.iter().peekable(), two.iter().peekable());
    let mut names = Vec::new();
    while let Some(name) = (one.peek().into_iter().chain(two.peek()))
        .map(|(name, _)| *name)
        .min()
    {
        let is_next = |(at, _): &(&Name, &Device)| *at == name;
        let (left, right) = (one.next_if(is_next), two.next_if(is_next));
        if left != right {
            names.push(name.clone());
        }
    }
    names
}

impl<F: Files> Manager<F> {
    pub(super) fn update_devices(&mut self, devices: BTreeMap<Name, Device>) {
        let changed = differing(&self.devices, &devices);
        if changed.is_empty() {
            return;
        }
        let previous = std::mem::replace(&mut self.devices, devices);
        let mut changes = Vec::new();
        self.loader.refresh();
        for name in &changed {
            let Some(old) = previous.get(name) else {
                continue;
            };
            let unit = self.add(name);
            self.unlink_device(unit, old);
            if !self.devices.contains_key(name) {
                self.suspects.insert(unit);
                changes.push((unit, false));
            }
        }
        for name in changed {
            let Some(ready) = self.devices.get(&name).map(|device| device.ready) else {
                continue;
            };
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
            let name = self.name_of(unit);
            let disk = self.devices.get(name).and_then(|device| device.disk);
            if ready {
                self.kept.retain(|&kept| kept != unit);
                if let State::Device { disk: last, .. } = &mut self.units[unit].state {
                    *last = disk;
                }
            } else if self.keeps_device(unit, disk) {
                continue;
            }
            self.device_found(unit, ready);
            // Spontaneous arrivals already pull in dependencies via changed().
            if (waiting || early) && ready {
                self.pull_along(unit);
            }
        }
        // Udev may have lost the name long before the disk goes.
        for &unit in &self.kept {
            if let State::Device {
                disk: Some(disk), ..
            } = self.units[unit].state
            {
                self.actions.push(Action::FindDisk { unit, disk });
            }
        }
    }

    /// Whether a device that udev has no name for, or that it calls not ready,
    /// stays up as long as its disk is there. The kernel goes on with a
    /// filesystem or a swap area whatever udev says, and so do the units that
    /// need the device.
    fn keeps_device(&mut self, unit: UnitId, disk: Option<Disk>) -> bool {
        let State::Device {
            present: true,
            disk: last,
            ..
        } = &mut self.units[unit].state
        else {
            return false;
        };
        let Some(disk) = last.or(disk) else {
            return false;
        };
        *last = Some(disk);
        if !self.is_in_use(disk) {
            self.kept.retain(|&kept| kept != unit);
            return false;
        }
        if !self.kept.contains(&unit) {
            self.kept.push(unit);
        }
        true
    }

    /// Whether the kernel has a filesystem of the disk mounted, or swaps to it.
    fn is_in_use(&self, disk: Disk) -> bool {
        let is_disk = |path: &str| {
            let unit = Name::from_path(path, Kind::Device).and_then(|name| self.find(&name));
            unit.is_some_and(|unit| {
                matches!(self.units[unit].state, State::Device { disk: Some(it), .. } if it == disk)
            })
        };
        let is_mounted = self.sources.keys().any(|(number, what)| {
            *number == disk.number || number.0 == 0 && what.starts_with("/dev/") && is_disk(what)
        });
        is_mounted || self.swap_areas().any(is_disk)
    }

    /// The answer to whether the kernel still has the disk of a device.
    pub(super) fn disk_found(&mut self, unit: UnitId, present: bool) {
        if !present && self.kept.contains(&unit) {
            self.kept.retain(|&kept| kept != unit);
            self.device_found(unit, false);
        }
    }

    /// The kernel's tables changed: takes down the devices that were up for
    /// what is gone from them.
    pub(super) fn drop_unused_devices(&mut self) {
        for unit in std::mem::take(&mut self.kept) {
            match self.units[unit].state {
                State::Device {
                    present: true,
                    disk: Some(disk),
                    ..
                } if self.is_in_use(disk) => self.kept.push(unit),
                _ => self.device_found(unit, false),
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

    /// Whether only udev can say that a device is there. It holds back a disk
    /// of the device mapper until its table is in place and, if it is
    /// encrypted, until something is on it. The node comes before the record
    /// that says so. Where udev has recorded nothing, the node has to do.
    fn is_udevs(&self, unit: UnitId) -> bool {
        const MAPPED: [&str; 3] = ["/dev/mapper/", "/dev/dm-", "/dev/disk/by-id/dm-"];
        let path = self.name_of(unit).path();
        let is_mapped = path.is_some_and(|path| MAPPED.iter().any(|at| path.starts_with(at)));
        is_mapped && !self.devices.is_empty()
    }

    /// The node of a device that a job waits for appeared.
    pub(super) fn device_appeared(&mut self, unit: UnitId) {
        if !self.is_udevs(unit) {
            self.device_found(unit, true);
        }
    }

    pub(super) fn device_node(&mut self, unit: UnitId, present: bool) {
        if self.devices.contains_key(self.name_of(unit)) || self.is_udevs(unit) {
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
