//! The devices that udev's database describes, one record for each.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::manager::{Device, Disk};
use crate::name::{Kind, Name};
use crate::value::boolean;
use crate::words;

/// Where the link at `link` leads, whose text is `text`, if that is a device.
/// The kernel makes the text of a link in `/sys/class`, `/sys/bus` or
/// `/sys/dev` from the directories that the device is in, and the link itself
/// is in directories too. So there is no other link on the way, and taking
/// `..` by name gives what resolving each part would.
pub fn target(link: &str, text: &str) -> Option<PathBuf> {
    let mut parts: Vec<&str> = link.strip_prefix('/')?.split('/').collect();
    parts.pop();
    for part in text.split('/') {
        match part {
            // An absolute path is no text of the kernel's.
            "" | "." => return None,
            ".." => drop(parts.pop()?),
            _ => parts.push(part),
        }
    }
    let is_device = parts.len() > 2 && parts.starts_with(&["sys", "devices"]);
    is_device.then(|| format!("/{}", parts.join("/")).into())
}

/// The names that a record gives its device: the directory in `/sys`, which
/// `path` finds, the node, the links and the aliases. None without the tag of
/// systemd. `file` reads a file in `/sys`.
fn names(
    data: &str,
    path: impl FnOnce() -> Option<PathBuf>,
    file: impl Fn(&Path) -> Option<String>,
) -> BTreeMap<Name, Device> {
    let mut devices = BTreeMap::new();
    // G tags persist across events. Newer databases distinguish the Q tags
    // set by the current event, even when the last one has been dropped.
    let current = data
        .lines()
        .any(|line| line.starts_with("Q:") || line == "V:1");
    let tag = if current { "Q:systemd" } else { "G:systemd" };
    if !data.lines().any(|line| line == tag) {
        return devices;
    }
    let Some(path) = path() else { return devices };
    let Some(primary) = path.to_str().and_then(|s| Name::from_path(s, Kind::Device)) else {
        return devices;
    };
    let property = |prefix: &str| {
        data.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap_or("")
    };
    let ready = boolean(property("E:SYSTEMD_READY=")) != Some(false);
    let uevent = file(&path.join("uevent")).unwrap_or_default();
    let disk = disk(&path, &uevent, &file);
    let mut alias = |s: &str| {
        if let Some(name) = Name::from_path(s, Kind::Device) {
            devices
                .entry(name)
                .or_insert(Device {
                    ready,
                    wants: Vec::new(),
                    disk,
                })
                .ready |= ready;
        }
    };
    if let Some(node) = field(&uevent, "DEVNAME=") {
        alias(&format!("/dev/{node}"));
    }
    for link in data.lines().filter_map(|line| line.strip_prefix("S:")) {
        alias(&format!("/dev/{link}"));
    }
    for path in words::split(property("E:SYSTEMD_ALIAS=")).unwrap_or_default() {
        alias(&path);
    }
    let mut wants = Vec::new();
    if ready {
        // Remove quotes but retain the escape sequences in unit names.
        let value = property("E:SYSTEMD_WANTS=").replace('\\', "\\\\");
        for word in words::split(&value).unwrap_or_default() {
            let Some(unit) = Name::parse(&word).or_else(|| Name::parse(&format!("{word}.service")))
            else {
                continue;
            };
            if unit.is_template() {
                wants.extend(unit.with_instance(primary.stem()));
            } else {
                wants.push(unit);
            }
        }
    }
    devices.insert(primary, Device { ready, wants, disk });
    devices
}

fn field<'a>(uevent: &'a str, name: &str) -> Option<&'a str> {
    uevent.lines().find_map(|line| line.strip_prefix(name))
}

/// What the device in the directory `path` is, if it is a disk or a partition,
/// which is in the directory of its disk.
fn disk(path: &Path, uevent: &str, file: impl Fn(&Path) -> Option<String>) -> Option<Disk> {
    let whole = match field(uevent, "DEVTYPE=")? {
        "disk" => path,
        "partition" => path.parent()?,
        _ => return None,
    };
    let number = |name| field(uevent, name)?.parse().ok();
    Some(Disk {
        number: (number("MAJOR=")?, number("MINOR=")?),
        sequence: file(&whole.join("diskseq"))?.trim().parse().ok()?,
    })
}

/// Keep the names of each tagged record together. Replacing one record
/// drops its old aliases without dropping another device's claim on a link.
#[derive(Default)]
pub struct Records {
    records: BTreeMap<String, BTreeMap<Name, Device>>,
}

impl Records {
    /// Takes what the record `key` says, or that there is none. Returns whether
    /// that changes any name, or what is known of it.
    pub fn read(
        &mut self,
        key: String,
        data: Option<&str>,
        path: impl FnOnce() -> Option<PathBuf>,
        file: impl Fn(&Path) -> Option<String>,
    ) -> bool {
        let devices = data.map_or_else(BTreeMap::new, |data| names(data, path, file));
        if self
            .records
            .get(&key)
            .map_or(devices.is_empty(), |last| *last == devices)
        {
            return false;
        }
        if devices.is_empty() {
            self.records.remove(&key);
        } else {
            self.records.insert(key, devices);
        }
        true
    }

    /// Forgets all records but these. Returns whether there were others.
    pub fn retain(&mut self, keys: &BTreeSet<String>) -> bool {
        let before = self.records.len();
        self.records.retain(|key, _| keys.contains(key));
        self.records.len() < before
    }

    /// All names, each with what the records together say of it.
    pub fn devices(&self) -> BTreeMap<Name, Device> {
        let mut devices = BTreeMap::<Name, Device>::new();
        for (name, device) in self.records.values().flatten() {
            devices
                .entry(name.clone())
                .and_modify(|other| {
                    other.ready |= device.ready;
                    other.wants.extend(device.wants.iter().cloned());
                })
                .or_insert_with(|| device.clone());
        }
        devices
    }
}
