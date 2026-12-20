//! Device units from the records udev publishes after applying its rules.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use unit::manager::{Device, Event};
use unit::name::{Kind, Name};
use unit::value::boolean;
use unit::words;

pub const DATA: &str = "/run/udev/data";

/// The database key identifies a device independently of its current name.
fn syspath(key: &str) -> Option<PathBuf> {
    let path = if let Some(number) = key.strip_prefix('b') {
        format!("/sys/dev/block/{number}")
    } else if let Some(number) = key.strip_prefix('c') {
        format!("/sys/dev/char/{number}")
    } else if let Some(index) = key.strip_prefix('n') {
        let card = fs::read_dir("/sys/class/net")
            .ok()?
            .flatten()
            .find(|card| {
                fs::read_to_string(card.path().join("ifindex")).is_ok_and(|s| s.trim() == index)
            })?;
        return card.path().canonicalize().ok();
    } else {
        let (bus, name) = key.strip_prefix('+')?.split_once(':')?;
        [
            format!("/sys/bus/{bus}/devices/{name}"),
            format!("/sys/class/{bus}/{name}"),
            format!("/sys/subsystem/{bus}/devices/{name}"),
            format!("/sys/{bus}/{name}"),
        ]
        .into_iter()
        .find(|path| std::path::Path::new(path).exists())?
    };
    fs::canonicalize(path).ok()
}

fn record(devices: &mut BTreeMap<Name, Device>, key: &str, data: &str) {
    // G tags persist across events. Newer databases distinguish the Q tags
    // set by the current event, even when the last one has been dropped.
    let current = data
        .lines()
        .any(|line| line.starts_with("Q:") || line == "V:1");
    let tag = if current { "Q:systemd" } else { "G:systemd" };
    if !data.lines().any(|line| line == tag) {
        return;
    }
    let Some(path) = syspath(key) else { return };
    let Some(primary) = path.to_str().and_then(|s| Name::from_path(s, Kind::Device)) else {
        return;
    };
    let property = |prefix: &str| {
        data.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap_or("")
    };
    let ready = boolean(property("E:SYSTEMD_READY=")) != Some(false);
    let mut alias = |s: &str| {
        if let Some(name) = Name::from_path(s, Kind::Device) {
            devices
                .entry(name)
                .or_insert(Device {
                    ready,
                    wants: Vec::new(),
                })
                .ready |= ready;
        }
    };
    if let Ok(uevent) = fs::read_to_string(path.join("uevent")) {
        if let Some(node) = uevent
            .lines()
            .find_map(|line| line.strip_prefix("DEVNAME="))
        {
            alias(&format!("/dev/{node}"));
        }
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
    devices.insert(primary, Device { ready, wants });
}

/// Rescan after a batch of renames and removals. That also catches an alias
/// disappearing on a change event with the device still present.
pub fn snapshot() -> Event {
    let mut devices = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(DATA) {
        for file in entries.flatten() {
            let key = file.file_name();
            let Some(key) = key.to_str().filter(|key| !key.starts_with('.')) else {
                continue;
            };
            if let Ok(data) = fs::read_to_string(file.path()) {
                record(&mut devices, key, &data);
            }
        }
    }
    Event::Udev(devices)
}
