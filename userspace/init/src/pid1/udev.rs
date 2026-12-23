//! Device units from the records udev publishes after applying its rules.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use unit::manager::Event;
use unit::udev::Records;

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
        .find(|path| Path::new(path).exists())?
    };
    fs::canonicalize(path).ok()
}

#[derive(Default)]
pub struct Database {
    records: Records,
}

impl Database {
    pub fn changed(&mut self, paths: &mut super::Paths) -> Option<Event> {
        let mut keys = Some(BTreeSet::new());
        paths
            .read_with(|name| match name {
                None => keys = None,
                Some(name) => {
                    if let Some(keys) = &mut keys {
                        keys.insert(name.to_string());
                    }
                }
            })
            .then(|| self.read(keys))
            .flatten()
    }

    /// Reads these records, or all. Gives no event if the devices are the same
    /// as before, which is so for most records: only a few are for systemd.
    pub fn read(&mut self, keys: Option<BTreeSet<String>>) -> Option<Event> {
        let mut changed = false;
        // Enumerate at startup, when the directory appears, or after overflow.
        let keys = keys.unwrap_or_else(|| {
            let keys = fs::read_dir(DATA)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|entry| entry.file_name().into_string().ok())
                .collect();
            changed = self.records.retain(&keys);
            keys
        });
        for key in keys {
            if key.starts_with('.') {
                continue;
            }
            let data = fs::read_to_string(PathBuf::from(DATA).join(&key)).ok();
            let path = || syspath(&key);
            let uevent = |device: &Path| fs::read_to_string(device.join("uevent")).ok();
            changed |= self
                .records
                .read(key.clone(), data.as_deref(), path, uevent);
        }
        changed.then(|| Event::Udev(self.records.devices()))
    }
}
