//! Back to what the vendor of the system made of a unit.

use abi::Errno;

use super::{gather, Disk, Done, Installer, Outcome, Stat, GENERATED, PERSISTENT, RUNTIME};
use crate::load::{PERSISTENT_CONTROL, RUNTIME_CONTROL, TRANSIENT};
use crate::name::Name;

impl<D: Disk> Installer<'_, D> {
    /// Removes the drop-ins that people and programs added to the units, the
    /// files that take the place of one of the vendor, and links to either.
    pub fn revert(&mut self, names: &[String]) -> Outcome {
        let mut doomed: Vec<String> = Vec::new();
        for name in names {
            Name::parse(name).ok_or(Errno::EINVAL)?;
            let mut has_vendor = false;
            for dir in self.search {
                let path = format!("{dir}/{name}");
                if let Some(Stat::File | Stat::Empty) = self.look(&path)? {
                    has_vendor |= path.starts_with("/usr/") || GENERATED.contains(&dir.as_str());
                }
                let drop_ins = format!("{path}.d");
                let ours = [
                    PERSISTENT,
                    RUNTIME,
                    PERSISTENT_CONTROL,
                    RUNTIME_CONTROL,
                    TRANSIENT,
                ];
                if self.look(&drop_ins)? == Some(Stat::Directory) && ours.contains(&dir.as_str()) {
                    doomed.push(drop_ins);
                }
            }
            for dir in [PERSISTENT, RUNTIME].into_iter().filter(|_| has_vendor) {
                let path = format!("{dir}/{name}");
                if let Some(Stat::File | Stat::Empty | Stat::Link) = self.look(&path)? {
                    doomed.push(path);
                }
            }
        }
        let mut outcome = Ok(false);
        let mut marked = Vec::new();
        for path in doomed {
            if marked.contains(&path) {
                continue;
            }
            let entries = self.disk.list(&path).unwrap_or_default();
            if let Err(error) = self.remove_tree(&path) {
                gather(&mut outcome, Err(error));
                continue;
            }
            for (name, stat) in entries {
                if stat != Stat::Directory {
                    self.did(Done::Unlink, format!("{path}/{name}"), None);
                }
            }
            self.did(Done::Unlink, path.as_str(), None);
            marked.push(path);
        }
        for config in [RUNTIME, PERSISTENT] {
            let removed = self.remove_links(&mut marked, config, false);
            gather(&mut outcome, removed.map(|()| false));
        }
        outcome
    }

    /// What is at a path, if anything.
    fn look(&mut self, path: &str) -> Result<Option<Stat>, Errno> {
        match self.disk.stat(path) {
            Ok(stat) => Ok(Some(stat)),
            Err(Errno::ENOENT) => Ok(None),
            Err(error) => Err(self.failed(error, path, None)),
        }
    }

    fn remove_tree(&self, path: &str) -> Result<(), Errno> {
        let gone = |removed| match removed {
            Err(Errno::ENOENT) => Ok(()),
            removed => removed,
        };
        match self.disk.stat(path) {
            Err(Errno::ENOENT) => return Ok(()),
            Ok(Stat::Directory) => {}
            _ => return gone(self.disk.remove(path)),
        }
        for (name, _) in self.disk.list(path)? {
            self.remove_tree(&format!("{path}/{name}"))?;
        }
        gone(self.disk.remove_directory(path))
    }
}
