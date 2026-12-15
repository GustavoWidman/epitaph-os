//! The processes of each unit, by control group: a process can leave its
//! parent and its session behind, but not its group.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek};

use unit::manager::Pid;
use unit::name::Name;
use unit::value::SIGKILL;

use crate::sys;

pub const ROOT: &str = "/sys/fs/cgroup";

struct Group {
    path: String,
    /// `cgroup.events`, which says whether a process is left.
    events: File,
}

#[derive(Default)]
pub struct Cgroups {
    units: HashMap<Name, Group>,
}

/// The group of a unit. A slice is inside the slices its name starts with:
/// `a-b.slice` is at `a.slice/a-b.slice`.
fn path(slice: &Name, unit: &Name) -> String {
    let mut path = ROOT.to_string();
    let stem = slice.stem();
    if stem != "-" {
        for (at, _) in stem.match_indices('-').chain([(stem.len(), "")]) {
            path.push_str(&format!("/{}.slice", &stem[..at]));
        }
    }
    format!("{path}/{unit}")
}

impl Cgroups {
    /// Makes the group of a unit unless it is there. Returns where a process
    /// writes its ID to join it, and the descriptor to watch if it is new.
    pub fn join(&mut self, slice: &Name, unit: &Name) -> io::Result<(File, Option<&File>)> {
        let new = !self.units.contains_key(unit);
        if new {
            let path = path(slice, unit);
            fs::create_dir_all(&path)?;
            let events = File::open(format!("{path}/cgroup.events"))?;
            self.units.insert(unit.clone(), Group { path, events });
        }
        let group = &self.units[unit];
        let processes = File::options()
            .write(true)
            .open(format!("{}/cgroup.procs", group.path))?;
        Ok((processes, new.then_some(&group.events)))
    }

    pub fn is_empty(&mut self, unit: &Name) -> bool {
        let Some(group) = self.units.get_mut(unit) else {
            return true;
        };
        let mut text = String::new();
        let read = group
            .events
            .rewind()
            .and_then(|()| group.events.read_to_string(&mut text));
        read.is_ok() && text.lines().any(|line| line == "populated 0")
    }

    pub fn processes(&self, unit: &Name) -> Vec<Pid> {
        let mut pids = Vec::new();
        if let Some(group) = self.units.get(unit) {
            collect(&group.path, &mut pids);
        }
        pids.sort_unstable();
        pids
    }

    /// Signals the processes of a unit other than `spared`. Returns whether
    /// there were any.
    pub fn signal(&self, unit: &Name, signals: &[i32], spared: &[Pid]) -> bool {
        let pids = self.processes(unit);
        if signals.contains(&SIGKILL) && spared.is_empty() && self.kill(unit) {
            return !pids.is_empty();
        }
        let mut any = false;
        for pid in pids.iter().filter(|pid| !spared.contains(pid)) {
            for signal in signals {
                any |= sys::kill(*pid, *signal).is_ok();
            }
        }
        any
    }

    /// Kills every process of a unit at once. Returns whether it could.
    fn kill(&self, unit: &Name) -> bool {
        self.units
            .get(unit)
            .is_some_and(|group| fs::write(format!("{}/cgroup.kill", group.path), "1").is_ok())
    }

    /// Removes the group of a unit. One with processes stays.
    pub fn remove(&mut self, unit: &Name) {
        if let Some(group) = self.units.get(unit) {
            if remove(&group.path).is_ok() {
                self.units.remove(unit);
            }
        }
    }
}

fn directories(path: &str) -> impl Iterator<Item = String> {
    let entries = fs::read_dir(path).into_iter().flatten().flatten();
    entries
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path().to_string_lossy().into_owned())
}

fn collect(path: &str, pids: &mut Vec<Pid>) {
    let text = fs::read_to_string(format!("{path}/cgroup.procs")).unwrap_or_default();
    pids.extend(text.lines().filter_map(|line| line.parse::<Pid>().ok()));
    for below in directories(path) {
        collect(&below, pids);
    }
}

fn remove(path: &str) -> io::Result<()> {
    for below in directories(path) {
        remove(&below)?;
    }
    fs::remove_dir(path)
}

/// The unit whose group a process is in.
pub fn unit_of(pid: Pid) -> Option<Name> {
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let path = text.lines().find_map(|line| line.strip_prefix("0::"))?;
    // The first component that is no slice: what is below belongs to it.
    let unit = path
        .split('/')
        .find(|part| !part.is_empty() && !part.ends_with(".slice"))?;
    Name::parse(unit)
}
