//! The processes of each unit, by control group: a process can leave its
//! parent and its session behind, but not its group. The group also keeps the
//! unit within its limits and counts what it uses.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::rc::Rc;

use unit::bus::{Error, ProcessId};
use unit::config::resources::{ManagedOomPreference, Resources};
use unit::defaults::group_path;
use unit::manager::{self, Pid, Process};
use unit::name::Name;
use unit::systemctl::Usage;
use unit::value::{self, SIGKILL};

use crate::sys;

pub const ROOT: &str = "/sys/fs/cgroup";

pub(super) fn pid_of(fd: &OwnedFd) -> Option<Pid> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    info.lines()
        .find_map(|line| line.strip_prefix("Pid:")?.trim().parse().ok())
}

/// Resolve the entire request before changing any group. The descriptor
/// also lets us recognize a reused PID when the job finally runs.
pub(super) fn resolve(
    id: ProcessId,
    descriptors: &[Rc<OwnedFd>],
) -> Result<Process, (Error, String)> {
    let missing = |pid| {
        (
            Error::UnixProcessIdUnknown,
            format!("Process with ID {pid} does not exist."),
        )
    };
    let invalid = || (Error::InvalidArgs, "Invalid process descriptor.".into());
    let (pid, fd) = match id {
        ProcessId::Pid(pid) => {
            let fd = sys::pidfd_open(pid).map_err(|error| match error.raw_os_error() {
                Some(libc::ESRCH) => missing(pid),
                _ => (Error::Failed, error.to_string()),
            })?;
            (pid, Rc::new(fd))
        }
        ProcessId::PidFd(index) => {
            let fd = descriptors.get(index as usize).ok_or_else(invalid)?;
            let pid = pid_of(fd).ok_or_else(invalid)?;
            if pid <= 0 {
                return Err(missing(pid));
            }
            (pid, Rc::clone(fd))
        }
    };
    // Field 9 is flags. The parenthesized comm can itself contain spaces,
    // closing parentheses, newlines and bytes outside UTF-8.
    let stat = fs::read(format!("/proc/{pid}/stat")).map_err(|_| missing(pid))?;
    let fields = stat.rsplit(|b| *b == b')').next().unwrap_or_default();
    let flags = fields
        .split(u8::is_ascii_whitespace)
        .filter(|s| !s.is_empty())
        .nth(6)
        .and_then(|s| std::str::from_utf8(s).ok()?.parse::<u32>().ok())
        .ok_or_else(invalid)?;
    const PF_KTHREAD: u32 = 0x0020_0000;
    if flags & PF_KTHREAD != 0 {
        return Err((
            Error::InvalidArgs,
            format!("Process {pid} is a kernel thread, refusing."),
        ));
    }
    Ok(Process {
        pid,
        pidfd: Some(fd),
    })
}

/// As in systemd's process_is_owned_by_uid, the real UID or the owner
/// of a containing user namespace may move a process. The pidfd is
/// checked again before writing cgroup.procs.
pub(super) fn owned_by(pid: Pid, uid: u32) -> io::Result<bool> {
    let status = fs::read(format!("/proc/{pid}/status"))?;
    let real: u32 = status
        .split(|&byte| byte == b'\n')
        .find_map(|line| {
            let ids = std::str::from_utf8(line.strip_prefix(b"Uid:")?).ok()?;
            ids.split_whitespace().next()?.parse().ok()
        })
        .ok_or(ErrorKind::InvalidData)?;
    if real == uid {
        return Ok(true);
    }

    let ours = fs::metadata("/proc/self/ns/user")?;
    let mut namespace = File::open(format!("/proc/{pid}/ns/user"))?;
    for _ in 0..=17 {
        let here = namespace.metadata()?;
        if (here.dev(), here.ino()) == (ours.dev(), ours.ino()) {
            return Ok(false);
        }
        if sys::namespace_owner(&namespace)? == uid {
            return Ok(true);
        }
        namespace = match sys::parent_user_namespace(&namespace) {
            Ok(parent) => parent.into(),
            Err(error) if error.raw_os_error() == Some(libc::EPERM) => return Ok(false),
            Err(error) => return Err(error),
        };
    }
    Err(io::Error::from_raw_os_error(libc::ELOOP))
}

struct Group {
    path: String,
    firewall: super::firewall::Firewall,
    devices: super::devices::Devices,
    networks: super::networks::Networks,
    /// `cgroup.events`, which says whether a process is left.
    events: Option<File>,
    /// `memory.events`, if the group has the controller.
    memory: Option<File>,
    /// How many processes the kernel has ended for lack of memory.
    starved: u64,
    /// The kills of systemd-oomd in it when it was last asked.
    oomd_kills: u64,
    /// What the files with its limits say.
    limits: [(&'static str, String); 11],
    /// Applied `ManagedOOMPreference=` extended attribute state.
    oom_preference: ManagedOomPreference,
}

#[derive(Default)]
pub struct Cgroups {
    units: HashMap<Name, Group>,
}

/// What may still be taken in each group that was asked about and in those
/// above it. One of these serves one request, which so reads the machine's
/// memory and the limits of each slice once, however many units it is about.
#[derive(Default)]
pub struct Headroom(HashMap<String, Option<u64>>);

/// What came of making a group or changing its limits.
#[derive(Default)]
pub struct Made {
    /// The files to watch from now on: one says that the group has no
    /// processes any more, the other that the kernel ended one of them.
    pub watch: Vec<RawFd>,
    /// What the kernel refused of what the unit asks for.
    pub problems: Vec<String>,
    pub firewall_error: Option<io::Error>,
    pub devices_error: Option<io::Error>,
    pub binds_error: Option<io::Error>,
    pub interfaces_error: Option<io::Error>,
    /// The interfaces the unit names that there are not.
    pub missing_interfaces: Vec<String>,
}

impl Cgroups {
    /// Makes the group of a unit unless it is there, and gives it the limits
    /// the unit has.
    pub fn make(&mut self, group: &manager::Group) -> io::Result<Made> {
        let mut made = Made::default();
        if !self.units.contains_key(&group.name) {
            let path = format!("{ROOT}{}", group_path(&group.slice, &group.name));
            fs::create_dir_all(&path)?;
            let new = Group {
                path,
                firewall: Default::default(),
                devices: Default::default(),
                networks: Default::default(),
                events: None,
                memory: None,
                starved: 0,
                oomd_kills: 0,
                limits: Resources::default().files(),
                oom_preference: ManagedOomPreference::None,
            };
            self.units.insert(group.name.clone(), new);
        }
        let known = self.units.get_mut(&group.name).expect("made above");
        if group.name.kind() != unit::name::Kind::Slice {
            made.firewall_error = known
                .firewall
                .update(&known.path, &group.resources.ip)
                .err();
        }
        if known.path != ROOT {
            made.devices_error = known
                .devices
                .update(&known.path, &group.resources.devices)
                .err();
        }
        made.binds_error = known
            .networks
            .limit_binds(&known.path, &group.resources.binds)
            .err();
        made.interfaces_error = known
            .networks
            .limit_interfaces(
                &known.path,
                &group.resources.interfaces,
                &mut made.missing_interfaces,
            )
            .err();
        hand_down(&known.path, &group.resources, &mut made.problems);
        // A retained group needs fresh watches under its new token.
        if known.events.is_none() {
            known.events = File::open(format!("{}/cgroup.events", known.path)).ok();
            made.watch
                .extend(known.events.as_ref().map(AsRawFd::as_raw_fd));
        }
        if known.memory.is_none() {
            known.memory = File::open(format!("{}/memory.events", known.path)).ok();
            made.watch
                .extend(known.memory.as_ref().map(AsRawFd::as_raw_fd));
        }
        for (limit, (file, value)) in known.limits.iter_mut().zip(group.resources.files()) {
            if limit.1 == value {
                continue;
            }
            // An empty line is a value too, and nothing at all would write none.
            match fs::write(format!("{}/{file}", known.path), format!("{value}\n")) {
                Ok(()) => limit.1 = value,
                Err(error) => made
                    .problems
                    .push(format!("cannot set {file} to {value}: {error}")),
            }
        }
        if known.oom_preference != group.resources.managed_oom.preference {
            apply_oom_preference(&known.path, group.resources.managed_oom.preference);
            known.oom_preference = group.resources.managed_oom.preference;
        }
        Ok(made)
    }

    pub fn contains(&self, unit: &Name) -> bool {
        self.units.contains_key(unit)
    }

    /// Where a process writes its ID to join the group of a unit, or the one
    /// called `below` in it.
    pub fn door(&self, unit: &Name, below: Option<&str>) -> io::Result<File> {
        let group = self.units.get(unit).ok_or(ErrorKind::NotFound)?;
        let path = match below {
            Some(below) => format!("{}/{below}", group.path),
            None => group.path.clone(),
        };
        fs::create_dir_all(&path)?;
        File::options()
            .write(true)
            .open(format!("{path}/cgroup.procs"))
    }

    /// cgroup.procs accepts only numeric PIDs. Check each pidfd again as
    /// close to the write as possible, skipping processes that have exited.
    pub fn adopt(
        &self,
        unit: &Name,
        subgroup: Option<&str>,
        processes: &[Process],
    ) -> io::Result<usize> {
        let mut door = self.door(unit, subgroup)?;
        let mut moved = 0;
        for process in processes {
            if process.pid <= 1 || process.pidfd.as_deref().and_then(pid_of) != Some(process.pid) {
                continue;
            }
            match door.write_all(process.pid.to_string().as_bytes()) {
                Ok(()) => moved += 1,
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(moved)
    }

    /// The directory of the group of a unit.
    pub fn path(&self, unit: &Name) -> Option<&str> {
        self.units.get(unit).map(|group| group.path.as_str())
    }

    /// Whether the kernel ended a process of the unit for lack of memory since
    /// this was last asked.
    pub fn has_starved(&mut self, unit: &Name) -> bool {
        let Some(group) = self.units.get_mut(unit) else {
            return false;
        };
        let Some(file) = &mut group.memory else {
            return false;
        };
        let text = read_again(file).unwrap_or_default();
        let before = group.starved;
        group.starved = number_after(&text, "oom_kill ").unwrap_or(before);
        group.starved > before
    }

    /// Whether systemd-oomd killed processes of the unit since this was last
    /// asked, and how many in all if it said so by then. It counts the kill
    /// on the group before it sends the signals.
    pub fn killed_by_oomd(&mut self, unit: &Name) -> Option<Option<u64>> {
        let group = self.units.get_mut(unit)?;
        let kills = noted(&group.path, "user.oomd_ooms")?;
        let more = kills > group.oomd_kills;
        group.oomd_kills = kills;
        more.then(|| noted(&group.path, "user.oomd_kill").filter(|number| *number > 0))
    }

    pub fn usage(&self, unit: &Name, headroom: &mut Headroom) -> Usage {
        let Some(group) = self.units.get(unit) else {
            return Usage::default();
        };
        let read = |file: &str| fs::read_to_string(format!("{}/{file}", group.path)).ok();
        let number = |file: &str| read(file)?.trim().parse().ok();
        let set = |file: &str| read(file).and_then(|text| value::cpus(&text).ok());
        Usage {
            cpus: set("cpuset.cpus.effective").unwrap_or_default(),
            nodes: set("cpuset.mems.effective").unwrap_or_default(),
            cpu: read("cpu.stat").and_then(|text| number_after(&text, "usage_usec ")),
            memory: number("memory.current"),
            memory_peak: number("memory.peak"),
            tasks: number("pids.current"),
            swap: number("memory.swap.current"),
            swap_peak: number("memory.swap.peak"),
            available: memory_available(ROOT, &group.path, headroom),
            oom_kills: read("memory.events").and_then(|text| number_after(&text, "oom_kill ")),
            managed_oom_kills: noted(&group.path, "user.oomd_ooms"),
        }
    }

    pub fn is_empty(&mut self, unit: &Name) -> bool {
        let Some(group) = self.units.get_mut(unit) else {
            return true;
        };
        let text = group.events.as_mut().and_then(read_again);
        text.is_some_and(|text| text.lines().any(|line| line == "populated 0"))
    }

    /// Without those in groups that the unit has made.
    pub fn own_processes(&self, unit: &Name) -> Vec<Pid> {
        let group = self.units.get(unit);
        group.map_or(Vec::new(), |group| listed(&group.path))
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

    /// Removes the group of a unit. Returns whether it is gone: one with
    /// processes stays.
    pub fn remove(&mut self, unit: &Name, epoll: &sys::Epoll) -> bool {
        let Some(group) = self.units.get(unit).filter(|group| group.path != ROOT) else {
            return true;
        };
        let gone = match remove(&group.path) {
            Ok(()) => true,
            // The slice it was in took it along.
            Err(error) => error.kind() == ErrorKind::NotFound,
        };
        if gone {
            // Its files may be open elsewhere too, and stay in the event loop.
            self.unwatch(unit, epoll);
            self.units.remove(unit);
        }
        gone
    }

    /// Takes the files of a unit's group out of the event loop. Those of a unit
    /// that ended would wake it when the group goes.
    pub fn unwatch(&mut self, unit: &Name, epoll: &sys::Epoll) {
        let group = self.units.get_mut(unit).filter(|group| group.path != ROOT);
        let files = group.map(|group| [group.events.take(), group.memory.take()]);
        for file in files.into_iter().flatten().flatten() {
            epoll.remove(&file);
        }
    }

    /// Writes whether the processes of a unit's group, and of those below
    /// it, may run. Returns its `cgroup.events` to wait on while the kernel
    /// is not done.
    pub fn freeze(&self, unit: &Name, frozen: bool) -> io::Result<Option<File>> {
        let Some(group) = self.units.get(unit) else {
            return Ok(None);
        };
        let file = format!("{}/cgroup.freeze", group.path);
        match fs::write(file, if frozen { "1" } else { "0" }) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            written => written?,
        }
        let mut events = File::open(format!("{}/cgroup.events", group.path))?;
        Ok((!settled(&mut events, frozen)).then_some(events))
    }

    /// The file to watch for the end of the processes that a unit left.
    pub fn watch(&mut self, unit: &Name) -> Option<RawFd> {
        let group = self.units.get_mut(unit)?;
        group.events = File::open(format!("{}/cgroup.events", group.path)).ok();
        group.events.as_ref().map(AsRawFd::as_raw_fd)
    }
}

/// A number that systemd-oomd keeps in an attribute of a group, zero before
/// its first kill there.
fn noted(path: &str, attribute: &str) -> Option<u64> {
    match sys::get_xattr(path, attribute).ok()? {
        None => Some(0),
        Some(value) => std::str::from_utf8(&value).ok()?.parse().ok(),
    }
}

/// Mirrors systemd's `cgroup_oomd_xattr_apply`: sets `user.oomd_omit` or
/// `user.oomd_avoid` to `"1"` and clears the other, ignoring filesystems
/// without xattr support.
fn apply_oom_preference(path: &str, preference: ManagedOomPreference) {
    if preference == ManagedOomPreference::Omit {
        let _ = sys::set_xattr(path, "user.oomd_omit", b"1");
    }
    if preference == ManagedOomPreference::Avoid {
        let _ = sys::set_xattr(path, "user.oomd_avoid", b"1");
    }
    if preference != ManagedOomPreference::Avoid {
        let _ = sys::remove_xattr(path, "user.oomd_avoid");
    }
    if preference != ManagedOomPreference::Omit {
        let _ = sys::remove_xattr(path, "user.oomd_omit");
    }
}

/// Enables the controllers a unit needs in every group above its own.
fn hand_down(path: &str, resources: &Resources, problems: &mut Vec<String>) {
    let below = path.strip_prefix(ROOT).unwrap_or_default();
    let above = below.match_indices('/').map(|(at, _)| &below[..at]);
    let controllers = resources.controllers();
    for above in above {
        let file = format!("{ROOT}{above}/cgroup.subtree_control");
        let enabled = fs::read_to_string(&file).unwrap_or_default();
        let enabled: Vec<&str> = enabled.split_whitespace().collect();
        let missing = controllers.iter().map(|controller| controller.as_str());
        for controller in missing.filter(|controller| !enabled.contains(controller)) {
            if let Err(error) = fs::write(&file, format!("+{controller}")) {
                problems.push(format!("cannot use the {controller} controller: {error}"));
            }
        }
    }
}

/// Whether the group that `events` is of has frozen or thawed. One that is
/// gone has done all it ever will.
pub fn settled(events: &mut File, frozen: bool) -> bool {
    let wanted = if frozen { "frozen 1" } else { "frozen 0" };
    read_again(events).is_none_or(|text| text.lines().any(|line| line == wanted))
}

/// The text of a file that changes, from its start.
fn read_again(file: &mut File) -> Option<String> {
    let mut text = String::new();
    file.rewind().ok()?;
    file.read_to_string(&mut text).ok()?;
    Some(text)
}

/// What the processes of a group may still take: the least that is left below
/// a limit of the group or of one above it, and of the machine.
fn memory_available(root: &str, group: &str, headroom: &mut Headroom) -> Option<u64> {
    if let Some(&known) = headroom.0.get(group) {
        return known;
    }
    let above = group.rfind('/').filter(|_| group.len() > root.len());
    let available = match above {
        Some(end) => memory_available(root, &group[..end], headroom)
            .and_then(|above| below_limit(group, above)),
        None => machine_available(),
    };
    headroom.0.insert(group.to_string(), available);
    available
}

/// `available`, or what is left below a limit of the group if that is less.
fn below_limit(group: &str, available: u64) -> Option<u64> {
    let number = |file: &str| {
        let text = fs::read_to_string(format!("{group}/{file}")).ok()?;
        text.trim().parse::<u64>().ok()
    };
    let limits = [number("memory.max"), number("memory.high")];
    let Some(limit) = limits.into_iter().flatten().min() else {
        return Some(available);
    };
    Some(available.min(limit.saturating_sub(number("memory.current")?)))
}

/// What the machine still has to give.
fn machine_available() -> Option<u64> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let kilobytes = line.split_whitespace().next()?.parse::<u64>().ok()?;
    Some(kilobytes.saturating_mul(1024))
}

/// The number after `key` in a file with one on each line.
fn number_after(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(key))?
        .trim()
        .parse()
        .ok()
}

fn directories(path: &str) -> impl Iterator<Item = String> {
    let entries = fs::read_dir(path).into_iter().flatten().flatten();
    entries
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path().to_string_lossy().into_owned())
}

fn listed(path: &str) -> Vec<Pid> {
    let text = fs::read_to_string(format!("{path}/cgroup.procs")).unwrap_or_default();
    text.lines().filter_map(|line| line.parse().ok()).collect()
}

fn collect(path: &str, pids: &mut Vec<Pid>) {
    pids.extend(listed(path));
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
    unit_in(&path_of(pid)?)
}

/// The path of the group of a process below the root of them all.
pub fn path_of(pid: Pid) -> Option<String> {
    // Read through the unified hierarchy line without statting procfs
    // or reading again for EOF. Only journal attribution caches a sample.
    let file = File::open(format!("/proc/{pid}/cgroup")).ok()?;
    let mut reader = BufReader::with_capacity(512, file);
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if let Some(path) = line.strip_prefix("0::") {
            return Some(path.trim_end_matches('\n').to_string());
        }
    }
}

pub fn unit_in(path: &str) -> Option<Name> {
    // The first component that is no slice: what is below belongs to it.
    let unit = path
        .split('/')
        .find(|part| !part.is_empty() && !part.ends_with(".slice"))?;
    Name::parse(unit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_reads_the_limits_of_a_slice_once() {
        let root = std::env::temp_dir().join(format!("headroom-{}", std::process::id()));
        let slice = root.join("a.slice");
        for unit in ["one.service", "two.service"] {
            fs::create_dir_all(slice.join(unit)).unwrap();
        }
        let limit = |value: &str| fs::write(slice.join("memory.max"), value).unwrap();
        limit("4096\n");
        fs::write(slice.join("memory.current"), "1024\n").unwrap();
        let root = root.to_str().unwrap();
        let ask = |unit: &str, headroom: &mut Headroom| {
            memory_available(root, &format!("{root}/a.slice/{unit}"), headroom)
        };

        let mut request = Headroom::default();
        assert_eq!(ask("one.service", &mut request), Some(3072));
        limit("2048\n");
        assert_eq!(ask("two.service", &mut request), Some(3072));
        assert_eq!(ask("two.service", &mut Headroom::default()), Some(1024));
        fs::remove_dir_all(root).unwrap();
    }
}
