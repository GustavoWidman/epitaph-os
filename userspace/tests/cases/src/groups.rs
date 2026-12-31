//! Control groups, for the tests that put processes in them.

use std::fmt::Display;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::thread;
use std::time::Duration;

use super::cputime::compute;
use super::identity::must;
use super::namespaces::{mount, umount};
use super::raw::{at, call, text, Sys, EBUSY};
use super::supervise::{close, end_with_parent, poll, until, PATIENCE, POLLPRI};
use super::{cpu, fail, sys};

const ROOT: &str = "/sys/fs/cgroup";

/// A group that the test made. Dropping it ends what is in it and removes
/// it.
pub struct Group {
    path: String,
}

impl Group {
    /// The root, where a process is that nobody put elsewhere.
    pub fn root() -> Group {
        if !fs::exists(format!("{ROOT}/cgroup.procs")).unwrap_or(false) {
            let (kind, target) = (text("cgroup2"), text(ROOT));
            let args = [at(&kind), at(&target), at(&kind), 0, 0];
            must(call(Sys::mount, args), "mount cgroup2");
        }
        Group { path: ROOT.into() }
    }

    /// A new group at the top, with the controllers `controllers`, such as
    /// `+pids`.
    pub fn new(name: &str, controllers: &str) -> Group {
        let root = Group::root();
        if !controllers.is_empty() {
            root.set("cgroup.subtree_control", controllers);
        }
        root.below(name)
    }

    pub fn below(&self, name: &str) -> Group {
        Group::made(format!("{}/{name}", self.path))
    }

    /// A new group in the one that is the working directory, which has to be
    /// that whenever the new one is used.
    pub fn here(name: &str) -> Group {
        Group::made(name.into())
    }

    fn made(path: String) -> Group {
        fs::create_dir(&path).unwrap_or_else(|err| fail(format!("mkdir {path}: {err}")));
        Group { path }
    }

    /// Where `file` of the group is; the group itself for none.
    pub fn at(&self, file: &str) -> String {
        match file {
            "" => self.path.clone(),
            _ => format!("{}/{file}", self.path),
        }
    }

    /// What `/proc/<pid>/cgroup` says of a process in the group.
    pub fn line(&self) -> String {
        match self.path.strip_prefix(ROOT) {
            Some("") | None => "0::/\n".into(),
            Some(path) => format!("0::{path}\n"),
        }
    }

    pub fn try_read(&self, file: &str) -> Result<String, i32> {
        let mut text = String::new();
        fs::File::open(self.at(file))
            .and_then(|mut file| file.read_to_string(&mut text))
            .map_err(|err| err.raw_os_error().unwrap_or(0))?;
        Ok(text)
    }

    pub fn read(&self, file: &str) -> String {
        must(self.try_read(file), &format!("read {}", self.at(file)))
    }

    /// The number after `key` in `file`, or the only one in it.
    pub fn number(&self, file: &str, key: &str) -> u64 {
        let text = self.read(file);
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.trim().parse().ok())
            .unwrap_or_else(|| fail(format!("no {key:?} in {}: {text:?}", self.at(file))))
    }

    /// What `io.stat` says of all disks together of `field`, such as `rbytes`.
    pub fn sent(&self, field: &str) -> u64 {
        let text = self.read("io.stat");
        let fields = text.split_ascii_whitespace();
        let numbers = fields.filter_map(|it| it.strip_prefix(field)?.strip_prefix('='));
        numbers
            .filter_map(|number| number.parse::<u64>().ok())
            .sum()
    }

    /// Writes `value` with one call.
    pub fn write(&self, file: &str, value: impl Display) -> Result<(), i32> {
        fs::OpenOptions::new()
            .write(true)
            .open(self.at(file))
            .and_then(|mut file| file.write_all(value.to_string().as_bytes()))
            .map_err(|err| err.raw_os_error().unwrap_or(0))
    }

    pub fn set(&self, file: &str, value: impl Display) {
        let what = format!("write {value} to {}", self.at(file));
        must(self.write(file, value), &what);
    }

    /// The processes in the group, in order.
    pub fn processes(&self) -> Vec<sys::Pid> {
        let text = self.read("cgroup.procs");
        let mut pids: Vec<sys::Pid> = text.lines().filter_map(|pid| pid.parse().ok()).collect();
        pids.sort();
        pids
    }

    pub fn open(&self) -> fs::File {
        fs::File::open(&self.path).unwrap_or_else(|err| fail(format!("{}: {err}", self.path)))
    }

    /// Waits, with `POLLPRI` and no look in between, until `cgroup.events`
    /// says `value` of `key`.
    pub fn until_event(&self, key: &str, value: u64) {
        let path = self.at("cgroup.events");
        let file = fs::File::open(&path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
        loop {
            let mut text = String::new();
            let mut reader = &file;
            let read =
                std::io::Seek::rewind(&mut reader).and_then(|()| reader.read_to_string(&mut text));
            if let Err(err) = read {
                fail(format!("read {path}: {err}"));
            }
            if text.lines().any(|line| line == format!("{key} {value}")) {
                return;
            }
            if poll(file.as_raw_fd(), POLLPRI, PATIENCE) & POLLPRI == 0 {
                fail(format!(
                    "no notice that {path} says {key} {value}, after {text:?}"
                ));
            }
        }
    }

    /// Removes the group, whose last process may still be on its way out.
    pub fn remove(&self) {
        let removed = || match fs::remove_dir(&self.path) {
            Ok(()) => true,
            Err(err) if err.raw_os_error() == Some(EBUSY) => false,
            Err(err) => fail(format!("rmdir {}: {err}", self.path)),
        };
        until(&format!("rmdir {}", self.path), removed);
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if self.path != ROOT && fs::exists(&self.path).unwrap_or(false) {
            let _ = self.write("cgroup.kill", 1);
            self.remove();
        }
    }
}

/// A child that is in `group` before it runs `child`.
pub fn spawn_in(group: &Group, child: impl FnOnce() -> i32) -> sys::Pid {
    let (read, write) = sys::pipe_pair();
    let pid = sys::spawn(|| {
        close(write);
        let _ = sys::read_to_end(read);
        child()
    });
    close(read);
    group.set("cgroup.procs", pid);
    close(write);
    pid
}

/// The CPU time of the group and those below it.
pub fn usage(group: &Group) -> Duration {
    Duration::from_micros(group.number("cpu.stat", "usage_usec "))
}

/// Waits until what computes in `group` has no time left. `cpu.stat` counts
/// that only at the end of the period, when there is time again.
pub fn until_out_of_time(group: &Group) {
    until("the end of a group's time", || {
        let before = usage(group);
        thread::sleep(Duration::from_millis(20));
        before > Duration::ZERO && usage(group) == before
    });
}

/// A child in `group` that computes until it is killed.
pub fn hog(group: &Group, pinned: bool) -> sys::Pid {
    // A pinned one starts on its CPU. Linux may go on counting the load of a
    // group on a CPU that its tasks have left, and gives it less elsewhere.
    let cpus = cpu::affinity().unwrap_or_else(|err| fail(format!("the CPUs: {err}")));
    if pinned {
        cpu::pin(0);
    }
    let hog = spawn_in(group, || {
        end_with_parent();
        loop {
            compute(Duration::from_millis(50));
        }
    });
    cpu::set_affinity(&cpus).unwrap_or_else(|err| fail(format!("the CPUs again: {err}")));
    hog
}

/// Has Linux go by the weight of a group alone. Since 7.3 it gives a group its
/// weight once for each CPU that its tasks could keep busy, and may count two
/// busy tasks as one for as long as they run.
pub fn weigh_alone() {
    let dir = "/tmp/debugfs";
    must(fs::create_dir_all(dir), dir);
    must(mount("debugfs", dir, "debugfs", 0), "a mount of debugfs");
    let mode = format!("{dir}/sched/cgroup_mode");
    if fs::exists(&mode).unwrap_or(false) {
        must(fs::write(&mode, "smp"), "the mode of the weights");
    }
    must(umount(dir, 0), "the end of debugfs");
}

/// What each group used within `time`.
pub fn used<const N: usize>(groups: [&Group; N], time: Duration) -> [Duration; N] {
    let before = groups.map(usage);
    thread::sleep(time);
    let after = groups.map(usage);
    std::array::from_fn(|at| after[at] - before[at])
}

/// How many windows of time `ratios` looks at.
const WINDOWS: u32 = 5;

/// Waits for a window of `time` in which the first group of each pair uses so
/// many times as much as the second, give or take a third. Linux takes a while
/// to forget the CPUs a group had tasks on, and a busy host takes the CPU away
/// from whoever has it.
pub fn ratios(pairs: &[(&Group, &Group, f64)], time: Duration, what: &str) {
    let mut seen = String::new();
    for _ in 0..WINDOWS {
        let before: Vec<_> = pairs
            .iter()
            .map(|(a, b, _)| [a, b].map(|g| usage(g)))
            .collect();
        thread::sleep(time);
        let mut hold = true;
        for ((heavy, light, times), [heavy_before, light_before]) in pairs.iter().zip(before) {
            let heavy = usage(heavy) - heavy_before;
            let light = usage(light) - light_before;
            let got = heavy.as_secs_f64() / light.as_secs_f64().max(1e-6);
            hold &= (times * 0.67..=times * 1.5).contains(&got);
            seen.push_str(&format!("\n{heavy:?} to {light:?}, {got:.2} for {times}"));
        }
        if hold {
            return;
        }
    }
    let groups = pairs.iter().flat_map(|(a, b, _)| [a, b]);
    let settings: String = groups.map(|group| weights(&group.path)).collect();
    fail(format!("{what}: {seen}{settings}"));
}

/// The weight, the usage and the tasks of the group at `path` and those below
/// it, a line for each.
fn weights(path: &str) -> String {
    let read = |file: &str| fs::read_to_string(format!("{path}/{file}")).unwrap_or_default();
    let (weight, stat, tasks) = (read("cpu.weight"), read("cpu.stat"), read("cgroup.procs"));
    let used = stat.lines().next().unwrap_or_default();
    let tasks: Vec<_> = tasks.lines().collect();
    let mut lines = format!(
        "\n{path}: weight {}, {used}, tasks {tasks:?}",
        weight.trim()
    );
    for entry in fs::read_dir(path).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            lines += &weights(&entry.path().to_string_lossy());
        }
    }
    lines
}

/// A private mapping of `bytes`, with nothing in it yet.
pub fn map(bytes: u64) -> u64 {
    const PROT: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let args = [0, bytes, PROT, PRIVATE_ANONYMOUS, u64::MAX, 0];
    must(call(Sys::mmap, args), "mmap")
}

/// Uses `bytes` of memory of the caller's own, which stay until it ends.
pub fn touch(bytes: u64) {
    let start = map(bytes);
    for page in (start..start + bytes).step_by(4096) {
        // SAFETY: the page is in the mapping.
        unsafe { (page as *mut u8).write_volatile(1) };
    }
}

/// An empty file in memory.
pub fn memfd() -> fs::File {
    let name = text("memory");
    let fd = must(call(Sys::memfd_create, [at(&name), 0]), "memfd_create");
    // SAFETY: the call made the descriptor.
    unsafe { fs::File::from_raw_fd(fd as i32) }
}

/// Writes `bytes` to `file`, in pieces.
pub fn fill(mut file: &fs::File, bytes: u64) -> std::io::Result<()> {
    let piece = [1; 64 << 10];
    (0..bytes / piece.len() as u64).try_for_each(|_| file.write_all(&piece))
}

/// How much the caller is to be ended when memory runs out: at -1000, never.
pub fn adjust(preference: i32) {
    fs::write("/proc/self/oom_score_adj", preference.to_string())
        .unwrap_or_else(|err| fail(format!("oom_score_adj: {err}")));
}
