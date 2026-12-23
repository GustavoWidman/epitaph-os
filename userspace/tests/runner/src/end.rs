//! The end of a machine whose first process is the runner: no process of a
//! test is left, and the root takes no changes any more.

use std::ffi::{c_int, c_ulong};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};
use std::{fs, ptr, thread};

use crate::{hang, line_out, mount, sync, waitpid, MS_RDONLY, MS_REMOUNT, WNOHANG};

const SIGKILL: c_int = 9;
const SIGTERM: c_int = 15;
/// How long processes may take to end when asked to, and when killed.
const ASKED: Duration = Duration::from_secs(1);
const KILLED: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(1);
const O_ACCMODE: u32 = 3;

extern "C" {
    fn kill(pid: c_int, signal: c_int) -> c_int;
}

/// The processes that outlived their tests.
#[derive(Default)]
pub struct Left(Vec<Process>);

struct Process {
    pid: u32,
    parent: u32,
    /// When it started, which tells it from a later one with its number.
    started: String,
    name: String,
    /// The test after which it was there for the first time.
    test: String,
}

impl Left {
    /// Takes note of what is there after `test`. It is one system call if
    /// that is nothing.
    pub fn look(&mut self, test: &str) {
        if !reap() {
            self.0.clear();
            return;
        }
        let there = processes();
        let same = |a: &Process, b: &Process| (a.pid, &a.started) == (b.pid, &b.started);
        self.0.retain(|old| there.iter().any(|it| same(old, it)));
        for mut process in there {
            if !self.0.iter().any(|old| same(old, &process)) {
                process.test = test.to_owned();
                self.0.push(process);
            }
        }
    }

    /// Names the processes that are left and ends them all.
    pub fn end(self, console: &mut dyn Write) -> Result<(), String> {
        if !reap() {
            return Ok(());
        }
        for Process {
            pid, name, test, ..
        } in &self.0
        {
            let command = read(&format!("/proc/{pid}/cmdline")).replace('\0', " ");
            let command = command.trim_end();
            line_out(
                console,
                &format!("runner: {test} left process {pid} ({name}) behind: {command}"),
            );
        }
        for (signal, limit) in [(SIGTERM, ASKED), (SIGKILL, KILLED)] {
            // SAFETY: it takes no pointer. -1 is every process but this one.
            unsafe { kill(-1, signal) };
            let start = Instant::now();
            while start.elapsed() < limit {
                if !reap() {
                    return Ok(());
                }
                thread::sleep(POLL_INTERVAL);
            }
        }
        let there = processes();
        hang::ask_kernel();
        if let Some(first) = there.iter().map(|process| process.pid).min() {
            for line in hang::look(first).lines() {
                line_out(console, &format!("    ? {line}"));
            }
        }
        let there = there.iter().map(|it| format!("{} ({})", it.pid, it.name));
        let there: Vec<String> = there.collect();
        Err(format!(
            "{} s after SIGKILL there still is {}",
            KILLED.as_secs(),
            there.join(", ")
        ))
    }
}

/// Makes the root read-only. A disk then needs no journal recovery at the
/// next mount, and the host checks it as it stands. With no other process
/// left, what is in the way is a mount, swap area or loop device on a file of
/// the root, or a file that the kernel failed to let go of.
pub fn close_root(console: &mut dyn Write) -> Result<(), String> {
    let flags: c_ulong = MS_REMOUNT | MS_RDONLY;
    // SAFETY: the strings are NUL-terminated literals, and `mount` takes null
    // for a type and data that it is not given.
    let done = unsafe {
        sync();
        mount(
            c"none".as_ptr(),
            c"/".as_ptr(),
            ptr::null(),
            flags,
            ptr::null(),
        )
    };
    if done == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    for line in holders() {
        line_out(console, &format!("runner: {line}"));
    }
    Err(format!("the root does not become read-only: {err}"))
}

/// Takes in every process that ended, and says whether one still runs.
fn reap() -> bool {
    loop {
        // SAFETY: a null status is allowed.
        match unsafe { waitpid(-1, ptr::null_mut(), WNOHANG) } {
            0 => return true,
            pid if pid < 0 => return false,
            _ => {}
        }
    }
}

/// The processes that descend from this one, which the kernel's own threads
/// do not.
fn processes() -> Vec<Process> {
    let all = hang::numbers("/proc").into_iter().filter_map(process);
    let all: Vec<Process> = all.collect();
    let parent = |pid| all.iter().find(|it| it.pid == pid).map(|it| it.parent);
    let is_ours = |process: &Process| {
        // A parent may end between two looks, which ends the walk.
        let above = std::iter::successors(Some(process.parent), |&pid| parent(pid));
        above.take(all.len()).any(|pid| pid == 1)
    };
    let ours: Vec<bool> = all.iter().map(is_ours).collect();
    let all = all.into_iter().zip(ours);
    all.filter_map(|(it, ours)| ours.then_some(it)).collect()
}

fn process(pid: u32) -> Option<Process> {
    let stat = read(&format!("/proc/{pid}/stat"));
    // The name may hold spaces and parentheses.
    let (head, fields) = stat.rsplit_once(") ")?;
    let (_, name) = head.split_once(" (")?;
    // From the third field on, the state; the 4th is the parent and the 22nd
    // the start.
    let mut fields = fields.split(' ').skip(1);
    Some(Process {
        pid,
        parent: fields.next()?.parse().ok()?,
        started: fields.nth(17)?.to_owned(),
        name: name.to_owned(),
        test: String::new(),
    })
}

/// What may keep the root from becoming read-only: its files that are open for
/// writing, removed ones too, shared writable mappings, mounts, swap and loop
/// devices.
fn holders() -> Vec<String> {
    let mut found = Vec::new();
    let device = |path: &str| fs::metadata(path).map(|file| file.dev()).ok();
    let root = device("/");
    for pid in hang::numbers("/proc") {
        let name = read(&format!("/proc/{pid}/comm"));
        let name = name.trim_end();
        for fd in hang::numbers(&format!("/proc/{pid}/fd")) {
            if device(&format!("/proc/{pid}/fd/{fd}")) != root {
                continue;
            }
            let info = read(&format!("/proc/{pid}/fdinfo/{fd}"));
            let flags = info.lines().find_map(|line| line.strip_prefix("flags:"));
            let flags = flags.and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok());
            let file = fs::read_link(format!("/proc/{pid}/fd/{fd}")).unwrap_or_default();
            if flags.is_none_or(|flags| flags & O_ACCMODE != 0) {
                let file = file.display();
                found.push(format!(
                    "{pid} ({name}) has {file} open for writing as {fd}"
                ));
            }
        }
        let maps = read(&format!("/proc/{pid}/maps"));
        let is_shared = |line: &&str| {
            let access = line.split(' ').nth(1).unwrap_or_default();
            access.contains('w') && access.ends_with('s')
        };
        let maps = maps.lines().filter(is_shared);
        found.extend(maps.map(|line| format!("{pid} ({name}) maps {line}")));
    }
    for (what, path) in [("mount", "/proc/mounts"), ("swap", "/proc/swaps")] {
        let lines = read(path);
        found.extend(lines.lines().map(|line| format!("{what}: {line}")));
    }
    for disk in fs::read_dir("/sys/block").into_iter().flatten().flatten() {
        let file = read(&format!("{}/loop/backing_file", disk.path().display()));
        if !file.is_empty() {
            let disk = disk.file_name();
            found.push(format!("{} is {}", disk.display(), file.trim_end()));
        }
    }
    found
}

fn read(path: &str) -> String {
    let bytes = fs::read(path).unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}
