//! What the tests of System V IPC and of POSIX message queues share: the
//! flags and commands, and what a test reads of other processes and of `/proc`.

use std::ffi::c_int;
use std::fs;
use std::time::{Duration, Instant};

use super::identity::must;
use super::raw::{call, Sys};
use super::{fail, sys};

pub const IPC_PRIVATE: i32 = 0;
pub const IPC_CREAT: u64 = 0o1000;
pub const IPC_EXCL: u64 = 0o2000;
pub const IPC_NOWAIT: u64 = 0o4000;
pub const IPC_RMID: u64 = 0;
pub const IPC_SET: u64 = 1;
pub const IPC_STAT: u64 = 2;
pub const IPC_INFO: u64 = 3;

/// `struct ipc64_perm`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Perm {
    pub key: i32,
    pub uid: u32,
    pub gid: u32,
    pub cuid: u32,
    pub cgid: u32,
    pub mode: u32,
    pub seq: u16,
    pad: [u16; 3],
    unused: [u64; 2],
}

/// Waits until `done` holds, and fails the test with `what` if it never
/// does.
pub fn until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        if start.elapsed() > Duration::from_secs(20) {
            fail(format!("{what} did not happen"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Waits until the only thread of `pid` sleeps.
pub fn until_asleep(pid: sys::Pid) {
    until("a child going to sleep", || {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let state = stat.rsplit(')').next().unwrap_or_default().trim();
        state.starts_with('S')
    });
}

/// Fails unless `pid` exited with 0.
pub fn expect_success(pid: sys::Pid, what: &str) {
    let status = sys::wait(pid);
    if status != 0 {
        fail(format!("{what} ended with status {status:#x}"));
    }
}

/// The rows of the file `name` in `/proc/sysvipc`, whose second number is
/// the id `id`, as numbers; those of the mode are octal.
pub fn row(name: &str, id: i32) -> Option<Vec<u64>> {
    let path = format!("/proc/sysvipc/{name}");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    let columns = text.lines().next().unwrap_or_default();
    let mut rows = text.lines().skip(1).map(|line| {
        // A process number of six digits is wider than its column.
        if line.len() < columns.len() {
            fail(format!("{path} has no straight columns:\n{text}"));
        }
        let fields = line.split_whitespace().enumerate();
        let number = |(at, field): (usize, &str)| {
            let field = field.trim_start_matches('-');
            u64::from_str_radix(field, if at == 2 { 8 } else { 10 }).unwrap_or(u64::MAX)
        };
        fields.map(number).collect::<Vec<_>>()
    });
    rows.find(|row| row[1] == id as u64)
}

/// The columns `/proc/sysvipc/<name>` says it has.
pub fn columns(name: &str) -> String {
    let text = fs::read_to_string(format!("/proc/sysvipc/{name}")).unwrap_or_default();
    text.lines().next().unwrap_or_default().to_string()
}

/// Runs `test` with the limit `/proc/sys/<name>` at `value`.
pub fn with_limit(name: &str, value: &str, test: impl FnOnce()) {
    let path = format!("/proc/sys/{name}");
    let before = fs::read_to_string(&path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    let set = |value: &str| {
        fs::write(&path, value).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    };
    set(value);
    test();
    set(&before);
}

/// Has the only thread of `pid`, which waits in a call, get `signal` with a
/// handler that does nothing.
pub fn interrupt(pid: sys::Pid, signal: c_int) {
    until_asleep(pid);
    must(call(Sys::kill, [pid as u64, signal as u64]), "kill");
}

/// Gives `signal` a handler that does nothing, with or without
/// `SA_RESTART`.
pub fn catch(signal: c_int, flags: c_int) {
    extern "C" fn nothing(_: c_int) {}
    sys::set_handler(signal, nothing as extern "C" fn(c_int) as usize, flags);
}
