//! What a program that looks after others uses: pidfds, `clone3`, and
//! waiting for readiness with a deadline.

use std::ffi::{c_int, c_void};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::identity::must;
use super::raw::{call, Sys};
use super::{fail, sys};

pub const POLLIN: u32 = 0x1;
pub const POLLPRI: u32 = 0x2;
pub const POLLOUT: u32 = 0x4;
pub const POLLERR: u32 = 0x8;
pub const POLLHUP: u32 = 0x10;
pub const POLLRDNORM: u32 = 0x40;

pub const CLONE_PIDFD: u64 = 0x1000;
pub const CLONE_PARENT_SETTID: u64 = 0x10_0000;
pub const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

pub const PIDFD_NONBLOCK: u64 = 0o4000;
pub const PIDFD_THREAD: u64 = 0o200;
pub const P_PIDFD: u64 = 3;
pub const WEXITED: u64 = 4;

/// How long a test waits for what must happen.
pub const PATIENCE: Duration = Duration::from_secs(5);

/// `struct clone_args`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

impl CloneArgs {
    /// What `fork` asks for.
    pub fn fork() -> CloneArgs {
        CloneArgs {
            exit_signal: sys::SIGCHLD as u64,
            ..CloneArgs::default()
        }
    }
}

/// Makes a child with `clone3`, which runs `child` and exits with its
/// result, as [`sys::spawn`] does with `fork`.
pub fn clone3(args: &CloneArgs, child: impl FnOnce() -> c_int) -> Result<sys::Pid, i32> {
    let size = size_of::<CloneArgs>() as u64;
    match call(Sys::clone3, [args as *const CloneArgs as u64, size])? {
        // SAFETY: `_exit` ends the child without running the parent's
        // atexit handlers.
        0 => unsafe { sys::_exit(child()) },
        pid => Ok(pid as sys::Pid),
    }
}

/// The events of `events`, or `POLLERR` and `POLLHUP`, that `fd` has within
/// `timeout`; 0 when none came.
pub fn poll(fd: i32, events: u32, timeout: Duration) -> u32 {
    let mut entry = [fd as u32, events];
    let limit = [timeout.as_secs(), u64::from(timeout.subsec_nanos())];
    let args = [entry.as_mut_ptr() as u64, 1, limit.as_ptr() as u64, 0, 8];
    loop {
        match call(Sys::ppoll, args) {
            Ok(_) => return entry[1] >> 16,
            Err(sys::EINTR) => {}
            Err(errno) => fail(format!("ppoll failed with error {errno}")),
        }
    }
}

/// [`poll`] for what `fd` has now.
pub fn ready(fd: i32, events: u32) -> u32 {
    poll(fd, events, Duration::ZERO)
}

pub fn pidfd_open(pid: sys::Pid, flags: u64) -> Result<i32, i32> {
    call(Sys::pidfd_open, [pid as u64, flags]).map(|fd| fd as i32)
}

/// Whether `child`, which nobody waited for, still runs.
pub fn alive(child: sys::Pid) -> bool {
    let fd = must(pidfd_open(child, 0), "pidfd_open");
    let ended = poll(fd, POLLIN, Duration::ZERO) != 0;
    close(fd);
    !ended
}

/// Sends `signal` through a pidfd, as `kill` would.
pub fn pidfd_kill(pidfd: i32, signal: c_int) -> Result<u64, i32> {
    call(Sys::pidfd_send_signal, [pidfd as u64, signal as u64, 0, 0])
}

/// The `Pid:` of `/proc/self/fdinfo/<fd>`.
pub fn fdinfo_pid(fd: i32) -> i32 {
    let path = format!("/proc/self/fdinfo/{fd}");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    text.lines()
        .find_map(|line| line.strip_prefix("Pid:")?.trim().parse().ok())
        .unwrap_or_else(|| fail(format!("no Pid in {text:?}")))
}

/// Waits until `done` says so, and fails the test when it does not within
/// [`PATIENCE`].
pub fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        if Instant::now() > deadline {
            fail(format!("{what}: not within {PATIENCE:?}"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A child that sleeps until a signal ends it.
pub fn sleeper() -> sys::Pid {
    sys::spawn(pause)
}

/// Sleeps until a signal ends the process.
pub fn pause() -> c_int {
    loop {
        // SAFETY: plain libc call.
        unsafe { sys::pause() };
    }
}

/// Kills and reaps a child.
pub fn put_down(child: sys::Pid) {
    must(
        call(Sys::kill, [child as u64, sys::SIGKILL as u64]),
        "kill a child",
    );
    sys::wait(child);
}

/// Has the calling child killed when its parent ends, which a test that
/// fails does without putting it down.
pub fn end_with_parent() {
    const PR_SET_PDEATHSIG: u64 = 1;
    must(call(Sys::prctl, [PR_SET_PDEATHSIG, 9, 0, 0, 0]), "prctl");
}

pub fn close(fd: i32) {
    // SAFETY: the caller is done with the descriptor.
    unsafe { sys::close(fd) };
}

/// Memory that the children of the caller share with it: `N` counters.
pub fn shared<const N: usize>() -> &'static [AtomicU64; N] {
    extern "C" {
        fn mmap(
            at: *mut c_void,
            len: usize,
            prot: c_int,
            flags: c_int,
            fd: c_int,
            off: i64,
        ) -> *mut c_void;
    }
    const PROT_READ_WRITE: c_int = 3;
    const MAP_SHARED_ANONYMOUS: c_int = 0x21;
    let len = size_of::<[AtomicU64; N]>();
    // SAFETY: a new mapping, which is never unmapped. It starts zeroed,
    // aligned to a page.
    unsafe {
        let at = mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ_WRITE,
            MAP_SHARED_ANONYMOUS,
            -1,
            0,
        );
        if at as isize == -1 {
            fail(format!("mmap failed with error {}", sys::errno()));
        }
        &*at.cast()
    }
}

/// Counts in `counter` without end.
pub fn count(counter: &AtomicU64) -> c_int {
    loop {
        counter.fetch_add(1, Ordering::Relaxed);
        std::hint::spin_loop();
    }
}

/// Waits until `counter` goes up.
pub fn until_counted(what: &str, counter: &AtomicU64) {
    let before = counter.load(Ordering::Relaxed);
    until(what, || counter.load(Ordering::Relaxed) > before);
}

/// Whether `counter` stays as it is for a while.
pub fn stands(counter: &AtomicU64) -> bool {
    let before = counter.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(30));
    counter.load(Ordering::Relaxed) == before
}
