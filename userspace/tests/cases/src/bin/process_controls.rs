//! `prctl` names the thread, reports and sets dumpability and kills a child
//! whose parent ends; the thread runs on a CPU its affinity holds, and the
//! id calls describe root;
//! `close_range` closes or marks a range of descriptors.

use std::ffi::{c_char, c_int, c_long, c_ulong, c_void};
use std::fs;
use std::io;

use cases::fail;
use cases::sys::{self, SIGKILL};

const PR_SET_PDEATHSIG: c_int = 1;
const PR_GET_PDEATHSIG: c_int = 2;
const PR_GET_DUMPABLE: c_int = 3;
const PR_SET_DUMPABLE: c_int = 4;
const PR_SET_NAME: c_int = 15;
const PR_GET_NAME: c_int = 16;
const SYS_CLOSE_RANGE: c_long = 436;
const CLOSE_RANGE_CLOEXEC: c_ulong = 4;
const F_GETFD: c_int = 1;
const FD_CLOEXEC: c_int = 1;
const EBADF: i32 = 9;

extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
    fn sched_getaffinity(pid: c_int, size: usize, mask: *mut u64) -> c_int;
    fn sched_getcpu() -> c_int;
    fn getresuid(real: *mut u32, effective: *mut u32, saved: *mut u32) -> c_int;
    fn syscall(number: c_long, ...) -> c_long;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn dup(fd: c_int) -> c_int;
    fn usleep(micros: u32) -> c_int;
}

fn check(result: c_int, what: &str) -> c_int {
    if result < 0 {
        fail(format!("{what} failed: {}", io::Error::last_os_error()));
    }
    result
}

fn names_itself() {
    let mut name = [0u8; 16];
    // SAFETY: the name is NUL-terminated and `name` has the 16 bytes
    // PR_GET_NAME writes.
    unsafe {
        check(
            prctl(PR_SET_NAME, c"renamed-thread-x".as_ptr()),
            "PR_SET_NAME",
        );
        check(
            prctl(PR_GET_NAME, name.as_mut_ptr().cast::<c_char>()),
            "PR_GET_NAME",
        );
    }
    if &name != b"renamed-thread-\0" {
        fail(format!(
            "PR_GET_NAME gave {:?}",
            String::from_utf8_lossy(&name)
        ));
    }
    let comm = fs::read_to_string("/proc/self/comm").unwrap_or_default();
    if comm != "renamed-thread-\n" {
        fail(format!("/proc/self/comm reads {comm:?} after PR_SET_NAME"));
    }
}

fn dumpable() {
    // SAFETY: plain prctl calls without pointers.
    unsafe {
        if prctl(PR_GET_DUMPABLE) != 1 {
            fail("a new process is not dumpable");
        }
        check(prctl(PR_SET_DUMPABLE, 0 as c_ulong), "PR_SET_DUMPABLE 0");
        if prctl(PR_GET_DUMPABLE) != 0 {
            fail("PR_SET_DUMPABLE 0 left the process dumpable");
        }
        check(prctl(PR_SET_DUMPABLE, 1 as c_ulong), "PR_SET_DUMPABLE 1");
        if prctl(PR_SET_DUMPABLE, 2 as c_ulong) != -1 {
            fail("PR_SET_DUMPABLE 2 succeeded");
        }
    }
}

/// A grandchild that asked for SIGKILL when its parent ends dies with it,
/// before it can write to the pipe its grandparent reads.
fn death_signal() {
    let (report_read, report_write) = sys::pipe_pair();
    let (ready_read, ready_write) = sys::pipe_pair();
    let parent = sys::spawn(|| {
        sys::spawn(|| {
            let mut signal: c_int = -1;
            // SAFETY: `signal` is a valid out pointer.
            unsafe {
                check(
                    prctl(PR_SET_PDEATHSIG, SIGKILL as c_ulong),
                    "PR_SET_PDEATHSIG",
                );
                check(prctl(PR_GET_PDEATHSIG, &mut signal), "PR_GET_PDEATHSIG");
            }
            if signal != SIGKILL {
                let _ = sys::write_all(report_write, b"PR_GET_PDEATHSIG disagrees");
                return 1;
            }
            let _ = sys::write_all(ready_write, b"r");
            // SAFETY: a plain sleep.
            unsafe { usleep(2_000_000) };
            let _ = sys::write_all(report_write, b"survived its parent");
            0
        });
        let mut byte = 0u8;
        // SAFETY: `byte` has room for the one byte read.
        unsafe { sys::read(ready_read, (&raw mut byte).cast::<c_void>(), 1) };
        0
    });
    // SAFETY: closing this process's copies of the write ends.
    unsafe {
        sys::close(report_write);
        sys::close(ready_write);
    }
    sys::wait(parent);
    let report = sys::read_to_end(report_read).unwrap_or_default();
    if !report.is_empty() {
        fail(format!(
            "the grandchild with PR_SET_PDEATHSIG: {}",
            String::from_utf8_lossy(&report)
        ));
    }
}

fn cpu_and_root() {
    let mut mask = [0u64; 2];
    // SAFETY: `mask` has the 16 bytes passed.
    let got = unsafe { sched_getaffinity(0, 16, mask.as_mut_ptr()) };
    check(got, "sched_getaffinity");
    if mask[0] & 1 == 0 {
        fail(format!("sched_getaffinity mask {:#x} lacks CPU 0", mask[0]));
    }
    // SAFETY: no arguments.
    let cpu = unsafe { sched_getcpu() };
    let allowed = usize::try_from(cpu)
        .ok()
        .filter(|&cpu| cpu < 128)
        .is_some_and(|cpu| mask[cpu / 64] & (1 << (cpu % 64)) != 0);
    if !allowed {
        fail(format!(
            "sched_getcpu returned {cpu}, outside the affinity mask {:#x}{:016x}",
            mask[1], mask[0]
        ));
    }
    let mut ids = [7u32; 3];
    // SAFETY: each pointer names one element of `ids`.
    unsafe {
        let [real, effective, saved] = &mut ids;
        check(getresuid(real, effective, saved), "getresuid");
    }
    if ids != [0, 0, 0] {
        fail(format!("getresuid gave {ids:?}"));
    }
}

fn close_range() {
    // SAFETY: descriptor calls on descriptors this test opens.
    unsafe {
        let first = check(dup(0), "dup");
        let second = check(dup(0), "dup");
        let marked = check(dup(0), "dup");
        check(
            syscall(
                SYS_CLOSE_RANGE,
                marked as c_ulong,
                marked as c_ulong,
                CLOSE_RANGE_CLOEXEC,
            ) as c_int,
            "close_range with CLOSE_RANGE_CLOEXEC",
        );
        if fcntl(marked, F_GETFD) & FD_CLOEXEC == 0 {
            fail("CLOSE_RANGE_CLOEXEC did not set FD_CLOEXEC");
        }
        check(
            syscall(
                SYS_CLOSE_RANGE,
                first as c_ulong,
                second as c_ulong,
                0 as c_ulong,
            ) as c_int,
            "close_range",
        );
        for fd in [first, second] {
            if fcntl(fd, F_GETFD) != -1 || sys::errno() != EBADF {
                fail(format!("close_range left descriptor {fd} open"));
            }
        }
        sys::close(marked);
    }
}

fn main() {
    names_itself();
    dumpable();
    death_signal();
    cpu_and_root();
    close_range();
}
