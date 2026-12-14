//! The kernel maps a vDSO: `AT_SYSINFO_EHDR` points at it and
//! `/proc/self/maps` shows it as `[vdso]`. The clock libc reads through it
//! agrees with the `clock_gettime` system call, and never goes backwards
//! between threads on different CPUs. On aarch64 a handler installed
//! without `SA_RESTORER` returns through the vDSO.

use std::ffi::{c_int, c_long};
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cases::{cpu, fail};

const AT_SYSINFO_EHDR: u64 = 33;
const CLOCK_REALTIME: c_int = 0;
const CLOCK_MONOTONIC: c_int = 1;
#[cfg(target_arch = "x86_64")]
const SYS_CLOCK_GETTIME: c_long = 228;
#[cfg(target_arch = "aarch64")]
const SYS_CLOCK_GETTIME: c_long = 113;
/// How far apart the vDSO and the system call may read the realtime clock.
const REALTIME_SLACK_NS: i128 = 1_000_000;

#[repr(C)]
#[derive(Default)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

impl Timespec {
    fn nanos(&self) -> i128 {
        i128::from(self.sec) * 1_000_000_000 + i128::from(self.nsec)
    }
}

extern "C" {
    fn getauxval(kind: u64) -> u64;
    fn clock_gettime(clock: c_int, now: *mut Timespec) -> c_int;
    fn syscall(number: c_long, ...) -> c_long;
}

/// The clock as libc reads it, through the vDSO where there is one.
fn libc_now(clock: c_int) -> i128 {
    let mut now = Timespec::default();
    // SAFETY: `now` is a valid timespec.
    if unsafe { clock_gettime(clock, &mut now) } != 0 {
        fail(format!("clock_gettime({clock}) failed"));
    }
    now.nanos()
}

/// The clock as the system call reads it.
fn syscall_now(clock: c_int) -> i128 {
    let mut now = Timespec::default();
    // SAFETY: `now` is a valid timespec.
    if unsafe { syscall(SYS_CLOCK_GETTIME, clock, &mut now) } != 0 {
        fail(format!("the clock_gettime({clock}) system call failed"));
    }
    now.nanos()
}

fn main() {
    // SAFETY: plain libc call.
    if unsafe { getauxval(AT_SYSINFO_EHDR) } == 0 {
        fail("AT_SYSINFO_EHDR is missing from the auxiliary vector");
    }
    let maps = fs::read_to_string("/proc/self/maps").unwrap_or_default();
    if !maps.lines().any(|line| line.ends_with("[vdso]")) {
        fail(format!("/proc/self/maps shows no [vdso]:\n{maps}"));
    }

    for _ in 0..1000 {
        let before = syscall_now(CLOCK_MONOTONIC);
        let vdso = libc_now(CLOCK_MONOTONIC);
        let after = syscall_now(CLOCK_MONOTONIC);
        if !(before <= vdso && vdso <= after) {
            fail(format!(
                "the monotonic clock read {vdso} between system calls that read {before} and {after}"
            ));
        }
        let realtime = libc_now(CLOCK_REALTIME);
        let system = syscall_now(CLOCK_REALTIME);
        if (system - realtime).abs() > REALTIME_SLACK_NS {
            fail(format!(
                "the realtime clock read {realtime} and the system call {system}"
            ));
        }
    }

    across_cpus();
    #[cfg(target_arch = "aarch64")]
    handler_without_restorer();
}

/// Threads on every CPU read the clock in turn for a while, each checking
/// that it never reads less than the latest value any of them published.
fn across_cpus() {
    let cpus = cpu::usable();
    let latest = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicBool::new(false));
    let until = Instant::now() + Duration::from_millis(200);
    let threads: Vec<_> = cpus
        .iter()
        .map(|&on| {
            let (latest, failed) = (latest.clone(), failed.clone());
            thread::spawn(move || {
                cpu::pin(on);
                while Instant::now() < until && !failed.load(Ordering::Relaxed) {
                    let seen = latest.load(Ordering::Acquire);
                    let now = libc_now(CLOCK_MONOTONIC) as u64;
                    if now < seen {
                        eprintln!("CPU {on} read {now} after another CPU read {seen}");
                        failed.store(true, Ordering::Relaxed);
                    }
                    latest.fetch_max(now, Ordering::AcqRel);
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    if failed.load(Ordering::Relaxed) {
        fail("the monotonic clock went backwards between CPUs");
    }
}

#[cfg(target_arch = "aarch64")]
static HANDLED: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "aarch64")]
extern "C" fn handler(_signal: c_int) {
    HANDLED.store(true, Ordering::SeqCst);
}

/// Installs a handler through the raw system call, with no restorer, so the
/// kernel sends it back through `__kernel_rt_sigreturn`.
#[cfg(target_arch = "aarch64")]
fn handler_without_restorer() {
    const SYS_RT_SIGACTION: c_long = 134;
    const SIGUSR1: c_int = 10;
    #[repr(C)]
    struct KernelSigaction {
        handler: usize,
        flags: u64,
        restorer: usize,
        mask: u64,
    }
    let action = KernelSigaction {
        handler: handler as extern "C" fn(c_int) as usize,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    // SAFETY: a valid action for SIGUSR1 and an 8-byte signal set.
    let installed = unsafe {
        syscall(
            SYS_RT_SIGACTION,
            SIGUSR1,
            &action,
            std::ptr::null_mut::<KernelSigaction>(),
            8usize,
        )
    };
    if installed != 0 {
        fail("rt_sigaction failed");
    }
    // SAFETY: plain libc calls; the handler is installed.
    unsafe { cases::sys::kill(cases::sys::getpid(), SIGUSR1) };
    if !HANDLED.load(Ordering::SeqCst) {
        fail("the SIGUSR1 handler did not run");
    }
}
