//! Calls made on the translator's own behalf.
use abi::{CloneFlags, Personality, Sysno};
use core::fmt::{self, Write};
use epitaph::{call, Result};

pub const HOST: Personality = if cfg!(target_arch = "aarch64") {
    Personality::LinuxAarch64
} else {
    Personality::LinuxX86_64
};

pub const PAGE: usize = 4096;
pub const READ: u64 = 1;
pub const WRITE: u64 = 2;
pub const EXEC: u64 = 4;
const PRIVATE_ANONYMOUS: u64 = 0x22;

pub fn map(size: usize, protection: u64) -> Result<usize> {
    let args = [0, size as u64, protection, PRIVATE_ANONYMOUS, u64::MAX, 0];
    // SAFETY: a fresh mapping cannot replace any existing allocation.
    unsafe { call(number(Sysno::mmap), args) }.map(|v| v as usize)
}

/// Gives this thread a table of descriptors of its own, with those that it
/// has.
pub fn separate_descriptors() -> bool {
    let args = [CloneFlags::CLONE_FILES.0, 0, 0, 0, 0, 0];
    // SAFETY: the call takes no memory.
    unsafe { call(number(Sysno::unshare), args) }.is_ok()
}

pub const fn number(op: Sysno) -> u64 {
    HOST.syscall_number(op).unwrap() as u64
}

// A failed guest frame must terminate with the signal's wait status.
// Forced synchronous faults also reset a blocked signal to SIG_DFL.
pub fn fatal(signo: i32, address: u64) -> ! {
    let action = [0u64; 4];
    let mask = 1u64 << (signo - 1);
    // SAFETY: the action and signal set live through the calls. The
    // remaining calls take only kernel identifiers and signal numbers.
    unsafe {
        let _ = call(
            number(Sysno::rt_sigaction),
            [signo as u64, action.as_ptr() as u64, 0, 8, 0, 0],
        );
        if signo == 6 {
            let _ = call(
                number(Sysno::rt_sigprocmask),
                [1, &raw const mask as u64, 0, 8, 0, 0],
            );
            if let (Ok(pid), Ok(tid)) = (
                call(number(Sysno::getpid), [0; 6]),
                call(number(Sysno::gettid), [0; 6]),
            ) {
                let _ = call(number(Sysno::tgkill), [pid, tid, 6, 0, 0, 0]);
            }
        }
    }
    // A filter may prohibit tgkill. A forced fault still goes through
    // signal selection, including tracing and core dump policy.
    let _ = epitaph::translation::signal(Some(&crate::signal::fault(11, address)), 0);
    exit(128 + signo as u64)
}

pub fn exit(status: u64) -> ! {
    // SAFETY: exit_group takes a status and terminates the process.
    unsafe {
        let _ = call(number(Sysno::exit_group), [status, 0, 0, 0, 0, 0]);
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("brk #0", options(noreturn));
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("ud2", options(noreturn));
    }
}

struct Stderr;
impl Write for Stderr {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let args = [2, s.as_ptr() as u64, s.len() as u64, 0, 0, 0];
        // SAFETY: write reads the borrowed string before returning.
        unsafe { call(number(Sysno::write), args) }.map_err(|_| fmt::Error)?;
        Ok(())
    }
}

pub fn log(args: fmt::Arguments<'_>) {
    let _ = Stderr.write_fmt(args);
}

#[cfg(target_arch = "aarch64")]
pub fn counter() -> u64 {
    let ticks: u64;
    // SAFETY: Epitaph enables EL0 access to the virtual counter.
    unsafe {
        core::arch::asm!("mrs {}, cntvct_el0",out(reg) ticks,options(nostack,nomem));
    }
    ticks
}

#[cfg(target_arch = "x86_64")]
pub fn counter() -> u64 {
    const MONOTONIC: u64 = 1;
    let time = crate::vdso::clock(MONOTONIC).unwrap();
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}
