//! Calls made on the translator's own behalf.
use abi::{Personality, Sysno};
use core::fmt::{self, Write};
use epitaph::{call, Result};

const HOST: Personality = if cfg!(target_arch = "aarch64") {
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

pub const fn number(op: Sysno) -> u64 {
    HOST.syscall_number(op).unwrap() as u64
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
