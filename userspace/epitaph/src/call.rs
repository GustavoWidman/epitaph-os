//! How calls are made.

use abi::native::Place;

use super::{Error, Result};

#[cfg(target_arch = "aarch64")]
mod linux {
    pub const CLOSE: u64 = 57;
    pub const MUNMAP: u64 = 215;
}

#[cfg(target_arch = "x86_64")]
mod linux {
    pub const CLOSE: u64 = 3;
    pub const MUNMAP: u64 = 11;
}

/// # Safety
///
/// What the call does to the memory of the program is sound.
#[inline]
pub unsafe fn call(number: u64, args: [u64; 6]) -> Result<u64> {
    let [a0, a1, a2, a3, a4, a5] = args;
    let result: u64;
    // SAFETY: the caller's promise.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") number,
            inlateout("x0") a0 => result,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            options(nostack),
        );
    }
    // SAFETY: the caller's promise.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") number => result,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    match result as i64 {
        error @ -4095..=-1 => Err(Error(-error as i32)),
        _ => Ok(result),
    }
}

/// Ends the queue `fd`, whose memory is at `place`.
pub fn close(fd: i32, place: Place) {
    // SAFETY: both belong to a queue that nobody has any more. There is
    // nothing to do if it fails.
    unsafe {
        let _ = call(linux::CLOSE, [fd as u64, 0, 0, 0, 0, 0]);
        let _ = call(linux::MUNMAP, [place.base, place.len, 0, 0, 0, 0]);
    }
}
