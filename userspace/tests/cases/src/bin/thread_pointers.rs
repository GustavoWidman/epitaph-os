//! The thread pointer that `clone` and `clone3` give a child. On x86_64 it
//! has to be a user address, and any other fails with `EPERM` before there is
//! a child: the CPU faults if the kernel loads one that is not canonical. On
//! aarch64 it is any value.

use std::ffi::c_int;

use cases::identity::expect;
use cases::raw::{call, Sys};
use cases::supervise::{clone3, CloneArgs};
use cases::sys;

const CLONE_SETTLS: u64 = 0x8_0000;
const EPERM: i32 = 1;

/// The last address of a program on x86_64 with four levels of page tables.
const LAST: u64 = (1 << 47) - 4096 - 1;
/// Where the addresses of programs end with five.
const END: u64 = (1 << 56) - 4096;

const OF_USER: [u64; 3] = [0, 4096, LAST];
/// Addresses that no program has on x86_64, whatever the levels. The second
/// and the third are not canonical either.
const PAST_USER: [u64; 5] = [END, 1 << 56, 1 << 63, 0xffff_8000_0000_0000, u64::MAX];

#[cfg(target_arch = "x86_64")]
fn thread_pointer() -> u64 {
    const ARCH_GET_FS: u64 = 0x1003;
    let mut pointer = 0u64;
    match call(Sys::arch_prctl, [ARCH_GET_FS, &raw mut pointer as u64]) {
        Ok(_) => pointer,
        Err(_) => !0,
    }
}

#[cfg(target_arch = "aarch64")]
fn thread_pointer() -> u64 {
    let pointer;
    // SAFETY: the register only names the thread's own data.
    unsafe {
        std::arch::asm!("mrs {}, tpidr_el0", out(reg) pointer, options(nomem, nostack, preserves_flags))
    };
    pointer
}

fn with_clone(tls: u64) -> Result<sys::Pid, i32> {
    let flags = CLONE_SETTLS | sys::SIGCHLD as u64;
    let args = match cfg!(target_arch = "x86_64") {
        true => [flags, 0, 0, 0, tls],
        false => [flags, 0, 0, tls, 0],
    };
    match call(Sys::clone, args)? {
        // SAFETY: ends the child, which has no thread data, at once.
        0 => unsafe { sys::_exit(c_int::from(thread_pointer() == tls)) },
        pid => Ok(pid as sys::Pid),
    }
}

fn with_clone3(tls: u64) -> Result<sys::Pid, i32> {
    let args = CloneArgs {
        flags: CLONE_SETTLS,
        tls,
        ..CloneArgs::fork()
    };
    clone3(&args, || c_int::from(thread_pointer() == tls))
}

fn main() {
    for (name, start) in [
        ("clone", with_clone as fn(u64) -> Result<sys::Pid, i32>),
        ("clone3", with_clone3),
    ] {
        // 1 from a child that has the pointer it was to get.
        let outcome = |tls| start(tls).map(|child| sys::exit_code(sys::wait(child)));
        for tls in OF_USER {
            expect(outcome(tls), Ok(Some(1)), &format!("{name} with {tls:#x}"));
        }
        let past = match cfg!(target_arch = "x86_64") {
            true => Err(EPERM),
            false => Ok(Some(1)),
        };
        for tls in PAST_USER {
            expect(outcome(tls), past, &format!("{name} with {tls:#x}"));
        }
        // SAFETY: plain libc call.
        let left = unsafe { sys::waitpid(-1, std::ptr::null_mut(), 0) };
        expect(left, -1, "a child that nobody was told of");
    }
}
