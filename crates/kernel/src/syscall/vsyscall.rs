//! The page through which programs of `x86_64` told the time before there was a
//! vDSO, at an address of the kernel half that is the same everywhere. glibc
//! 2.12, that of CentOS 6, still jumps there for `time`. Nothing is mapped, so
//! the jump faults, and the fault makes the call that the address stands for
//! and returns as a `ret` would.

use core::sync::atomic::{AtomicBool, Ordering};

use abi::{Errno, Signal, Sysno};

use super::{measured, sched, seccomp, time, Result};
use crate::{
    arch::{TrapFrame, UserFrame},
    cmdline,
    exec::HOST_PERSONALITY,
    log,
    mm::{PAGE_SIZE, USER_END},
    process::{
        current,
        signal::{self, SEGV_MAPERR, SI_KERNEL},
    },
    uaccess,
};

const PAGE: u64 = 0xffff_ffff_ff60_0000;
/// The error code of a page fault for a write of a program.
const USER_WRITE: u64 = 6;

/// `vsyscall=none` on the command line: nothing is there.
static IS_OFF: AtomicBool = AtomicBool::new(false);

pub(crate) fn init() {
    match cmdline::value("vsyscall") {
        Some("none") => IS_OFF.store(true, Ordering::Relaxed),
        Some("emulate") => log!(
            Warning,
            "vsyscall=emulate is vsyscall=xonly here: programs cannot read the page"
        ),
        _ => {}
    }
}

/// The address of the page, if programs may jump there.
pub(crate) fn page() -> Option<u64> {
    (!IS_OFF.load(Ordering::Relaxed)).then_some(PAGE)
}

/// Makes the call that the program at `frame` asks for if it jumped into the
/// page, or raises the signal for what is wrong with it. Reports whether it
/// did either.
pub(crate) fn jumped(frame: &mut TrapFrame, address: u64) -> bool {
    let is_there = page() == Some(address & !(PAGE_SIZE as u64 - 1));
    if !is_there || frame.rip != address || current().thread().is_translated() {
        return false;
    }
    match call(frame) {
        Ok(()) => {}
        Err(Wrong::Pointer(pointer)) => {
            frame.error_code = USER_WRITE;
            signal::force(signal::info_fault(Signal::SIGSEGV, SEGV_MAPERR, pointer));
        }
        Err(Wrong::Call) => signal::force(signal::info(Signal::SIGSEGV, SI_KERNEL)),
    }
    true
}

/// Why there is a signal and no way back.
enum Wrong {
    /// The program wants the result past the end of its addresses.
    Pointer(u64),
    Call,
}

impl From<Errno> for Wrong {
    fn from(_: Errno) -> Wrong {
        Wrong::Call
    }
}

fn call(frame: &mut TrapFrame) -> core::result::Result<(), Wrong> {
    let entry = frame.rip;
    let (sysno, pointers) = match entry - PAGE {
        0 => (Sysno::gettimeofday, 2),
        0x400 => (Sysno::time, 1),
        0x800 => (Sysno::getcpu, 2),
        _ => return Err(Wrong::Call),
    };
    let back: u64 = uaccess::read(frame.rsp)?;
    let arguments = [frame.rdi, frame.rsi];
    if let Some(&pointer) = arguments[..pointers].iter().find(|&&at| at >= USER_END) {
        return Err(Wrong::Pointer(pointer));
    }

    let number = HOST_PERSONALITY.syscall_number(sysno).map(u64::from);
    let number = number.expect("a call of x86_64");
    frame.set_syscall_number(number);
    frame.begin_call();
    let runs = seccomp::check(HOST_PERSONALITY, frame);
    // A tracer may have it make no call, but neither another nor from
    // elsewhere.
    if runs && frame.syscall_number() != number || frame.rip != entry {
        signal::die(frame, signal::info(Signal::SIGSYS, SI_KERNEL));
    }
    frame.set_syscall_number(u64::MAX);
    if runs {
        frame.set_return(run(sysno, frame)?);
    } else {
        // There is no instruction to go back to for the call to start over.
        current().thread().take_restart();
    }

    // The CPU would fault in the kernel for an address that is not canonical.
    if ((back << 16) as i64 >> 16) as u64 != back {
        return Err(Wrong::Call);
    }
    frame.rip = back;
    frame.rsp = frame.rsp.wrapping_add(8);
    Ok(())
}

/// The third argument of `getcpu` says nothing, and what the register has is
/// the program's.
fn run(sysno: Sysno, frame: &TrapFrame) -> Result {
    let args = [frame.rdi, frame.rsi, 0, 0, 0, 0];
    measured(abi::Syscall { sysno, args }, |_| match sysno {
        Sysno::gettimeofday => time::gettimeofday(args[0], args[1]),
        Sysno::time => time::time(args[0]),
        _ => sched::getcpu(args[0], args[1]),
    })
}
