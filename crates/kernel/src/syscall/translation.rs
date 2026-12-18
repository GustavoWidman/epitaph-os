//! The calls of a program for another architecture and of the translator that
//! runs it, which [`abi::native::translation`] describes.

use abi::{
    native::{
        translation::{
            Delivery, FAILS, NO_CALL, PROGRAM, REPEATS, RESTORE, RESUMES, SIGNAL, THREAD,
        },
        CALL,
    },
    Errno, MapFlags, Personality, Pod, Siginfo, Syscall, Sysno,
};
use cred::{Capability, UserNs};

use super::{handle, has_number, interruption, measured, seccomp, signal as signal_calls, Result};
use crate::{
    arch::{TrapFrame, UserFrame},
    exec::HOST_PERSONALITY,
    process::{
        self, current,
        signal::{self, CallFate, Restart},
        trace::{self, LIMITED, TRANSLATED},
        with_thread, Thread,
    },
    uaccess,
};

/// [`super::dispatch`] for a thread that runs a translator.
#[inline(never)]
pub(super) fn dispatch(frame: &mut TrapFrame, work: u8) -> Option<Restart> {
    let number = frame.syscall_number();
    let is_for_program = number & PROGRAM == PROGRAM;
    with_thread(|thread| thread.translation.begin_call(is_for_program));
    if is_for_program {
        return call_for_program(frame, number & !PROGRAM, work);
    }
    if work != TRANSLATED {
        frame.begin_call();
        if !trace::enter_call(frame) || !has_number(frame) {
            return current().thread().take_restart();
        }
    }
    let number = frame.syscall_number();
    let args = frame.syscall_args();
    let is_limited = work & LIMITED != 0;
    let result = match number {
        THREAD => set_area(args[0]),
        SIGNAL => take_signal(frame, args[0], args[1], args[2]),
        RESTORE => leave_handler(args[0], args[1], args[2]),
        _ if number & CALL != 0 => match is_limited {
            true => Err(Errno::EPERM),
            false => crate::native::call(number, args),
        },
        _ => HOST_PERSONALITY
            .decode_syscall(number, args)
            .and_then(|call| match call.sysno {
                // The heap is the program's.
                Sysno::brk => Ok(0),
                _ if is_limited && !stays_inside(&call) => Err(Errno::EPERM),
                _ => measured(call, |call| handle(HOST_PERSONALITY, frame, call)),
            }),
    };
    interruption(frame, result)
}

/// Whether `call` of a translator does nothing that a filter of its program
/// could be there to prevent. The filter knows the calls of another
/// architecture, and the program may have taken the translator over.
fn stays_inside(call: &Syscall) -> bool {
    // `ARCH_SET_GS` to `ARCH_GET_GS`: the thread's own segment bases, which
    // a translator on x86_64 sets as one on aarch64 sets `TPIDR_EL0`.
    const SEGMENT_BASES: core::ops::RangeInclusive<u64> = 0x1001..=0x1004;
    match call.sysno {
        Sysno::mmap => MapFlags(call.args[3] as u32).contains(MapFlags::MAP_ANONYMOUS),
        Sysno::arch_prctl => SEGMENT_BASES.contains(&call.args[0]),
        Sysno::munmap
        | Sysno::mprotect
        | Sysno::madvise
        | Sysno::futex
        | Sysno::sched_yield
        | Sysno::gettid
        | Sysno::clock_gettime
        | Sysno::rt_sigreturn
        | Sysno::exit
        | Sysno::exit_group => true,
        _ => false,
    }
}

/// Makes call `number` as the program's ABI has it.
fn call_for_program(frame: &mut TrapFrame, number: u64, work: u8) -> Option<Restart> {
    let personality = with_thread(Thread::personality);
    frame.set_syscall_number(number);
    if work != TRANSLATED {
        frame.begin_call();
        if !trace::enter_call(frame) {
            return with_thread(Thread::take_restart);
        }
    }
    if with_thread(signal::is_due) {
        // The handler runs as if the signal had come just before the call.
        let result = Err(signal::interrupted(Restart::Always));
        return interruption(frame, result);
    }
    if work != TRANSLATED && !(seccomp::check(personality, frame) && has_number(frame)) {
        return with_thread(Thread::take_restart);
    }
    let result = personality
        .decode_syscall(frame.syscall_number(), frame.syscall_args())
        .and_then(|call| measured(call, |call| handle_for_program(personality, frame, call)));
    interruption(frame, result)
}

fn handle_for_program(personality: Personality, frame: &mut TrapFrame, call: Syscall) -> Result {
    let [new, old, sp, ..] = call.args;
    match call.sysno {
        Sysno::sigaltstack => signal_calls::sigaltstack(personality, sp, new, old),
        // They are about the registers of this CPU, or of a frame that the
        // translator made.
        Sysno::arch_prctl | Sysno::rt_sigreturn | Sysno::rseq | Sysno::ptrace => Err(Errno::ENOSYS),
        _ => handle(personality, frame, call),
    }
}

/// `install`: programs of the other architecture run under the file `fd`.
pub(crate) fn install(fd: i32) -> Result {
    process::cred().require_in(&UserNs::INITIAL, Capability::SysAdmin)?;
    let file = match fd {
        -1 => None,
        fd => Some(process::file(fd)?),
    };
    process::set_translator(file)?;
    Ok(0)
}

fn set_area(address: u64) -> Result {
    with_thread(|thread| thread.translation.set_area(address))?;
    Ok(0)
}

/// `signal`: takes the next signal for the translator of the calling thread.
fn take_signal(frame: &mut TrapFrame, delivery: u64, raised: u64, sp: u64) -> Result {
    // What is taken is gone, so there has to be a place for it.
    uaccess::write(delivery, &Delivery::zeroed())?;
    if raised != 0 {
        signal::force_for_program(uaccess::read::<Siginfo>(raised)?)?;
    }
    let restart = with_thread(|thread| {
        signal::hear(thread);
        thread.translation.take_restart()
    });
    let (handler, fate) = signal::take_for_translator(frame, sp, restart);
    let mut told = Delivery {
        call: match fate {
            None => NO_CALL,
            Some(CallFate::Fails) => FAILS,
            Some(CallFate::Repeats) => REPEATS,
            Some(CallFate::Resumes) => RESUMES,
        },
        ..Delivery::zeroed()
    };
    if let Some(handler) = &handler {
        told.info = handler.info;
        told.handler = handler.action.sa_handler;
        told.flags = handler.action.sa_flags;
        told.restorer = handler.action.sa_restorer;
        told.mask = handler.mask;
        told.altstack = handler.altstack;
        told.stack = handler.stack_top.unwrap_or(0);
    }
    uaccess::write(delivery, &told)?;
    Ok(handler.is_some().into())
}

/// `restore`: what there is to `rt_sigreturn` besides the registers.
fn leave_handler(mask: u64, altstack: u64, sp: u64) -> Result {
    signal::leave_handler(mask, uaccess::read(altstack)?, sp);
    Ok(0)
}
