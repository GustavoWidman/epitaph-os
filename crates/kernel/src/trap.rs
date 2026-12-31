//! What follows an entry from user space, on any architecture: system
//! calls, page faults, fatal exceptions, and the work on the way back:
//! rescheduling and signals.

use abi::Signal;

use crate::{
    arch::{Arch, Cpu, CurrentArch, TrapFrame, User},
    cgroup::memory::{self, Holds, Waited},
    mm::{
        user::{Access, Fault},
        VirtAddr, USER_END,
    },
    perf,
    process::{
        self, rseq,
        signal::{self, Restart, BUS_ADRERR, SEGV_ACCERR, SEGV_MAPERR},
        trace, work, FaultFrom,
    },
    profile::{self, Work},
    sched,
};

pub(crate) fn syscall(frame: &mut TrapFrame) {
    CurrentArch::cpu().enable_interrupts();
    let restart = crate::syscall::dispatch(frame);
    exit_to_user(frame, restart, true);
}

/// A fault on a user address from user mode: resolved through the address
/// space, or a signal.
pub(crate) fn user_page_fault(frame: &mut TrapFrame, address: u64, access: Access) {
    CurrentArch::cpu().enable_interrupts();
    let resolved = if address < USER_END {
        memory::within_limits(|| {
            profile::measure(Work::PAGE_FAULT, || {
                process::with_thread(|thread| {
                    process::with_mm(|mm| {
                        mm.fault(thread, VirtAddr::new(address), access, FaultFrom::User)
                    })
                })
            })
        })
    } else if access == Access::Execute && CurrentArch::enter_vsyscall(frame, address) {
        Ok(())
    } else {
        Err(Fault::Unmapped)
    };
    let fault = match resolved {
        Ok(()) => None,
        // The thread faults again, and then there is a page for it, unless it
        // ends first.
        Err(Fault::OutOfMemory) if memory::wait_for_some(Holds::Nothing) != Waited::Never => None,
        Err(Fault::Bus | Fault::Missing) => Some((Signal::SIGBUS, BUS_ADRERR)),
        Err(Fault::OutOfMemory) => Some((Signal::SIGKILL, signal::SI_KERNEL)),
        Err(Fault::Unmapped) => Some((Signal::SIGSEGV, SEGV_MAPERR)),
        Err(Fault::Forbidden) => Some((Signal::SIGSEGV, SEGV_ACCERR)),
    };
    if let Some((signal, code)) = fault {
        signal::fault(frame, signal::info_fault(signal, code, address));
    }
    return_to_user(frame);
}

/// An exception user code cannot continue from without help: raises
/// `signal` with `code` for the fault at `address`. `SI_KERNEL` says that
/// there is no address.
pub(crate) fn user_exception(frame: &mut TrapFrame, signal: Signal, code: i32, address: u64) {
    CurrentArch::cpu().enable_interrupts();
    let address = if code == signal::SI_KERNEL {
        0
    } else {
        address
    };
    signal::fault(frame, signal::info_fault(signal, code, address));
    return_to_user(frame);
}

/// The way back to user mode from an interrupt or exception.
pub(crate) fn return_to_user(frame: &mut TrapFrame) {
    exit_to_user(frame, None, false);
}

/// The way of a thread that another kernel left, which was in a call if there
/// is a `restart`.
pub(crate) fn go_on(frame: &mut TrapFrame, restart: Option<Restart>) {
    let from_call = restart.is_some();
    exit_to_user(frame, restart, from_call);
}

/// The last steps before user mode: switches away while the time slice is
/// over, stops while the task's groups have no time left, takes signals and
/// restarts an interrupted system call, and returns with interrupts masked so
/// nothing new can come up before the return. `from_call` says that the thread
/// leaves a system call.
fn exit_to_user(frame: &mut TrapFrame, mut restart: Option<Restart>, mut from_call: bool) {
    // A restartable section of code makes no system calls.
    let from_code = !from_call;
    loop {
        CurrentArch::cpu().disable_interrupts();
        if sched::is_wanted_back() {
            CurrentArch::cpu().enable_interrupts();
            sched::before_user_mode();
            continue;
        }
        let notified = sched::with_current(|task| {
            let thread = task.user().expect("only a user task returns to user mode");
            thread.take_notify() || from_code && thread.rseq.was_switched()
        });
        if !notified && restart.is_none() {
            return;
        }
        // The call is over, or there was none.
        process::with_thread(|thread| thread.is_in_call(false));
        CurrentArch::cpu().enable_interrupts();
        let left_call = core::mem::take(&mut from_call);
        if trace::is_involved() {
            trace::relax(frame);
            if left_call {
                trace::leave_call(frame, &mut restart);
            }
        }
        work::run();
        perf::tidy();
        // What cannot be settled waits until the group uses more.
        let _ = memory::settle(Holds::Nothing);
        let again = signal::deliver(frame, restart.take());
        process::with_thread(|thread| thread.is_in_call(true));
        if let Some(call) = again {
            // Here, so that one that is interrupted once more comes round.
            restart = crate::syscall::make_again(frame, call);
        }
        rseq::settle(frame, from_code);
        trace::tense(frame);
    }
}
