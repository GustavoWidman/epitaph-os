//! What follows an entry from user space, on any architecture: system
//! calls, page faults, fatal exceptions, and the checks on the way back.

use core::sync::atomic::Ordering;

use abi::Signal;

use crate::{
    arch::{Arch, Cpu, CurrentArch, TrapFrame, UserFrame},
    kprintln,
    mm::{
        user::{Access, Fault},
        VirtAddr, USER_END,
    },
    percpu,
    process::{self, ExitStatus},
    sched,
};

pub(crate) fn syscall(frame: &mut TrapFrame) {
    CurrentArch::cpu().enable_interrupts();
    crate::syscall::dispatch(frame);
    return_to_user(frame);
}

/// A fault on a user address from user mode: resolved through the address
/// space, or fatal.
pub(crate) fn user_page_fault(frame: &mut TrapFrame, address: u64, access: Access) {
    CurrentArch::cpu().enable_interrupts();
    let resolved = if address < USER_END {
        let mm = process::current().thread().mm();
        mm.with(|space| space.handle_fault(VirtAddr::new(address), access))
    } else {
        Err(Fault::Unmapped)
    };
    match resolved {
        Ok(()) => return_to_user(frame),
        Err(Fault::Bus) => kill(frame, Signal::SIGBUS, Some(address)),
        Err(Fault::OutOfMemory) => kill(frame, Signal::SIGKILL, Some(address)),
        Err(Fault::Unmapped | Fault::Forbidden) => kill(frame, Signal::SIGSEGV, Some(address)),
    }
}

/// An exception user code cannot continue from. Until signals are
/// delivered, it ends the process.
pub(crate) fn user_exception(frame: &mut TrapFrame, signal: Signal, address: Option<u64>) -> ! {
    CurrentArch::cpu().enable_interrupts();
    kill(frame, signal, address)
}

fn kill(frame: &TrapFrame, signal: Signal, address: Option<u64>) -> ! {
    let pid = process::current().process().pid();
    let name = Signal::ALL
        .iter()
        .find(|&&(_, value)| value == signal)
        .map_or("?", |&(name, _)| name);
    match address {
        Some(address) => kprintln!(
            "Epitaph process killed pid={pid} signal={name} ip={:#x} addr={address:#x}",
            frame.pc()
        ),
        None => kprintln!(
            "Epitaph process killed pid={pid} signal={name} ip={:#x}",
            frame.pc()
        ),
    }
    process::exit(ExitStatus::Killed(signal))
}

/// The last step before user mode: switches away while the time slice is
/// over (signal delivery will join it here), and returns with interrupts
/// masked so nothing new can come up before the return.
pub(crate) fn return_to_user(_frame: &mut TrapFrame) {
    loop {
        CurrentArch::cpu().disable_interrupts();
        if !percpu::this().need_resched.load(Ordering::Relaxed) {
            return;
        }
        CurrentArch::cpu().enable_interrupts();
        sched::reschedule_if_needed();
    }
}
