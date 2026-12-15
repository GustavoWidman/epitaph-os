//! The end of threads and processes: `exit`, `exit_group`, zombies, and
//! orphans going to init.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use abi::{SigactionFlags, Signal};
use vfs::PollEvents;

use super::{
    alarm::Setting,
    current, release,
    signal::{self, CLD_DUMPED, CLD_EXITED, CLD_KILLED, SIG_IGN},
    ExitStatus, Life, Process,
};
use crate::{futex, kprintln, mm::user, sched, terminal::job};

/// `exit_group`: ends every thread of the calling process. The process
/// ends with `status` unless it is already ending with another.
pub fn exit_group(status: ExitStatus) -> ! {
    {
        let current = current();
        let process = current.process();
        {
            let mut state = process.state.lock();
            if !matches!(state.life, Life::Exiting(_) | Life::Zombie(_)) {
                state.life = Life::Exiting(status);
            }
        }
        process.resumed.wake_all();
        signal::wake_others(process, current.task());
    }
    exit_thread(status)
}

/// `exit`: ends the calling thread. The last thread to go ends the
/// process, with the group's exit status if it has one and `status`
/// otherwise, leaving a zombie for the parent.
pub fn exit_thread(status: ExitStatus) -> ! {
    {
        let current = current();
        let thread = current.thread();
        let process = thread.process().clone();
        let mm = thread.resources.lock().mm.clone();
        let clear_child_tid = thread.clear_child_tid.swap(0, Ordering::Relaxed);
        if let (Some(mm), true) = (&mm, clear_child_tid != 0) {
            let cleared = mm.with(|space| {
                space.copy_to_user(
                    crate::mm::VirtAddr::new(clear_child_tid),
                    &0u32.to_ne_bytes(),
                )
            });
            if cleared.is_ok() {
                futex::wake_address(mm, clear_child_tid, 1);
            }
        }
        thread.finish_vfork();
        let released = {
            let mut resources = thread.resources.lock();
            (
                resources.mm.take(),
                resources.files.take(),
                resources.fs.take(),
            )
        };
        user::deactivate();
        drop((released, mm));

        let last = process.remove_thread(current.task(), thread);
        thread.finish_end();
        let counted = thread.counted.lock().take();
        if last {
            *process.counted.lock() = counted;
        }
        process.thread_exited.wake_all();
        if last {
            let status = match process.life() {
                Life::Exiting(status) => status,
                _ => status,
            };
            become_zombie(&process, status);
        }
    }
    sched::exit()
}

/// The last thread of `process` has gone: hands its children on, gives its terminal up if it led a session, and tells the parent.
fn become_zombie(process: &Arc<Process>, status: ExitStatus) {
    if process.pid == 1 {
        kprintln!("Epitaph init exited status={status}");
    }
    // The timer holds the process until it is taken back.
    process.set_alarm(Setting::default());
    let children = {
        let mut family = process.family.lock();
        family.closed = true;
        core::mem::take(&mut family.children)
    };
    job::process_ends(process, &children);
    for child in &children {
        let death_signal = child.controls.death_signal.load(Ordering::Relaxed);
        if death_signal != 0 {
            // As if the parent sent it, as Linux reports it.
            let uid = process.cred().uid;
            let info = signal::info_from(Signal(death_signal), signal::SI_USER, process.pid, uid);
            let _ = signal::send_process(child, info);
        }
    }
    if !children.is_empty() {
        adopt(process, children);
    }
    process.state.lock().life = Life::Zombie(status);
    process.ended.notify(PollEvents::IN | PollEvents::RDNORM);

    let (parent, exit_signal) = {
        let family = process.family.lock();
        (family.parent.upgrade(), family.exit_signal)
    };
    match parent {
        Some(parent) => tell(&parent, process, exit_signal, status),
        None => release(process),
    }
}

/// Tells `parent` that its child `process` has ended. One that ignores
/// `SIGCHLD` gets no zombie to reap.
fn tell(
    parent: &Arc<Process>,
    process: &Arc<Process>,
    exit_signal: Option<Signal>,
    status: ExitStatus,
) {
    let action = parent.signal_handlers().action(Signal::SIGCHLD);
    let ignores = action.sa_handler == SIG_IGN;
    let reaps_itself = exit_signal == Some(Signal::SIGCHLD)
        && (ignores || action.sa_flags & SigactionFlags::SA_NOCLDWAIT.0 != 0);
    if let Some(exit_signal) = exit_signal {
        if !(exit_signal == Signal::SIGCHLD && ignores) {
            let _ = signal::send_process(parent, child_info(process, exit_signal, status));
        }
    }
    if reaps_itself && parent.family.lock().remove(process) {
        release(process);
    }
    parent.child_events.wake_all();
}

/// The `siginfo_t` a parent gets when `child` ends.
fn child_info(child: &Process, signal: Signal, status: ExitStatus) -> abi::Siginfo {
    let (code, value) = match status {
        ExitStatus::Exited(code) => (CLD_EXITED, i32::from(code)),
        ExitStatus::Killed { signal, core } => {
            (if core { CLD_DUMPED } else { CLD_KILLED }, signal.0 as i32)
        }
    };
    signal::info_child(signal, code, child.pid, child.cred().uid, value)
}

/// Gives the `orphans` of `process` a new parent, the nearest process above
/// it that takes orphans or else init, and tells that one of those that have
/// already ended.
fn adopt(process: &Process, orphans: Vec<Arc<Process>>) {
    let Some(init) = super::find(1) else {
        return;
    };
    let mut above = process.parent();
    let reaper = loop {
        let reaper = above
            .filter(|above| above.pid != init.pid)
            .unwrap_or_else(|| init.clone());
        let takes = reaper.pid == init.pid || reaper.controls.subreaper.load(Ordering::Relaxed);
        if takes {
            for orphan in &orphans {
                let mut family = orphan.family.lock();
                family.parent = Arc::downgrade(&reaper);
                family.exit_signal = Some(Signal::SIGCHLD);
            }
            let mut family = reaper.family.lock();
            if !family.closed || reaper.pid == init.pid {
                family.children.extend(orphans.iter().cloned());
                break reaper.clone();
            }
        }
        above = reaper.parent();
    };
    for orphan in &orphans {
        // One that ends from here on sees its new parent and tells it.
        if let Life::Zombie(status) = orphan.life() {
            tell(&reaper, orphan, Some(Signal::SIGCHLD), status);
        }
    }
}
