//! Signal dispositions, masks and alternate stacks; sending signals;
//! waiting for them; and coming back from a handler.

use alloc::sync::Arc;

use abi::{Errno, KernelSigaction, Personality, SigactionFlags, SigaltStack, Siginfo, Signal};

use super::{time::deadline_after, time::read_duration, Result};
use crate::{
    arch::TrapFrame,
    cgroup::memory,
    process::{
        self, current,
        signal::{self, bit, Message, Restart, SIG_DFL, SIG_IGN, SI_TKILL, SI_USER, UNBLOCKABLE},
        slack, work, Pid, Process,
    },
    sched::{self, Task},
    uaccess,
};

const SIG_BLOCK: u32 = 0;
const SIG_UNBLOCK: u32 = 1;
const SIG_SETMASK: u32 = 2;
const SIGNAL_SET_SIZE: u64 = (process::NSIG / 8) as u64;

/// `EINVAL` unless `size` is the size of the kernel signal set.
pub(super) fn check_set_size(size: u64) -> Result<()> {
    if size == SIGNAL_SET_SIZE {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// A signal number from user space, 0 included for the existence checks
/// of `kill`.
pub(super) fn signal_number(number: u32) -> Result<Option<Signal>> {
    match number {
        0 => Ok(None),
        n if signal::valid(n) => Ok(Some(Signal(n))),
        _ => Err(Errno::EINVAL),
    }
}

/// The `sa_flags` that a signal's action keeps. A program finds out which of
/// them there are, such as `SA_EXPOSE_TAGBITS`, by what it reads back.
const KNOWN_FLAGS: u64 = SigactionFlags::SA_NOCLDSTOP.0
    | SigactionFlags::SA_NOCLDWAIT.0
    | SigactionFlags::SA_SIGINFO.0
    | SigactionFlags::SA_EXPOSE_TAGBITS.0
    | SigactionFlags::SA_RESTORER.0
    | SigactionFlags::SA_ONSTACK.0
    | SigactionFlags::SA_RESTART.0
    | SigactionFlags::SA_NODEFER.0
    | SigactionFlags::SA_RESETHAND.0;

pub fn rt_sigaction(number: u32, act: u64, old: u64, set_size: u64) -> Result {
    check_set_size(set_size)?;
    let Some(signal) = signal_number(number)? else {
        return Err(Errno::EINVAL);
    };
    if act != 0 && UNBLOCKABLE & bit(signal) != 0 {
        return Err(Errno::EINVAL);
    }
    let process = current().process().clone();
    let handlers = process.signal_handlers();
    let previous = handlers.action(signal);
    let new = match act {
        0 => None,
        address => {
            let mut action: KernelSigaction = uaccess::read(address)?;
            action.sa_mask &= !UNBLOCKABLE;
            action.sa_flags &= KNOWN_FLAGS;
            Some(action)
        }
    };
    if old != 0 {
        uaccess::write(old, &previous)?;
    }
    if let Some(action) = new {
        let was_ignored = signal::ignores(&process, signal);
        handlers.set_action(signal, action);
        // A signal that is now ignored stops being pending, as on Linux.
        let ignored = action.sa_handler == SIG_IGN
            || (action.sa_handler == SIG_DFL
                && [
                    Signal::SIGCHLD,
                    Signal::SIGCONT,
                    Signal::SIGURG,
                    Signal::SIGWINCH,
                ]
                .contains(&signal));
        if ignored {
            signal::discard(&process, bit(signal));
        } else if was_ignored {
            process.resume_timers(signal);
        }
    }
    Ok(0)
}

pub fn rt_sigprocmask(how: u32, set: u64, old: u64, set_size: u64) -> Result {
    check_set_size(set_size)?;
    let current = current();
    let thread = current.thread();
    let set = match set {
        0 => None,
        address => Some(uaccess::read::<u64>(address)?),
    };
    if set.is_some() && !matches!(how, SIG_BLOCK | SIG_UNBLOCK | SIG_SETMASK) {
        return Err(Errno::EINVAL);
    }
    let previous = signal::change_mask(thread, |signals| match (set, how) {
        (None, _) => {}
        (Some(set), SIG_BLOCK) => signals.mask |= set,
        (Some(set), SIG_UNBLOCK) => signals.mask &= !set,
        (Some(set), _) => signals.mask = set,
    });
    if old != 0 {
        uaccess::write(old, &previous)?;
    }
    Ok(0)
}

pub fn rt_sigpending(set: u64, set_size: u64) -> Result {
    if set_size > SIGNAL_SET_SIZE {
        return Err(Errno::EINVAL);
    }
    let mask = current().thread().with_signals(|signals| signals.mask);
    let pending = signal::pending_set() & mask;
    uaccess::copy_to_user(set, &pending.to_ne_bytes()[..set_size as usize])?;
    Ok(0)
}

/// `rt_sigsuspend`: waits with `mask` in place until a signal is taken.
/// The handler's frame saves the mask from before the call.
pub fn rt_sigsuspend(mask: u64, set_size: u64) -> Result {
    check_set_size(set_size)?;
    let mask: u64 = uaccess::read(mask)?;
    signal::replace_mask(current().thread(), mask);
    pause()
}

/// `pause`: waits until a signal is taken.
pub fn pause() -> Result {
    memory::settle_before_sleep();
    sched::sleep_until_woken(None, signal::pending);
    Err(signal::interrupted(Restart::NoHandler))
}

/// `rt_sigtimedwait`: takes a pending signal in `set` without running its
/// handler, waiting up to `timeout` for one.
pub fn rt_sigtimedwait(set: u64, info: u64, timeout: u64, set_size: u64) -> Result {
    check_set_size(set_size)?;
    let set = uaccess::read::<u64>(set)? & !UNBLOCKABLE;
    let deadline = match timeout {
        0 => None,
        address => Some(deadline_after(read_duration(address)?)),
    };
    let deadline = signal::deadline_of(Restart::Never, deadline);
    loop {
        if let Some(taken) = signal::dequeue(!set) {
            if info != 0 {
                uaccess::write(info, &taken)?;
            }
            return Ok(taken.si_signo as u64);
        }
        if deadline.is_some_and(|deadline| crate::time::now() >= deadline) {
            return Err(Errno::EAGAIN);
        }
        memory::settle_before_sleep();
        // Unblock the awaited signals for the wait only, so sending one
        // wakes the thread.
        let saved = signal::change_mask(current().thread(), |signals| {
            signals.awaited = signals.mask & set;
            signals.mask &= !set;
        });
        sched::sleep_within(deadline, slack::own(), signal::pending);
        signal::change_mask(current().thread(), |signals| {
            signals.awaited = 0;
            signals.mask = saved;
        });
        work::run();
        if signal::pending_set() & set == 0 && signal::has_arrived() {
            return Err(signal::interrupted_until(Restart::Never, deadline));
        }
    }
}

pub fn rt_sigreturn(frame: &mut TrapFrame) -> Result {
    Ok(signal::sigreturn(frame))
}

pub fn sigaltstack(personality: Personality, sp: u64, new: u64, old: u64) -> Result {
    let current = current();
    let thread = current.thread();
    let stack = thread.with_signals(|signals| signals.altstack);
    if new != 0 {
        let requested: SigaltStack = uaccess::read(new)?;
        if signal::on_stack(&stack, sp) {
            return Err(Errno::EPERM);
        }
        let setting = signal::valid_altstack(requested).ok_or(Errno::EINVAL)?;
        if setting.ss_flags & process::SS_DISABLE == 0
            && setting.ss_size < personality.min_sigstksz() as u64
        {
            return Err(Errno::ENOMEM);
        }
        thread.with_signals(|signals| signals.altstack = setting);
    }
    if old != 0 {
        let reported = SigaltStack {
            ss_flags: signal::stack_flags(&stack, sp),
            ..stack
        };
        uaccess::write(old, &reported)?;
    }
    Ok(0)
}

/// The `siginfo_t` of a signal the caller sends.
pub(super) fn sent_by_caller(signal: Signal, code: i32) -> Siginfo {
    let current = current();
    let process = current.process();
    signal::info_from(signal, code, process.pid(), process.cred().uid)
}

/// A positive id in a process-directed send may name any of its threads.
fn recipient(number: Pid) -> Result<Arc<Process>> {
    let id = process::named(number).ok_or(Errno::ESRCH)?;
    process::find_any(id).ok_or(Errno::ESRCH)
}

pub fn kill(pid: Pid, number: u32) -> Result {
    let Ok(signal) = signal_number(number) else {
        // Whether there is anybody to signal comes first.
        return match kill(pid, 0) {
            Err(Errno::ESRCH) => Err(Errno::ESRCH),
            _ => Err(Errno::EINVAL),
        };
    };
    let info: Option<Message> = signal.map(|signal| sent_by_caller(signal, SI_USER).into());
    let check_only = Signal(0);
    match pid {
        pid if pid > 0 => {
            let target = recipient(pid)?;
            if !signal::may_signal(&target, signal.unwrap_or(check_only)) {
                return Err(Errno::EPERM);
            }
            if let Some(info) = info {
                signal::send_process(&target, info)?;
            }
            Ok(0)
        }
        -1 => signal::send_all(info).map(|()| 0),
        pid if pid == i32::MIN => Err(Errno::ESRCH),
        pid => {
            let pgid = match pid {
                0 => current().process().group().pgid,
                pid => process::named(-pid).ok_or(Errno::ESRCH)?,
            };
            signal::send_group(pgid, info).map(|()| 0)
        }
    }
}

/// The thread the caller knows as `tid`, in process `tgid` when given.
pub(super) fn find_thread(tgid: Option<Pid>, tid: Pid) -> Result<(Arc<Process>, Arc<Task>)> {
    if tid <= 0 || tgid.is_some_and(|tgid| tgid <= 0) {
        return Err(Errno::EINVAL);
    }
    let tid = process::named(tid).ok_or(Errno::ESRCH)?;
    let Some(tgid) = tgid else {
        let task = process::find_thread(tid).ok_or(Errno::ESRCH)?;
        let thread = task.user().expect("a thread of a process");
        return Ok((thread.process().clone(), task));
    };
    let process = process::find_here(tgid).ok_or(Errno::ESRCH)?;
    let task = process.thread(tid).ok_or(Errno::ESRCH)?;
    Ok((process, task))
}

fn send_to_thread(tgid: Option<Pid>, tid: Pid, number: u32, info: Option<Message>) -> Result {
    let (_, task) = find_thread(tgid, tid)?;
    let signal = signal_number(number)?;
    let thread = task.user().expect("a signal goes to a user thread");
    if !signal::may_signal_thread(thread, signal.unwrap_or(Signal(0))) {
        return Err(Errno::EPERM);
    }
    if let Some(signal) = signal {
        let info = info.unwrap_or_else(|| sent_by_caller(signal, SI_TKILL).into());
        signal::send_thread(&task, info)?;
    }
    Ok(0)
}

pub fn tkill(tid: Pid, number: u32) -> Result {
    send_to_thread(None, tid, number, None)
}

pub fn tgkill(tgid: Pid, tid: Pid, number: u32) -> Result {
    send_to_thread(Some(tgid), tid, number, None)
}

/// The signal a caller of `rt_sigqueueinfo` makes up. Only a process
/// signalling itself may claim the codes the kernel uses.
fn queued_info(tgid: Pid, number: u32, address: u64) -> Result<Message> {
    let mut info: Siginfo = uaccess::read(address)?;
    if (info.si_code >= 0 || info.si_code == SI_TKILL)
        && tgid != current().process().identity().own()
    {
        return Err(Errno::EPERM);
    }
    info.si_signo = number as i32;
    Ok(Message::claimed(info))
}

pub fn rt_sigqueueinfo(tgid: Pid, number: u32, info: u64) -> Result {
    let info = queued_info(tgid, number, info)?;
    let target = recipient(tgid)?;
    let signal = signal_number(number)?;
    if !signal::may_signal(&target, signal.unwrap_or(Signal(0))) {
        return Err(Errno::EPERM);
    }
    if signal.is_some() {
        signal::send_process(&target, info)?;
    }
    Ok(0)
}

pub fn rt_tgsigqueueinfo(tgid: Pid, tid: Pid, number: u32, info: u64) -> Result {
    let info = queued_info(tgid, number, info)?;
    send_to_thread(Some(tgid), tid, number, Some(info))
}
