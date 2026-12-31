//! The end of threads and processes: `exit`, `exit_group`, zombies, and
//! orphans going to init.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{fence, Ordering};

use ::paged::Row;
use abi::{KernelSigaction, Pod, SigactionFlags, Siginfo, Signal};
use vfs::PollEvents;

use super::{
    alarm::Setting,
    coredump, current, release,
    signal::{self, CLD_DUMPED, CLD_EXITED, CLD_KILLED, SIG_IGN},
    trace, work, ExitStatus, Family, Life, Mm, Pid, Process, State, Thread,
};
use crate::{
    fatal, futex, log,
    mm::{user, VirtAddr},
    perf, sched,
    terminal::job,
    uring,
};

/// `exit_group`: ends every thread of the calling process. The process
/// ends with `status` unless it is already ending with another.
pub fn exit_group(status: ExitStatus) -> ! {
    let status = {
        let current = current();
        let process = current.process();
        let status = {
            let mut state = process.state.lock();
            match state.life {
                Life::Exiting(status) | Life::Zombie(status) => status,
                _ => {
                    state.life = Life::Exiting(status);
                    status
                }
            }
        };
        process.resumed.wake_all();
        signal::wake_others(process, current.task());
        status
    };
    exit_thread(status)
}

/// Clears the word that `CLONE_CHILD_CLEARTID` or `set_tid_address` named for
/// `thread`, which leaves `mm`, and wakes one that waits for that. Where no
/// other thread runs in `mm` there is nobody to tell, and the word stays, as
/// on Linux: it may be in memory that another process shares.
pub(super) fn clear_child_word(thread: &Thread, mm: &Arc<Mm>) {
    let address = thread.clear_child_tid.swap(0, Ordering::Relaxed);
    if address == 0 || mm.threads.load(Ordering::Acquire) < 2 {
        return;
    }
    // The word may be in swap, or in a file page to read. In musl it is a lock
    // that this lets go of, which another thread takes at once.
    let word = VirtAddr::new(address);
    if mm.with_faults(|space| space.store_word(word, 0)).is_ok() {
        futex::wake_address(mm, address, 1);
    }
}

/// `exit`: ends the calling thread. The last thread to go ends the
/// process, with the group's exit status if it has one and `status`
/// otherwise, leaving a zombie for the parent.
pub fn exit_thread(status: ExitStatus) -> ! {
    uring::leave();
    work::finish();
    end_helpers();
    {
        let current = current();
        let thread = current.thread();
        let process = thread.process().clone();
        coredump::park(current.task());
        trace::exit_event(current.task(), status);
        let mm = thread.live_mm();
        thread.leave_translator();
        let robust_list = thread.robust_list.swap(0, Ordering::Relaxed);
        futex::pi::leave_all(true, || {
            if let (Some(mm), true) = (&mm, robust_list != 0) {
                futex::leave_robust(mm, thread.shown_tid() as u32, robust_list);
            }
        });
        if let Some(mm) = &mm {
            clear_child_word(thread, mm);
        }
        thread.seccomp.end();
        thread.finish_vfork();
        if let Some(mm) = &mm {
            process.keep_guard(mm);
        }
        let released = thread.change_resources(|resources| {
            (
                resources.mm.take(),
                resources.files.take(),
                resources.fs.take(),
                resources.namespaces.take(),
            )
        });
        user::deactivate();
        if let Some(mm) = &mm {
            process.leave_memory(mm);
        }
        // Its own first: the thread's is then the last, and goes at once.
        drop(mm);
        drop(released);
        thread.leave_semaphores();

        if thread.tid() == process.pid {
            *process.last_comm.lock() = thread.padded_comm();
            *process.last_login.lock() = *thread.login.lock();
        }
        trace::retire(current.task());
        let lingers = trace::end(thread, status);
        // Whoever waits for the end reads what there was to count.
        perf::exit(current.task(), thread);
        // The task can outlive the parent's wait. Give back its signal
        // charges before the last thread can make the process a zombie.
        drop(thread.with_signals(|signals| signals.pending.close()));
        let last = process.remove_thread(current.task(), thread, lingers);
        // It may have been told of a signal that it did not take.
        signal::retarget(&process, !0);
        thread.finish_end(process.final_status().unwrap_or(status));
        let counted = thread.counted.lock().take();
        if last {
            *process.counted.lock() = counted;
        }
        process.thread_exited.wake_all();
        if last {
            let mut status = process.final_status().unwrap_or(status);
            if process.identity.is_reaper() {
                end_namespace(&process);
                if let Some(signal) = process.pid_ns().reboot_signal() {
                    status = ExitStatus::Killed {
                        signal,
                        core: false,
                    };
                }
            }
            end_process(&process, status);
        }
        if lingers {
            trace::tell_of_end(current.task());
        }
    }
    sched::exit()
}

/// Ends what workers do for the calling thread, and with the last thread to
/// go every kernel thread of the process, while there is an address space and
/// files to end it with.
fn end_helpers() {
    let current = current();
    let process = current.process();
    let is_leaving = &current.thread().is_leaving;
    let is_last = process.with_threads(|threads| {
        is_leaving.store(true, Ordering::Relaxed);
        let mut threads = threads.iter().filter_map(|task| task.user());
        threads.all(|thread| thread.is_leaving.load(Ordering::Relaxed))
    });
    // Which counts it no more.
    signal::stand_still(current.thread());
    process.abandon_jobs(current.task());
    if let (Some(workers), true) = (process.workers.get(), is_last) {
        workers.close();
    }
    if is_last {
        uring::stop_pollers(process);
    }
}

/// Ends every other process of the pid namespace whose first one `process`,
/// the caller's, is, and waits until all of them are gone.
fn end_namespace(process: &Arc<Process>) {
    let ns = process.pid_ns();
    ns.close();
    // Nobody will wait for those that end from here on.
    process.signal_handlers().set_action(
        Signal::SIGCHLD,
        KernelSigaction {
            sa_handler: SIG_IGN,
            ..KernelSigaction::zeroed()
        },
    );
    super::for_each(|other| {
        if !Arc::ptr_eq(other, process) && other.pid_ns().is_within(ns) {
            let _ = signal::send_process(other, signal::info(Signal::SIGKILL, signal::SI_KERNEL));
        }
    });
    let group = process.group();
    let own = [process.pid, group.pgid, group.sid];
    loop {
        let next = process
            .child_events
            .wait_until(|| match process.take_ended() {
                Some(child) => Some(Some(child)),
                None => ns.holds_only(&own).then_some(None),
            });
        match next {
            Some(child) => release(&child),
            None => return,
        }
    }
}

impl Process {
    /// Whether the process, whose last thread has gone, ends only once somebody
    /// else has waited: a tracer for a thread of it, or, if it is the first of
    /// a pid namespace, whoever still has the others that ended in there.
    pub(super) fn waits_for_others(self: &Arc<Self>) -> bool {
        if !self.with_threads(|threads| threads.is_empty()) {
            return false;
        }
        let lingers = {
            let state = self.state.lock();
            let lingers = !state.lingering.is_empty();
            if state.over {
                return lingers;
            }
            lingers
        };
        let ns = self.pid_ns();
        if !self.identity.is_reaper() || !ns.is_closed() {
            return false;
        }
        let (mut are_left, mut goes_on) = (lingers, false);
        super::for_each(|other| {
            if !Arc::ptr_eq(other, self) && other.pid_ns().is_within(ns) {
                are_left = true;
                goes_on |= !other.is_left_to_others(self);
            }
        });
        are_left && !goes_on
    }

    /// Whether the process has nothing to do any more before it goes, and
    /// `reaper`, the first one of its pid namespace, cannot collect it. One
    /// between its last thread and its end is looked at for itself.
    fn is_left_to_others(&self, reaper: &Arc<Process>) -> bool {
        let is_child = self.parent().is_some_and(|own| Arc::ptr_eq(&own, reaper));
        let has_threads = !self.with_threads(|threads| threads.is_empty());
        let state = self.state.lock();
        match state.life {
            Life::Zombie(_) => {
                let is_over = !state.alone && !self.is_untold();
                is_over && (!is_child || state.tracer.is_some())
            }
            _ => !has_threads,
        }
    }

    /// Has the process, which has no thread, be a zombie that is a child of
    /// `parent` and that `tracer` has yet to collect.
    #[cfg(feature = "ktest")]
    pub(crate) fn end_as_child_of(&self, parent: &Arc<Process>, tracer: Option<&Arc<Process>>) {
        let mut family = self.family.lock();
        self.set_parent(&mut family, parent);
        family.closed = true;
        let mut state = self.state.lock();
        state.over = true;
        state.life = Life::Zombie(ExitStatus::Exited(0));
        state.tracer = tracer.map(Arc::downgrade);
    }

    /// Takes a child that has ended, and that no tracer has yet to collect,
    /// out of the children, if there is one.
    fn take_ended(&self) -> Option<Arc<Process>> {
        let mut family = self.family.lock();
        let ended = |child: &Arc<Process>| {
            let state = child.state.lock();
            matches!(state.life, Life::Zombie(_)) && state.tracer.is_none()
        };
        let place = family.children.iter().position(ended)?;
        family.children.remove(place)
    }

    /// Makes `reaper` the parent, whose children end `alone` or do not. The
    /// signal that the end of the old parent is to bring, and how the process
    /// ended if the caller has to tell `reaper` of that.
    fn pass_on(&self, reaper: &Arc<Process>, alone: bool) -> (Signal, Option<ExitStatus>) {
        let mut family = self.family.lock();
        self.set_parent(&mut family, reaper);
        let death_signal = Signal(self.controls.death_signal.load(Ordering::Relaxed));
        family.exit_signal = (!self.autoreap).then_some(Signal::SIGCHLD);
        *self.mother.lock() = Weak::new();
        let mut state = self.state.lock();
        let Life::Zombie(status) = state.life else {
            return (death_signal, None);
        };
        if state.tracer.is_some() {
            return (death_signal, None);
        }
        state.alone = alone || self.autoreap;
        self.will_tell();
        (death_signal, Some(status))
    }

    /// What `parent` hears when the process, whose `family` that is in, ends.
    /// A parent that runs another program since it chose a signal may have
    /// privileges that whoever chose it has not, and hears the usual one.
    fn exit_signal(&self, family: &Family, parent: &Process) -> Option<Signal> {
        match parent.execs.load(Ordering::Acquire) == family.parent_execs {
            true => family.exit_signal,
            false => (!self.autoreap).then_some(Signal::SIGCHLD),
        }
    }
}

/// The last thread of `process` has gone: hands its children on, gives its
/// terminal up if it led a session, and makes it a zombie unless a tracer
/// has yet to collect a thread.
fn end_process(process: &Arc<Process>, status: ExitStatus) {
    if process.pid == 1 {
        log!(Emergency, "Epitaph init exited status={status}");
        // Nothing starts it again or collects what it leaves behind. Linux
        // panics.
        fatal::stop_others();
        fatal::end()
    }
    // The timer holds the process until it is taken back.
    process.set_alarm(Setting::default());
    process.delete_timers();
    let children = {
        let mut family = process.family.lock();
        family.closed = true;
        core::mem::take(&mut family.children)
    };
    job::process_ends(process, &children);
    // Whoever collects the process finds that its children have their signals.
    process.will_tell();
    let mut hearers = None;
    hand_on(process, &children, || hearers = is_over(process, status));
    process.has_told();
    if let Some(hearers) = hearers {
        tell_end(process, status, hearers);
    }
}

/// Nothing of `process` runs any more. Makes it a zombie, whose end the caller
/// has to tell, unless a tracer has yet to collect a thread.
fn is_over(process: &Process, status: ExitStatus) -> Option<Hearers> {
    let family = process.family.lock();
    let mut state = process.state.lock();
    state.over = true;
    if !state.lingering.is_empty() {
        state.life = Life::Exiting(status);
        return None;
    }
    Some(become_zombie(process, &family, &mut state, status))
}

/// Forgets thread `tid` of `process`, which has ended and whose tracer has
/// collected it or let go of it. The last one makes a process that is over a
/// zombie.
pub(super) fn forget_thread(process: &Arc<Process>, tid: Pid) {
    let complete = {
        let mut state = process.state.lock();
        if let Some(place) = state.lingering.iter().position(|&other| other == tid) {
            state.lingering.remove(place);
            process.pid_ns().let_go(tid);
        }
        match state.life {
            Life::Exiting(status) if state.over && state.lingering.is_empty() => Some(status),
            _ => None,
        }
    };
    // One that runs a new program waits for this.
    process.thread_exited.wake_all();
    if let Some(status) = complete {
        let hearers = {
            let family = process.family.lock();
            // Let go of before the family, whose guard lets interrupts in.
            let mut state = process.state.lock();
            become_zombie(process, &family, &mut state, status)
        };
        tell_end(process, status, hearers);
    }
}

/// Who hears of the end of a process: its tracer, or else its parent with the
/// signal for that.
struct Hearers {
    tracer: Option<Arc<Process>>,
    parent: Option<Arc<Process>>,
    exit_signal: Option<Signal>,
}

/// Nothing of `process` is left. The caller has its `family`, whose lock a new
/// parent takes too, so that one or the other sees that the process has ended,
/// and has to tell those that this returns.
fn become_zombie(
    process: &Process,
    family: &Family,
    state: &mut State,
    status: ExitStatus,
) -> Hearers {
    let parent = family.parent.upgrade();
    let exit_signal = (parent.as_ref()).and_then(|parent| process.exit_signal(family, parent));
    let tracer = state.tracer.as_ref().and_then(|tracer| tracer.upgrade());
    state.alone = tracer.is_none()
        && (process.autoreap
            || (parent.as_ref()).is_some_and(|parent| ends_alone(parent, exit_signal)));
    state.life = Life::Zombie(status);
    process.will_tell();
    Hearers {
        tracer,
        parent,
        exit_signal,
    }
}

/// Tells the tracer of `process`, a zombie, of its end, or else its parent.
fn tell_end(process: &Arc<Process>, status: ExitStatus, hearers: Hearers) {
    let Hearers {
        tracer,
        parent,
        exit_signal,
    } = hearers;
    process.ended.notify(PollEvents::IN | PollEvents::RDNORM);
    match (tracer, parent) {
        (Some(tracer), parent) => {
            let own = parent.is_some_and(|parent| Arc::ptr_eq(&parent, &tracer));
            let signal = if own {
                exit_signal
            } else {
                Some(Signal::SIGCHLD)
            };
            tell(&tracer, process, signal, status);
        }
        (None, Some(parent)) => tell(&parent, process, exit_signal, status),
        (None, None) => release(process),
    }
}

/// Tells the parent of `process`, a zombie that a tracer has let go of, which
/// counts the caller among its tellers.
pub(super) fn tell_parent(process: &Arc<Process>) {
    let Life::Zombie(status) = process.life() else {
        return;
    };
    let (parent, exit_signal) = {
        let family = process.family.lock();
        let parent = family.parent.upgrade();
        let exit_signal = (parent.as_ref()).and_then(|parent| process.exit_signal(&family, parent));
        let alone = process.autoreap
            || (parent.as_ref()).is_some_and(|parent| ends_alone(parent, exit_signal));
        process.state.lock().alone = alone;
        (parent, exit_signal)
    };
    match parent {
        Some(parent) => tell(&parent, process, exit_signal, status),
        None => {
            // Its parent may have reaped it since, and be gone itself. What
            // that one did last is seen after this.
            fence(Ordering::Acquire);
            if !process.reaped() {
                release(process);
            }
        }
    }
}

/// Whether a child of `parent` that ends with `exit_signal` leaves no zombie
/// to reap, because the parent ignores `SIGCHLD` or asked for that.
fn ends_alone(parent: &Process, exit_signal: Option<Signal>) -> bool {
    let action = parent.signal_handlers().action(Signal::SIGCHLD);
    exit_signal == Some(Signal::SIGCHLD)
        && (action.sa_handler == SIG_IGN || action.sa_flags & SigactionFlags::SA_NOCLDWAIT.0 != 0)
}

/// Tells `parent` that its child `process`, which counts the caller among its
/// tellers, has ended, and reaps one that ended alone.
fn tell(
    parent: &Arc<Process>,
    process: &Arc<Process>,
    exit_signal: Option<Signal>,
    status: ExitStatus,
) {
    let action = parent.signal_handlers().action(Signal::SIGCHLD);
    let ignores = action.sa_handler == SIG_IGN;
    if let Some(exit_signal) = exit_signal {
        if !(exit_signal == Signal::SIGCHLD && ignores) {
            let ids = (process.pid, process.cred().uid);
            let mut info = end_info(ids, exit_signal, status);
            signal::add_time(&mut info, process.cpu_time());
            let _ = signal::send_process(parent, info);
        }
    }
    process.has_told();
    let alone = process.state.lock().alone;
    if alone && parent.family.lock().remove(process) {
        release(process);
    }
    parent.tell_of_child();
}

/// The `siginfo_t` of `signal` for the end of process or thread `pid`, which
/// user `uid` ran.
pub(super) fn end_info((pid, uid): (Pid, u32), signal: Signal, status: ExitStatus) -> Siginfo {
    let (code, value) = match status {
        ExitStatus::Exited(code) => (CLD_EXITED, i32::from(code)),
        ExitStatus::Killed { signal, core } => {
            (if core { CLD_DUMPED } else { CLD_KILLED }, signal.0 as i32)
        }
    };
    signal::info_child(signal, code, pid, uid, value)
}

/// How many orphans go to a new parent at once, which holds off interrupts. What
/// is left to do for each is noted meanwhile, in no more than a page.
const ORPHANS_AT_ONCE: usize = 128;

/// Sends `orphan` the signal it asked for at the end of its parent, `process`,
/// as if the thread that is ending sent it, which it may have lost the right
/// to.
fn warn(process: &Process, orphan: &Arc<Process>, death_signal: Signal) {
    if signal::may_signal(orphan, death_signal) {
        let uid = process.cred().uid;
        let info = signal::info_from(death_signal, signal::SI_USER, process.pid, uid);
        let _ = signal::send_process(orphan, info);
    }
}

/// Gives the `orphans` of `process` a new parent, the nearest process above
/// it in its pid namespace that takes orphans or else the first one there,
/// and tells that one of those that have already ended. Sends each the signal
/// it asked for, once `getppid` names the new parent.
///
/// Calls `end`, which ends `process`, along with the last of them. A new
/// parent that is the old one of `process` finds that before them among its
/// children, and so reaps it first.
fn hand_on(process: &Process, orphans: &Row<Arc<Process>>, end: impl FnOnce()) {
    let ns = process.pid_ns();
    let init = match orphans.is_empty() {
        true => None,
        false => ns.reaper().or_else(|| super::find(1)),
    };
    let Some(init) = init else {
        return end();
    };
    let nearest = |mut above: Option<Arc<Process>>| loop {
        let reaper = above
            .filter(|above| above.pid != init.pid && above.pid_ns().level() == ns.level())
            .unwrap_or_else(|| init.clone());
        if reaper.pid == init.pid || reaper.controls.subreaper.load(Ordering::Relaxed) {
            break reaper;
        }
        above = reaper.parent();
    };
    let mut reaper = nearest(process.parent());
    let mut end = Some(end);
    let mut left = orphans.iter().peekable();
    while left.peek().is_some() {
        let mut ended = Vec::new();
        let mut warned = Vec::new();
        {
            let alone = ends_alone(&reaper, Some(Signal::SIGCHLD));
            // One that ends once it has the new parent tells it, and so does
            // a tracer that lets go of one. If it leaves no zombie, it takes
            // itself out of the children, so it has to be there by then.
            let mut family = reaper.family.lock();
            if family.closed && reaper.pid != init.pid {
                drop(family);
                reaper = nearest(reaper.parent());
                continue;
            }
            for orphan in left.by_ref().take(ORPHANS_AT_ONCE) {
                let (death_signal, status) = orphan.pass_on(&reaper, alone);
                if death_signal != Signal(0) {
                    warned.push((orphan, death_signal));
                }
                if let Some(status) = status {
                    ended.push((orphan, status));
                }
                family.children.push_back(orphan.clone());
            }
            // The first process of a namespace keeps those that it has not
            // waited for, and `end` takes the lock of its family.
            if left.peek().is_none() && reaper.pid != process.pid {
                end.take().into_iter().for_each(|end| end());
            }
        }
        // With no lock held: SIGCONT takes that of the new parent's family.
        for (orphan, death_signal) in warned {
            warn(process, orphan, death_signal);
        }
        for (orphan, status) in ended {
            tell(&reaper, orphan, Some(Signal::SIGCHLD), status);
        }
    }
    end.into_iter().for_each(|end| end());
}
