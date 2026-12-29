//! What others do to a traced thread: attach to it, reach into it while it
//! stands, let it go on, collect its end, and let go of it.

use alloc::sync::Arc;
use core::{mem, sync::atomic::Ordering};

use ::paged::Row;
use abi::{ptrace::TraceOptions, Errno, Signal};
use cred::Capability;

use super::{access, tracee::trap_is_due, Answer, End, Held, Link, Mode, State, Trace};
use crate::{
    process::{
        current, exit, parent_thread,
        signal::{self, Restart, SI_KERNEL},
        ExitStatus, Family, Life, Pid, Process, Thread, NSIG,
    },
    sched::{self, Task, WaitQueue},
};

fn thread_of(task: &Arc<Task>) -> &Thread {
    task.user().expect("a tracee is a user task")
}

/// Those who wait for a [`Seal`] to go.
static UNSEALED: WaitQueue = WaitQueue::new();

/// Keeps new tracers off a thread. One that runs a program with privileges of
/// its own has this from before it looks who traces it until it has got them,
/// so that nobody who may hold the thread before ends up holding the program.
pub(in crate::process) struct Seal<'a>(&'a Trace);

impl Trace {
    pub(in crate::process) fn seal(&self) -> Seal<'_> {
        self.state.lock().sealed = true;
        Seal(self)
    }
}

impl Drop for Seal<'_> {
    fn drop(&mut self) {
        self.0.state.lock().sealed = false;
        UNSEALED.wake_all();
    }
}

/// Puts `link` on `task`, whose tracer's process has `family`.
/// `false` if `allows` says no to the state the thread is in.
fn join(
    family: &mut Family,
    task: &Arc<Task>,
    link: Link,
    allows: impl FnOnce(&State) -> bool,
) -> Result<bool, Errno> {
    let thread = thread_of(task);
    let (process, trace) = (thread.process(), thread.trace());
    let (stopped, stops) = process.group_stop();
    let tracer = Arc::downgrade(thread_of(&link.tracer).process());
    let mut state = trace.state.lock();
    if state.link.is_some() || state.end != End::Alive {
        return Err(Errno::EPERM);
    }
    if !allows(&state) {
        return Ok(false);
    }
    state.link = Some(link);
    (state.interrupt, state.continued) = (false, false);
    trace.due.store(false, Ordering::Release);
    // The tracer has yet to hear that the process stands.
    let told = stops.wrapping_sub(u64::from(stopped.is_some()));
    trace.told.store(told, Ordering::Release);
    trace.involved.store(true, Ordering::Release);
    trace.attached.store(true, Ordering::Release);
    if thread.tid() == process.pid() {
        process.state.lock().tracer = Some(tracer);
    }
    family.tracees.push_back(task.clone());
    Ok(true)
}

/// `PTRACE_ATTACH`, or `PTRACE_SEIZE` with the options in `seizes`: the
/// calling thread becomes the tracer of `target`.
pub fn attach(target: &Arc<Task>, seizes: Option<TraceOptions>) -> Result<(), Errno> {
    let current = current();
    let thread = thread_of(target);
    let process = thread.process();
    if Arc::ptr_eq(process, current.process()) {
        return Err(Errno::EPERM);
    }
    while !check_and_join(target, seizes)? {
        let sealed = || thread.trace().state.lock().sealed;
        signal::wait(&UNSEALED, None, Restart::Always, || {
            (!sealed()).then_some(())
        })?;
    }
    if seizes.is_none() {
        let _ = signal::send_thread(target, signal::info(Signal::SIGSTOP, SI_KERNEL));
    }
    if process.group_stop().0.is_some() {
        // A thread that a stop holds turns into one that its tracer holds
        // before the call returns, so that a wait finds it.
        signal::wake(target);
        let trace = thread.trace();
        let turned = || {
            trace.is_standing()
                || !trap_is_due(thread)
                || trace.state.lock().end != End::Alive
                || matches!(process.life(), Life::Exiting(_))
                || signal::is_ending(current.process())
        };
        current
            .process()
            .child_events
            .wait_until(|| turned().then_some(()));
    }
    Ok(())
}

/// Makes the calling thread the tracer of `target` if it may be. `false` if
/// that gets new credentials, so that the question has to be asked again.
fn check_and_join(target: &Arc<Task>, seizes: Option<TraceOptions>) -> Result<bool, Errno> {
    let current = current();
    let thread = thread_of(target);
    let (cred, theirs) = (crate::process::cred(), thread.own_cred());
    if !access::may_attach(thread.process(), &theirs, access::Ids::Real) {
        return Err(Errno::EPERM);
    }
    let link = Link {
        tracer: current.task().clone(),
        seized: seizes.is_some(),
        options: seizes.unwrap_or(TraceOptions::empty()),
        privileged: cred.capable_in(&theirs.user_ns, Capability::SysPtrace),
    };
    let mut family = current.process().family.lock();
    let same = |state: &State| !state.sealed && Arc::ptr_eq(&thread.own_cred(), &theirs);
    join(&mut family, target, link, same)
}

/// `PTRACE_TRACEME`: the thread that forked the caller's process becomes
/// the caller's tracer.
pub fn trace_me() -> Result<(), Errno> {
    let current = current();
    let task = current.task();
    if current.thread().trace().is_attached() {
        return Err(Errno::EPERM);
    }
    let Some(tracer) = parent_thread(current.process()) else {
        return Ok(());
    };
    let parent = thread_of(&tracer);
    let cred = parent.own_cred();
    let own = crate::process::cred();
    if !access::may_offer(&own, &cred) {
        return Err(Errno::EPERM);
    }
    let mut family = parent.process().family.lock();
    // One that ends has let go of its tracees already.
    if parent.trace().retired.load(Ordering::Acquire) {
        return Ok(());
    }
    let link = Link {
        tracer: tracer.clone(),
        seized: false,
        options: TraceOptions::empty(),
        // The caller asks for this, so that its parent has no say in what a
        // program of the caller's gets.
        privileged: own.capable_here(Capability::SysPtrace),
    };
    join(&mut family, task, link, |_| true).map(|_| ())
}

/// Whether `thread` is to end when its tracer does.
pub(in crate::process) fn ends_with_tracer(thread: &Thread) -> bool {
    thread.trace().has_option(TraceOptions::PTRACE_O_EXITKILL)
}

/// Has the tracer of the calling `parent`, if it has one, trace `child` too,
/// which `parent` is making. `ends_with_it` is what [`ends_with_tracer`] said
/// of `parent` before that. It stays so, as only a thread that stands gets
/// other options or is let go of. So a tracer that is gone has ended, and
/// `child` ends with it like `parent`.
pub(in crate::process) fn inherit(parent: &Thread, child: &Arc<Task>, ends_with_it: bool) {
    if !share_tracer(parent, child) && ends_with_it {
        let kill = signal::info(Signal::SIGKILL, SI_KERNEL);
        let _ = signal::send_process(thread_of(child).process(), kill);
    }
}

/// Reports whether `parent` has a tracer, which traces `child` from here on.
fn share_tracer(parent: &Thread, child: &Arc<Task>) -> bool {
    let Some(tracer) = parent.trace().tracer() else {
        return false;
    };
    let mut family = thread_of(&tracer).process().family.lock();
    // The tracer may have let go since, which it does under this lock. One
    // that ends says so under it, and lets go later.
    let link = parent.trace().state.lock().link.clone();
    let holds = |link: &Link| {
        let retired = &thread_of(&tracer).trace().retired;
        Arc::ptr_eq(&link.tracer, &tracer) && !retired.load(Ordering::Acquire)
    };
    let Some(link) = link.filter(holds) else {
        return false;
    };
    let seized = link.seized;
    if join(&mut family, child, link, |_| true).is_err() {
        return false;
    }
    if seized {
        let trace = thread_of(child).trace();
        trace.state.lock().interrupt = true;
        trace.due.store(true, Ordering::Release);
        thread_of(child).notify();
    } else {
        drop(family);
        let _ = signal::send_thread(child, signal::info(Signal::SIGSTOP, 0));
    }
    true
}

/// The thread that the calling thread traces and knows as `number`. `ESRCH`
/// without one.
pub fn tracee(number: Pid) -> Result<Arc<Task>, Errno> {
    let tid = crate::process::named(number).ok_or(Errno::ESRCH)?;
    let current = current();
    let family = current.process().family.lock();
    let found = family.tracees.iter().find(|task| {
        let thread = thread_of(task);
        thread.tid() == tid && is_traced_by(thread, current.task())
    });
    found.cloned().ok_or(Errno::ESRCH)
}

pub(in crate::process) fn is_traced_by(thread: &Thread, tracer: &Arc<Task>) -> bool {
    let state = thread.trace().state.lock();
    (state.link.as_ref()).is_some_and(|link| Arc::ptr_eq(&link.tracer, tracer))
}

impl State {
    /// The thread as its tracer sees it at a stop. `ESRCH` while it runs,
    /// which a thread left with `PTRACE_LISTEN` counts as.
    fn held(&mut self) -> Result<Held<'_>, Errno> {
        let (Some(link), Some(standing), Some(registers)) =
            (&mut self.link, &mut self.standing, &mut self.registers)
        else {
            return Err(Errno::ESRCH);
        };
        if standing.listening {
            return Err(Errno::ESRCH);
        }
        Ok(Held {
            registers,
            standing,
            options: &mut link.options,
            breakpoints: &mut self.breakpoints,
        })
    }

    /// Ends the stop the thread is at: it goes on with `signal`, or with
    /// none for 0.
    fn release(&mut self, trace: &Trace, signal: u32) {
        if let Some(standing) = self.standing.take() {
            self.answer = Some(Answer {
                signal,
                info: standing.info,
            });
            trace.standing.store(false, Ordering::Release);
        }
    }
}

/// Runs `f` on `task`, a tracee of the calling thread that has to stand. `f`
/// runs under a lock and must not touch user memory.
pub fn with_held<R>(
    task: &Arc<Task>,
    f: impl FnOnce(Held) -> Result<R, Errno>,
) -> Result<R, Errno> {
    f(thread_of(task).trace().state.lock().held()?)
}

fn check_signal(signal: u64) -> Result<u32, Errno> {
    u32::try_from(signal)
        .ok()
        .filter(|&signal| signal as usize <= NSIG)
        .ok_or(Errno::EIO)
}

/// Has `task`, which stands, go on with `signal` and run as `mode` says.
pub fn resume(task: &Arc<Task>, mode: Mode, signal: u64) -> Result<(), Errno> {
    let thread = thread_of(task);
    {
        let mut state = thread.trace().state.lock();
        state.held()?;
        let signal = check_signal(signal)?;
        thread.set_mode(mode);
        state.release(thread.trace(), signal);
    }
    sched::wake(task);
    Ok(())
}

/// `PTRACE_DETACH`: `task`, which stands, goes on with `signal` and without
/// a tracer.
pub fn detach(task: &Arc<Task>, signal: u64) -> Result<(), Errno> {
    let current = current();
    {
        let mut family = current.process().family.lock();
        let mut state = thread_of(task).trace().state.lock();
        state.held()?;
        let signal = check_signal(signal)?;
        family.tracees.retain(|other| !Arc::ptr_eq(other, task));
        unlink_locked(task, &mut state, signal);
    }
    signal::wake(task);
    Ok(())
}

/// Takes the link off `task`, which its tracer no longer lists, and ends the
/// stop it is at. Reports whether it stands for a process that is a zombie,
/// which the parent can see from here on and the caller has to tell it of.
fn unlink_locked(task: &Arc<Task>, state: &mut State, signal: u32) -> bool {
    let thread = thread_of(task);
    let trace = thread.trace();
    state.link = None;
    (state.interrupt, state.continued) = (false, false);
    trace.due.store(false, Ordering::Release);
    trace.attached.store(false, Ordering::Release);
    thread.set_mode(Mode::default());
    state.release(trace, signal);
    let process = thread.process();
    if thread.tid() != process.pid() {
        return false;
    }
    let mut state = process.state.lock();
    state.tracer = None;
    let zombie = matches!(state.life, Life::Zombie(_));
    if zombie {
        process.will_tell();
    }
    zombie
}

/// Takes the link off `task`, which has ended.
pub(in crate::process) fn unlink(task: &Arc<Task>) {
    unlink_locked(task, &mut thread_of(task).trace().state.lock(), 0);
}

/// `PTRACE_LISTEN`: `task`, which stands because its process stopped, stays
/// as if it had no tracer, which still hears of the next change.
pub fn listen(task: &Arc<Task>) -> Result<(), Errno> {
    {
        let mut state = thread_of(task).trace().state.lock();
        let seized = state.link.as_ref().is_some_and(|link| link.seized);
        let held = state.held()?;
        if !seized || !held.standing.stop.may_listen() {
            return Err(Errno::EIO);
        }
        held.standing.listening = true;
    }
    // Something may have changed since the stop.
    sched::wake(task);
    Ok(())
}

/// `PTRACE_INTERRUPT`: has `task`, a tracee of the caller, stop soon.
pub fn interrupt(task: &Arc<Task>) -> Result<(), Errno> {
    let trace = thread_of(task).trace();
    {
        let mut state = trace.state.lock();
        if !state.link.as_ref().is_some_and(|link| link.seized) {
            return Err(Errno::EIO);
        }
        state.interrupt = true;
        trace.due.store(true, Ordering::Release);
    }
    signal::wake(task);
    Ok(())
}

/// Tells a tracer that seized `task` that the process continues.
pub(in crate::process) fn expect_trap(task: &Arc<Task>) {
    let trace = thread_of(task).trace();
    if !trace.is_attached() {
        return;
    }
    {
        let mut state = trace.state.lock();
        if !state.link.as_ref().is_some_and(|link| link.seized) {
            return;
        }
        state.continued = true;
        trace.due.store(true, Ordering::Release);
    }
    signal::wake(task);
}

/// The calling thread ends: it lets go of every thread it traces.
pub(in crate::process) fn retire(task: &Arc<Task>) {
    let thread = thread_of(task);
    let mine = {
        let mut family = thread.process().family.lock();
        thread.trace().retired.store(true, Ordering::Release);
        if family.tracees.is_empty() {
            return;
        }
        let mut all = mem::take(&mut family.tracees);
        let mut mine = Row::new();
        while let Some(tracee) = all.pop_front() {
            match is_traced_by(thread_of(&tracee), task) {
                true => mine.push_back(tracee),
                false => family.tracees.push_back(tracee),
            }
        }
        mine
    };
    for tracee in &mine {
        let thread = thread_of(tracee);
        let process = thread.process();
        if thread.trace().has_option(TraceOptions::PTRACE_O_EXITKILL) {
            let kill = signal::info(Signal::SIGKILL, SI_KERNEL);
            let _ = signal::send_process(process, kill);
        }
        let (end, zombie) = {
            let mut state = thread.trace().state.lock();
            // Nobody saw this signal, so the thread still has it coming.
            let signal = match &state.standing {
                Some(standing) if !standing.reported => match standing.stop {
                    ptrace::Stop::Signal(signal) => signal.0,
                    _ => 0,
                },
                _ => 0,
            };
            let zombie = unlink_locked(tracee, &mut state, signal);
            (state.end, zombie)
        };
        signal::wake(tracee);
        if zombie {
            exit::tell_parent(process);
        } else if thread.tid() != process.pid() && matches!(end, End::Gone(_)) {
            exit::forget_thread(process, thread.tid());
        }
    }
}

/// The calling thread ends with `status`. Reports whether something of it
/// stays, which its tracer has to collect.
pub(in crate::process) fn end(thread: &Thread, status: ExitStatus) -> bool {
    let mut state = thread.trace().state.lock();
    state.end = End::Ending(status);
    let stays = state.link.is_some() && thread.tid() != thread.process().pid();
    if stays {
        thread
            .process()
            .state
            .lock()
            .lingering
            .push_back(thread.tid());
    }
    stays
}

/// Lets the tracer collect `task`, the caller's, of which something stays.
pub(in crate::process) fn tell_of_end(task: &Arc<Task>) {
    let thread = thread_of(task);
    let process = thread.process();
    let (tracer, status) = {
        let mut state = thread.trace().state.lock();
        let End::Ending(status) = state.end else {
            unreachable!("the thread has not begun to end");
        };
        state.end = End::Gone(status);
        process.will_tell();
        (state.link.as_ref().map(|link| link.tracer.clone()), status)
    };
    let Some(tracer) = tracer else {
        // It let go of the thread meanwhile.
        process.has_told();
        exit::forget_thread(process, thread.tid());
        return;
    };
    let tracer = thread_of(&tracer).process();
    let status = process.final_status().unwrap_or(status);
    let (tid, uid) = (thread.tid(), thread.own_cred().uid);
    let mut info = exit::end_info((tid, uid), Signal::SIGCHLD, status);
    signal::add_time(&mut info, process.ended_time());
    let _ = signal::send_process(tracer, info);
    process.has_told();
    tracer.tell_of_child();
}

/// What a wait of the tracer reports of `task`.
pub(in crate::process) enum Report {
    Stopped(u32),
    Ended(ExitStatus),
}

/// What there is to report of tracee `task`, which `takes` collects: a stop
/// is reported once.
pub(in crate::process) fn report(task: &Arc<Task>, takes: bool) -> Option<Report> {
    let thread = thread_of(task);
    let process = thread.process();
    let mut state = thread.trace().state.lock();
    if let Some(standing) = &mut state.standing {
        if standing.listening || standing.reported {
            return None;
        }
        standing.reported = takes;
        return Some(Report::Stopped(standing.stop.code()));
    }
    let status = match state.end {
        End::Gone(status) => process.final_status().unwrap_or(status),
        // The first thread stands for the process.
        _ => match process.life() {
            Life::Zombie(status) if thread.tid() == process.pid() => status,
            _ => return None,
        },
    };
    Some(Report::Ended(status))
}

/// The calling `thread` takes the place of the first one of its process,
/// which has ended, and whose tracer loses it without a word.
pub(in crate::process) fn forget_leader(process: &Arc<Process>) {
    let Some(tracer) = process.tracer() else {
        return;
    };
    {
        let mut family = tracer.family.lock();
        let leads = |task: &Arc<Task>| {
            let thread = thread_of(task);
            Arc::ptr_eq(thread.process(), process) && thread.tid() == process.pid()
        };
        let place = family.tracees.iter().position(leads);
        if let Some(leader) = place.and_then(|at| family.tracees.remove(at)) {
            unlink(&leader);
        }
    }
    tracer.tell_of_child();
}

/// The calling `thread` now has the id of its process, so that its tracer
/// is the process's.
pub(in crate::process) fn adopt_thread(thread: &Thread) {
    let state = thread.trace().state.lock();
    let tracer = state.link.as_ref();
    thread.process().state.lock().tracer =
        tracer.map(|link| Arc::downgrade(thread_of(&link.tracer).process()));
}
