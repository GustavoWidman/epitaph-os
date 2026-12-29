//! What a traced thread does: it stops, tells its tracer, and goes on as
//! that says.

use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::Ordering;

use abi::{
    ptrace::{TraceEvent, TraceOptions},
    Siginfo, Signal,
};
use ptrace::{CallSide, RestartCode, Stop};

use super::{signal_number, Answer, Mode, Standing};
use crate::{
    arch::{CurrentArch, Debug, Registers, TrapFrame, User, UserFrame},
    cgroup::memory,
    process::{
        current,
        signal::{self, Restart, CLD_STOPPED, CLD_TRAPPED, SI_KERNEL, SI_USER},
        ExitStatus, Life, Thread,
    },
    sched::{self, Task},
};

/// Has the calling thread stand at `stop` until its tracer lets it go on,
/// with the registers the tracer leaves in `frame`. One without a tracer,
/// or on its way out, does not stop.
fn stand(
    task: &Arc<Task>,
    frame: &mut TrapFrame,
    stop: Stop,
    info: Option<Siginfo>,
    message: u64,
) -> Answer {
    let thread = task.user().expect("a user task");
    let trace = thread.trace();
    let process = thread.process();
    // One that ends stops once more, which a kill only cuts short if it
    // came after.
    let ends = stop == Stop::Event(TraceEvent::PTRACE_EVENT_EXIT);
    let dying = matches!(process.life(), Life::Exiting(_));
    let leaves = || {
        let killed = matches!(process.life(), Life::Exiting(_));
        let replaced = thread.exit_requested.load(Ordering::Acquire);
        killed && !(ends && dying) || replaced && !ends
    };
    let unasked = Answer {
        signal: match stop {
            Stop::Signal(signal) => signal.0,
            _ => 0,
        },
        info,
    };
    if leaves() {
        return unasked;
    }
    memory::settle_before_sleep();
    super::relax(frame);
    let mut context = CurrentArch::new_user_context();
    // SAFETY: `context` is a local nothing else touches.
    unsafe { CurrentArch::save_user_context(&mut context) };
    let registers = Box::new(Registers {
        frame: *frame,
        context,
    });
    let (stopped, stops) = process.group_stop();
    let tracer = {
        let mut state = trace.state.lock();
        let Some(link) = &state.link else {
            return unasked;
        };
        let tracer = link.tracer.clone();
        state.interrupt = false;
        if let Stop::Trap(_) | Stop::Group(_) = stop {
            state.continued = false;
            trace.told.store(stops, Ordering::Release);
        }
        trace.due.store(state.continued, Ordering::Release);
        state.registers = Some(registers);
        state.answer = None;
        state.standing = Some(Standing {
            stop,
            reported: false,
            info,
            message,
            listening: false,
        });
        trace.standing.store(true, Ordering::Release);
        tracer
    };
    if let Stop::Trap(_) | Stop::Group(_) = stop {
        signal::stand_still(thread);
    }
    let (code, status) = match stop {
        Stop::Group(_) | Stop::Trap(_) => (CLD_STOPPED, stopped.map_or(0, |signal| signal.0)),
        _ => (CLD_TRAPPED, stop.code() & 0x7f),
    };
    if let Some(tracer) = tracer.user() {
        signal::tell_of_stop(tracer.process(), thread, code, status);
    }
    drop(tracer);

    let goes_on = || {
        let listening = {
            let state = trace.state.lock();
            match &state.standing {
                None => return true,
                Some(standing) => standing.listening,
            }
        };
        leaves() || listening && trap_is_due(thread)
    };
    thread.while_resting(|| sched::sleep_until_woken(None, goes_on));

    let (registers, answer) = {
        let mut state = trace.state.lock();
        state.standing = None;
        trace.standing.store(false, Ordering::Release);
        trace.stepped.store(false, Ordering::Relaxed);
        let registers = state.registers.take().expect("the thread left them");
        (registers, state.answer.take())
    };
    *frame = registers.frame;
    // SAFETY: the registers are the thread's own again.
    unsafe { CurrentArch::restore_user_context(&registers.context) };
    // What the tracer asked for takes effect on the way back to user mode.
    thread.notify();
    answer.unwrap_or_default()
}

/// The stop that job control or the tracer wants of `thread`, if any.
fn due_stop(thread: &Thread) -> Option<Stop> {
    let trace = thread.trace();
    if !trace.is_attached() {
        return None;
    }
    let (stopped, stops) = thread.process().group_stop();
    let news = stopped.is_some() && !trace.knows_stop(stops);
    if !news && !trace.is_due() {
        return None;
    }
    let state = trace.state.lock();
    let link = state.link.as_ref()?;
    if link.seized {
        (news || state.interrupt || state.continued)
            .then(|| Stop::Trap(stopped.unwrap_or(Signal::SIGTRAP)))
    } else {
        stopped.filter(|_| news).map(Stop::Group)
    }
}

pub(in crate::process) fn trap_is_due(thread: &Thread) -> bool {
    due_stop(thread).is_some()
}

/// Has the calling thread make the stop that is due, if one is. Reports
/// whether it did.
pub(in crate::process) fn trap(
    task: &Arc<Task>,
    frame: &mut TrapFrame,
    restart: &mut Option<Restart>,
) -> bool {
    let thread = task.user().expect("a user task");
    let Some(stop) = due_stop(thread) else {
        return false;
    };
    let info = stop.siginfo(own_ids(thread));
    show_call(thread, frame, restart, |frame| {
        stand(task, frame, stop, info, 0)
    });
    true
}

/// Has the calling thread, which had a tracer a moment ago, stop before it
/// takes the signal `info`. Changes that to the signal the thread goes on
/// with, and reports whether there is one.
pub(in crate::process) fn signal_stop(
    task: &Arc<Task>,
    frame: &mut TrapFrame,
    restart: &mut Option<Restart>,
    info: &mut Siginfo,
) -> bool {
    let thread = task.user().expect("a user task");
    let signal = Signal(info.si_signo as u32);
    let tracer = thread.trace().tracer();
    let answer = show_call(thread, frame, restart, |frame| {
        stand(task, frame, Stop::Signal(signal), Some(*info), 0)
    });
    let Some(next) = signal_number(answer.signal) else {
        return false;
    };
    // The tracer may have made this one up.
    *info = answer.info.unwrap_or(*info);
    if info.si_signo == next.0 as i32 {
        return true;
    }
    let tracer = tracer.as_ref().and_then(|tracer| tracer.user());
    let (tid, uid) = tracer.map_or((0, 0), |tracer| {
        let own = thread.cred();
        let tid = thread.process().pid_ns().shown(tracer.tid());
        (tid, own.user_ns.shown_uid(tracer.own_cred().uid))
    });
    *info = signal::info_from(next, SI_USER, tid, uid);
    true
}

/// Runs `stop` with the registers saying how the call that a signal
/// interrupted restarts, and takes from them how it does after.
fn show_call(
    thread: &Thread,
    frame: &mut TrapFrame,
    restart: &mut Option<Restart>,
    stop: impl FnOnce(&mut TrapFrame) -> Answer,
) -> Answer {
    let shown = restart.take().and_then(|restart| code_of(thread, restart));
    if let Some(code) = shown {
        frame.show_restart(code);
    }
    frame.forget_syscall();
    let pc = frame.pc();
    let answer = stop(frame);
    // A debugger that moved the program elsewhere wants no restart there.
    let code = frame.hide_restart(shown.filter(|_| frame.pc() == pc));
    *restart = code.map(|code| restart_of(thread, code));
    answer
}

/// Has `frame` say how the call that a signal interrupted would go on.
pub(in crate::process) fn show_restart(
    thread: &Thread,
    frame: &mut TrapFrame,
    restart: Option<Restart>,
) {
    if let Some(code) = restart.and_then(|restart| code_of(thread, restart)) {
        frame.show_restart(code);
    }
}

fn code_of(thread: &Thread, restart: Restart) -> Option<RestartCode> {
    match restart.before_rest()? {
        Restart::Sys => Some(RestartCode::Sys),
        Restart::Always => Some(RestartCode::NoInterrupt),
        Restart::NoHandler => Some(RestartCode::NoHandler),
        Restart::Resume(call) => {
            thread.set_resume(Some(call));
            Some(RestartCode::Block)
        }
        Restart::Never | Restart::Rested(_) => None,
    }
}

fn restart_of(thread: &Thread, code: RestartCode) -> Restart {
    match code {
        RestartCode::Sys => Restart::Sys,
        RestartCode::NoInterrupt => Restart::Always,
        RestartCode::NoHandler => Restart::NoHandler,
        RestartCode::Block => thread.resume().map_or(Restart::Never, Restart::Resume),
    }
}

/// The thread id and user a stop without a signal says it comes from, as the
/// thread itself knows them.
fn own_ids(thread: &Thread) -> (i32, u32) {
    let cred = thread.cred();
    (thread.shown_tid(), cred.user_ns.shown_uid(cred.uid))
}

/// Has the calling thread, which is about to make the system call in
/// `frame`, stop for a tracer that wants to see it. Reports whether the call
/// goes on.
pub(crate) fn enter_call(frame: &mut TrapFrame) -> bool {
    let mode = current().thread().mode();
    if mode == Mode::default() {
        return true;
    }
    super::relax(frame);
    // Behind the call comes the other stop, or the end of a step.
    current().thread().notify();
    if mode.calls || mode.emulates {
        call_stop(frame, CallSide::Entry);
        frame.resume_call();
    }
    let current = current();
    !mode.emulates && !signal::is_killed(current.thread())
}

/// Has the calling thread, behind a system call, stop for a tracer that
/// wants to see it or had the thread step over it. `restart` says how the
/// call goes on if a signal interrupted it. The tracer may have a call that
/// was over restart by its result, but only if a signal is there to take.
pub(crate) fn leave_call(frame: &mut TrapFrame, restart: &mut Option<Restart>) {
    let mode = sched::with_current(|task| task.user().expect("a user task").mode());
    if mode.steps && (!mode.emulates || CurrentArch::STEPS_OVER_EMULATED) {
        signal::force(CurrentArch::call_step_info(frame.pc()));
    } else if mode.calls {
        let current = current();
        let thread = current.thread();
        let interrupted = restart.is_some();
        if let Some(code) = restart.take().and_then(|restart| code_of(thread, restart)) {
            frame.set_return(code.value());
        }
        call_stop(frame, CallSide::Exit);
        *restart = RestartCode::from_value(frame.return_value())
            .filter(|_| frame.syscall_number() as i32 >= 0)
            .filter(|_| interrupted || signal::has_arrived())
            .map(|code| restart_of(thread, code));
    }
}

fn call_stop(frame: &mut TrapFrame, side: CallSide) {
    let current = current();
    let task = current.task();
    let trace = current.thread().trace();
    let marked = trace.has_option(TraceOptions::PTRACE_O_TRACESYSGOOD);
    let stop = Stop::Call { side, marked };
    let held = frame.show_side(side);
    let info = stop.siginfo(own_ids(current.thread()));
    let answer = stand(task, frame, stop, info, side.message());
    frame.hide_side(held);
    // Not quite what a signal at its own stop is, but it arrives.
    if let Some(signal) = signal_number(answer.signal) {
        let _ = signal::send_thread(task, signal::info(signal, SI_KERNEL));
    }
}

/// Has the calling thread stop at `event`, with `message` for its tracer, if
/// that asked to hear of it. Reports whether it did.
pub(crate) fn event(frame: &mut TrapFrame, event: TraceEvent, message: u64) -> bool {
    let current = current();
    let thread = current.thread();
    let asked = thread.trace().has_option(TraceOptions(1 << event.0));
    if asked {
        let stop = Stop::Event(event);
        let info = stop.siginfo(own_ids(thread));
        stand(current.task(), frame, stop, info, message);
    }
    asked
}

/// The event that a `clone` of the calling thread with `flags`, whose child
/// ends with `exit_signal`, is for a tracer that asked to hear of it.
pub(crate) fn clone_event(flags: u64, exit_signal: u64) -> Option<TraceEvent> {
    if flags & abi::CloneFlags::CLONE_UNTRACED.0 != 0 {
        return None;
    }
    let event = ptrace::event_of_clone(flags, exit_signal);
    let current = current();
    let trace = current.thread().trace();
    trace
        .has_option(TraceOptions(1 << event.0))
        .then_some(event)
}

/// Has the calling thread, which a step led into a signal handler, stop at
/// the first instruction of it.
pub(in crate::process) fn enter_handler(task: &Arc<Task>, frame: &mut TrapFrame) {
    let thread = task.user().expect("a user task");
    if thread.mode().steps {
        let info = Stop::Handler.siginfo(own_ids(thread));
        stand(task, frame, Stop::Handler, info, 0);
    }
}

/// Has the calling thread, which ends with `status`, stop once more, while
/// it still has its memory and registers to look at.
pub(in crate::process) fn exit_event(task: &Arc<Task>, status: ExitStatus) {
    let thread = task.user().expect("a user task");
    let trace = thread.trace();
    if !trace.has_option(TraceOptions::PTRACE_O_TRACEEXIT) {
        return;
    }
    let stop = Stop::Event(TraceEvent::PTRACE_EVENT_EXIT);
    let info = stop.siginfo(own_ids(thread));
    // SAFETY: the thread never goes back to the code that has the frame.
    let frame = unsafe { &mut *task.trap_frame() };
    stand(task, frame, stop, info, status.wait_status().into());
}
