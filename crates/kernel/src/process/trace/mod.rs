//! Threads that a debugger holds with `ptrace`.
//!
//! A tracer is a thread, and what it traces are threads: its process keeps
//! them in a list that its lock guards, and each has a [`Trace`] that names
//! the tracer. A traced thread stops where Linux has it stop: before it
//! takes a signal, when its process stops or continues, at either side of a
//! system call, and at the events its tracer asked to hear of. It then puts
//! its registers in its [`Trace`] and sleeps. The tracer reads and changes
//! them there, under the lock, and the thread takes them back when it goes
//! on. So nothing of a thread that runs is ever touched from outside, and a
//! kill or a tracer that dies only has to wake it.
//!
//! What the thread does is in `tracee`, what others do to it in `tracer`,
//! who may is in `access`, and its memory is in `memory`.
//!
//! Locks go from that of the tracer's family to that of a [`Trace`] to that
//! of the state of the traced process.

pub mod access;
pub mod memory;
mod tracee;
mod tracer;

use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use abi::{ptrace::TraceOptions, Siginfo, Signal};
use ptrace::Stop;

pub(crate) use self::tracee::{clone_event, enter_call, event, leave_call};
pub(super) use self::tracee::{
    enter_handler, exit_event, show_restart, signal_stop, trap, trap_is_due,
};
pub(super) use self::tracer::{
    adopt_thread, end, ends_with_tracer, expect_trap, forget_leader, inherit, is_traced_by, report,
    retire, tell_of_end, unlink, Report, Seal,
};
pub use self::tracer::{attach, detach, interrupt, listen, resume, trace_me, tracee, with_held};
use super::{current, Pid, Thread};
use crate::namespace::PidNs;
use crate::{
    arch::{Breakpoints, CurrentArch, Debug, Registers, TrapFrame, User, UserFrame},
    sched::{self, Task},
    sync::IrqSpinLock,
};

/// What a thread has to do at a system call besides the call, as bits of
/// [`Thread::call_work`].
/// It has limits of `seccomp`.
pub(crate) const LIMITED: u8 = 1;
const CALLS: u8 = 1 << 1;
const EMULATES: u8 = 1 << 2;
const STEPS: u8 = 1 << 3;
/// A translator makes the calls.
pub(crate) const TRANSLATED: u8 = 1 << 4;

/// How a thread runs until it next has a reason to stop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mode {
    /// It stops at either side of a system call.
    pub calls: bool,
    /// It stops before a system call, which then does not run.
    pub emulates: bool,
    /// It stops after one instruction.
    pub steps: bool,
}

impl Mode {
    fn bits(self) -> u8 {
        let bit = |set: bool, bit: u8| if set { bit } else { 0 };
        bit(self.calls, CALLS) | bit(self.emulates, EMULATES) | bit(self.steps, STEPS)
    }

    fn of(bits: u8) -> Mode {
        Mode {
            calls: bits & CALLS != 0,
            emulates: bits & EMULATES != 0,
            steps: bits & STEPS != 0,
        }
    }
}

/// The side of one thread that a tracer sees.
pub struct Trace {
    /// The thread has a tracer.
    attached: AtomicBool,
    /// The thread has had one, so that it may have breakpoints.
    involved: AtomicBool,
    /// The thread stands still for its tracer.
    standing: AtomicBool,
    /// The tracer, or a `SIGCONT`, wants the thread to stop.
    due: AtomicBool,
    /// The last stop of its process that the thread told its tracer of, as
    /// the process counts them.
    told: AtomicU64,
    /// The mark in the thread's frame that has it step is the tracer's and
    /// not the program's own.
    forced: AtomicBool,
    /// The CPU made the step that the tracer asked for, and is to say so as
    /// soon as the thread is back in user mode. That holds until a stop.
    stepped: AtomicBool,
    /// This CPU looks for the thread's breakpoints.
    armed: AtomicBool,
    /// The thread ends, and traces nobody any more. Written under the lock
    /// of its process's family.
    retired: AtomicBool,
    state: IrqSpinLock<State>,
}

#[derive(Default)]
struct State {
    link: Option<Link>,
    standing: Option<Standing>,
    /// What the thread takes along from the stop that its tracer ended.
    answer: Option<Answer>,
    /// The registers of a thread that stands, until it takes them back.
    registers: Option<Box<Registers>>,
    /// `PTRACE_INTERRUPT` asked for a stop.
    interrupt: bool,
    /// The process was continued, which a tracer that seized the thread
    /// hears of.
    continued: bool,
    breakpoints: Option<Box<Breakpoints>>,
    /// A [`Seal`] keeps tracers off.
    sealed: bool,
    end: End,
}

/// What a tracer holds a thread by.
#[derive(Clone)]
struct Link {
    tracer: Arc<Task>,
    /// Attached with `PTRACE_SEIZE`.
    seized: bool,
    options: TraceOptions,
    /// The tracer could trace any process when it attached.
    privileged: bool,
}

/// A stop the thread is at.
pub struct Standing {
    pub stop: Stop,
    /// A wait has reported it.
    reported: bool,
    /// What `PTRACE_GETSIGINFO` shows.
    pub info: Option<Siginfo>,
    /// What `PTRACE_GETEVENTMSG` shows.
    pub message: u64,
    /// `PTRACE_LISTEN` left the thread here, to tell of the next change.
    listening: bool,
}

/// How a stop ended.
#[derive(Default)]
struct Answer {
    /// The signal the thread goes on with, or 0.
    signal: u32,
    info: Option<Siginfo>,
}

/// Whether a thread has ended.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum End {
    #[default]
    Alive,
    /// It is on its way out, and nobody attaches any more.
    Ending(super::ExitStatus),
    /// It is gone, and its tracer may collect it.
    Gone(super::ExitStatus),
}

/// What a tracer sees of a thread that stands.
pub struct Held<'a> {
    pub registers: &'a mut Registers,
    pub standing: &'a mut Standing,
    pub options: &'a mut TraceOptions,
    breakpoints: &'a mut Option<Box<Breakpoints>>,
}

impl Held<'_> {
    /// The registers and the breakpoints.
    pub fn parts(&mut self) -> (&mut Registers, &mut Breakpoints) {
        let breakpoints = self.breakpoints.get_or_insert_default();
        (self.registers, breakpoints)
    }
}

impl Trace {
    pub(super) fn new() -> Trace {
        Trace {
            attached: AtomicBool::new(false),
            involved: AtomicBool::new(false),
            standing: AtomicBool::new(false),
            due: AtomicBool::new(false),
            told: AtomicU64::new(0),
            forced: AtomicBool::new(false),
            stepped: AtomicBool::new(false),
            armed: AtomicBool::new(false),
            retired: AtomicBool::new(false),
            state: IrqSpinLock::new(State::default()),
        }
    }

    /// Whether a tracer holds the thread.
    pub fn is_attached(&self) -> bool {
        self.attached.load(Ordering::Acquire)
    }

    /// Whether the thread has ended and is there for its tracer only.
    pub fn is_gone(&self) -> bool {
        matches!(self.state.lock().end, End::Gone(_))
    }

    /// Whether the thread stands still for its tracer.
    pub fn is_standing(&self) -> bool {
        self.standing.load(Ordering::Acquire)
    }

    /// Whether a stop is due that no signal and no group stop asks for.
    pub(super) fn is_due(&self) -> bool {
        self.due.load(Ordering::Acquire)
    }

    /// Whether the tracer knows of stop number `stops` of the process, so
    /// that the thread may run though its process is stopped.
    pub(super) fn knows_stop(&self, stops: u64) -> bool {
        self.is_attached() && self.told.load(Ordering::Acquire) == stops
    }

    fn tracer(&self) -> Option<Arc<Task>> {
        if !self.is_attached() {
            return None;
        }
        let state = self.state.lock();
        state.link.as_ref().map(|link| link.tracer.clone())
    }

    /// The thread id of the tracer as `ns` shows it, 0 without one.
    pub fn tracer_pid(&self, ns: &PidNs) -> Pid {
        self.tracer()
            .and_then(|tracer| Some(ns.shown(tracer.user()?.tid())))
            .unwrap_or(0)
    }

    /// Whether a tracer holds the thread that could not hold a program with
    /// more privileges.
    pub(super) fn is_held_by_unprivileged(&self) -> bool {
        self.is_attached() && (self.state.lock().link.as_ref()).is_some_and(|link| !link.privileged)
    }

    /// The user registers of a thread that stands, as its tracer left them.
    pub(super) fn shown_frame(&self) -> Option<TrapFrame> {
        let state = self.state.lock();
        Some(state.registers.as_ref()?.frame)
    }

    fn has_option(&self, option: TraceOptions) -> bool {
        self.is_attached()
            && (self.state.lock().link.as_ref()).is_some_and(|link| link.options.contains(option))
    }

    /// Whether a new program is a signal to the tracer, which did not seize
    /// the thread.
    pub(super) fn wants_exec_signal(&self) -> bool {
        self.is_attached() && (self.state.lock().link.as_ref()).is_some_and(|link| !link.seized)
    }

    /// Whether the tracer keeps the thread's filters from acting.
    pub fn suspends_seccomp(&self) -> bool {
        self.has_option(TraceOptions::PTRACE_O_SUSPEND_SECCOMP)
    }

    /// Runs `f` on the thread's breakpoints, under a lock.
    pub(super) fn with_breakpoints_of<R>(&self, f: impl FnOnce(&Breakpoints) -> R) -> R {
        let mut state = self.state.lock();
        f(state.breakpoints.get_or_insert_default())
    }

    /// What `execve` does: breakpoints were for the old program.
    pub(super) fn drop_breakpoints(&self) {
        self.state.lock().breakpoints = None;
    }

    /// Takes the thread's breakpoints off this CPU, which switches to
    /// another thread. Reports whether there were any there.
    #[inline]
    pub(crate) fn disarm(&self) -> bool {
        let armed = self.armed.load(Ordering::Relaxed);
        if armed {
            self.armed.store(false, Ordering::Relaxed);
            CurrentArch::disarm();
        }
        armed
    }
}

impl Thread {
    pub fn trace(&self) -> &Trace {
        &self.trace
    }

    /// Whether a system call of the thread is more than the call: bits that
    /// are zero for a thread without limits or a tracer.
    #[inline]
    pub(crate) fn call_work(&self) -> u8 {
        self.call_work.load(Ordering::Acquire)
    }

    pub(super) fn add_call_work(&self, bits: u8) {
        self.call_work.fetch_or(bits, Ordering::AcqRel);
    }

    /// Says whether a translator makes the thread's calls.
    pub(super) fn set_translated(&self, is_translated: bool) {
        self.call_work.fetch_and(!TRANSLATED, Ordering::AcqRel);
        if is_translated {
            self.add_call_work(TRANSLATED);
        }
    }

    /// How the tracer has the thread run.
    pub(crate) fn mode(&self) -> Mode {
        Mode::of(self.call_work())
    }

    /// Only while the thread stands, or when its tracer lets go of it.
    fn set_mode(&self, mode: Mode) {
        self.call_work
            .fetch_and(!(CALLS | EMULATES | STEPS), Ordering::AcqRel);
        self.add_call_work(mode.bits());
    }
}

/// The pid namespace of the tracer of `thread`, whose numbers it goes by.
pub(crate) fn tracer_ns(thread: &Thread) -> Option<PidNs> {
    let tracer = thread.trace().tracer()?;
    Some(tracer.user()?.process().pid_ns().clone())
}

/// Whether the calling thread traces `thread`.
pub(crate) fn is_traced_by_caller(thread: &Thread) -> bool {
    tracer::is_traced_by(thread, current().task())
}

/// Whether the calling thread has ever had a tracer.
pub(crate) fn is_involved() -> bool {
    sched::with_current(|task| {
        let trace = &task.user().expect("a user task").trace;
        trace.involved.load(Ordering::Relaxed)
    })
}

/// Takes the tracer's mark for a step out of `frame`, the calling thread's,
/// before anyone looks at it.
pub(crate) fn relax(frame: &mut TrapFrame) {
    sched::with_current(|task| {
        let trace = &task.user().expect("a user task").trace;
        if trace.involved.load(Ordering::Relaxed) && trace.forced.swap(false, Ordering::Relaxed) {
            // A CPU that is told of steps takes the mark away as it makes one.
            if CurrentArch::CPU_STEPS && !frame.steps() {
                trace.stepped.store(true, Ordering::Relaxed);
            }
            frame.set_steps(false);
        }
    });
}

/// What the calling thread, which entered the kernel with `frame`, has in its
/// registers.
pub(super) fn own_registers(frame: &TrapFrame) -> Registers {
    let mut frame = *frame;
    relax(&mut frame);
    let mut context = CurrentArch::new_user_context();
    // SAFETY: `context` is a local nothing else touches.
    unsafe { CurrentArch::save_user_context(&mut context) };
    Registers { frame, context }
}

/// Has the calling thread, which goes back to user mode with `frame`, step
/// and stop at its breakpoints as its tracer wants. A switch to another
/// thread takes that off the CPU and has the thread come here again.
pub(crate) fn tense(frame: &mut TrapFrame) {
    sched::with_current(|task| {
        let thread = task.user().expect("a user task");
        let trace = &thread.trace;
        if !trace.involved.load(Ordering::Relaxed) {
            return;
        }
        let steps = thread.mode().steps;
        if steps && !frame.steps() && !trace.stepped.load(Ordering::Relaxed) {
            frame.set_steps(true);
            trace.forced.store(true, Ordering::Relaxed);
        }
        // The lock keeps the thread on this CPU.
        let mut state = trace.state.lock();
        let looks = (state.breakpoints.as_deref()).is_some_and(CurrentArch::is_armed);
        if looks || steps && CurrentArch::CPU_STEPS {
            trace.armed.store(true, Ordering::Relaxed);
            let breakpoints = state.breakpoints.get_or_insert_default();
            CurrentArch::arm(breakpoints, steps);
        } else {
            trace.disarm();
        }
    });
}

/// Runs `f` on the breakpoints of the calling thread, which may have none.
#[cfg_attr(target_arch = "aarch64", expect(dead_code))]
pub(crate) fn with_breakpoints<R>(f: impl FnOnce(&mut Breakpoints) -> R) -> R {
    sched::with_current(|task| {
        let mut state = task.user().expect("a user task").trace.state.lock();
        match &mut state.breakpoints {
            Some(breakpoints) => f(breakpoints),
            None => f(&mut Breakpoints::default()),
        }
    })
}

/// The signal `number` names, for 1 to 64.
fn signal_number(number: u32) -> Option<Signal> {
    (number != 0).then_some(Signal(number))
}
