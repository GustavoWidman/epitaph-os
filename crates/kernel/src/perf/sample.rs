//! What a sample says of the moment at which it is taken.

use ::perf::{
    record::{context, field, misc, Origin},
    Attr, Clock, Flags,
};
use abi::Errno;

use super::output;
use crate::{
    arch::{TrapFrame, UserFrame as _},
    namespace::PidNs,
    percpu::PerCpu,
    process::Thread,
    sched::Task,
    time::{self, wall},
};

/// The most calls of a chain, `kernel.perf_event_max_stack`.
pub const DEEPEST: usize = 127;

/// Room for a chain, with what says where its parts begin.
pub(super) type Calls = [u64; DEEPEST + 2];

/// `EINVAL` if this machine has not all registers that `attr` asks for, and
/// `EOVERFLOW` if no chain is as long as it asks for.
pub fn check(attr: &Attr) -> Result<(), Errno> {
    attr.check_registers(TrapFrame::SAMPLED)?;
    match usize::from(attr.depth) > DEEPEST {
        true => Err(Errno::EOVERFLOW),
        false => Ok(()),
    }
}

/// Where the CPU was.
#[derive(Clone, Copy)]
pub(super) enum At {
    Program,
    /// At this instruction of the kernel.
    Kernel(u64),
}

/// What an event takes a sample of.
#[derive(Clone, Copy)]
pub(super) struct Moment<'a> {
    pub task: &'a Task,
    pub cpu: usize,
    pub at: At,
    /// The address that a page fault was about.
    pub address: u64,
    /// The CPU has the address space of the task.
    pub has_memory: bool,
    pub now: u64,
}

impl<'a> Moment<'a> {
    /// The one that the interrupt that `cpu`, the calling one, serves found.
    pub(super) fn interrupted(cpu: &PerCpu, task: &'a Task, now: u64) -> Moment<'a> {
        Moment {
            task,
            cpu: cpu.id,
            at: match cpu.found.get() {
                0 => At::Program,
                pc => At::Kernel(pc),
            },
            address: 0,
            has_memory: true,
            now,
        }
    }

    pub(super) fn is_in_kernel(&self) -> bool {
        matches!(self.at, At::Kernel(_))
    }

    /// The registers with which the thread entered the kernel.
    pub(super) fn registers(&self) -> Option<&'a TrapFrame> {
        self.task.user()?;
        // SAFETY: the task is a thread of a program, which runs on this CPU or
        // has just stopped to. It keeps the place at the top of its stack for
        // these, and nothing but itself writes to them, in the kernel.
        Some(unsafe { &*self.task.trap_frame() })
    }

    pub(super) fn instruction(&self) -> u64 {
        match self.at {
            At::Program => self.registers().map_or(0, |registers| registers.pc()),
            At::Kernel(pc) => pc,
        }
    }

    pub(super) fn misc(&self) -> u16 {
        match self.at {
            At::Program => misc::USER,
            At::Kernel(_) => misc::KERNEL,
        }
    }

    /// Puts the calls that led here into `calls`, the innermost first, as `attr`
    /// asks. Returns how many words those are.
    pub(super) fn chain(&self, attr: &Attr, calls: &mut Calls) -> usize {
        if !attr.has_field(field::CALLCHAIN) {
            return 0;
        }
        let most = match usize::from(attr.depth) {
            0 => DEEPEST,
            depth => depth.min(DEEPEST),
        };
        let mut len = 0;
        let mut left = most;
        let mut put = |word, is_call| {
            calls[len] = word;
            len += 1;
            left -= usize::from(is_call);
            left != 0
        };
        if let (At::Kernel(pc), false) = (self.at, attr.has(Flags::EXCLUDE_CALLCHAIN_KERNEL)) {
            put(context::KERNEL, false);
            if !put(pc, true) {
                return len;
            }
        }
        let registers = self.registers();
        let registers = registers.filter(|_| !attr.has(Flags::EXCLUDE_CALLCHAIN_USER));
        if let Some(registers) = registers {
            put(context::USER, false);
            let mut goes_on = put(registers.pc(), true);
            let mut frame = registers.frame_pointer();
            while goes_on && self.has_memory {
                // The frame of the caller, and where the call returns to.
                let mut pair = [0; 16];
                if !frame.is_multiple_of(8) || output::peek(frame, &mut pair) != pair.len() {
                    break;
                }
                let [next, from] = pair.as_chunks::<8>().0 else {
                    break;
                };
                let (next, from) = (u64::from_ne_bytes(*next), u64::from_ne_bytes(*from));
                if from == 0 {
                    break;
                }
                goes_on = put(from, true);
                // Callers are further up. Whatever leads elsewhere is no frame.
                if next <= frame {
                    break;
                }
                frame = next;
            }
        }
        len
    }

    /// Which thread, time and CPU a record of an event with `attr` belongs to.
    /// The numbers are those that `pids` has for the thread.
    pub(super) fn origin(&self, attr: &Attr, id: u64, pids: &PidNs) -> Origin {
        let (pid, tid) = self
            .task
            .user()
            .map_or((0, 0), |thread| numbers(thread, pids));
        Origin {
            pid,
            tid,
            time: match attr.clock {
                Clock::Own | Clock::Monotonic | Clock::Boottime => self.now,
                Clock::MonotonicRaw => time::nanos(time::raw()),
                Clock::Realtime => time::nanos(time::realtime()),
                Clock::Tai => time::nanos(wall::atomic_time()),
            },
            id,
            stream: id,
            cpu: self.cpu as u32,
        }
    }
}

/// The numbers of the process of `thread` and of the thread itself.
pub(super) fn numbers(thread: &Thread, pids: &PidNs) -> (u32, u32) {
    let shown = |pid| pids.shown(pid) as u32;
    (shown(thread.process().pid()), shown(thread.tid()))
}
