//! What `perf_event_open` counts.
//!
//! A program opens an event for one thing that happens, in a thread or on a
//! whole CPU, and reads from it how often that was and for how long the event
//! looked. A thread keeps the events that are for it in its [`Watched`], and a
//! CPU those that are for all that it does in one of the same kind.
//!
//! An inherited event is for the threads and processes too that its thread
//! makes. They all have the same event, which counts for each CPU by itself
//! ([`::perf::Tally`]), and a thread that is made takes over the list of its
//! maker. So neither a fork nor a read, a stop or the end of an event looks at
//! every thread of a large family.
//!
//! The end of an event takes it out of the list of the thread that it was opened
//! for. Another thread that inherited it drops it the next time that it goes back
//! to its program, as nothing but the thread and its CPU has its list at hand.
//!
//! A machine on which nobody counts pays for a look at what a task switch, a page
//! fault, a fork, an `execve` and the end of a thread have in reach anyway.

mod event;
mod file;
mod output;
mod records;
mod sample;
mod watched;

use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use ::perf::{Level, Occurs, Share, Wants};
use abi::Errno;
use cred::Capability;

use sample::{At, Moment};

pub use event::{Event, Target};
pub use file::{map, EventFile};
pub use records::{made, mapped, named};
pub use sample::{check as check_sample, DEEPEST};
use watched::Events;
pub use watched::Watched;

use crate::{
    percpu::{self, PerCpu, MAX_CPUS},
    process::{self, FaultFrom, Thread},
    sched::{self, State, Task},
    sync::IrqSpinLock,
    time, uaccess,
};

/// `kernel.perf_event_paranoid`.
pub static PARANOID: AtomicI32 = AtomicI32::new(2);

/// `kernel.perf_event_max_sample_rate`: the most samples in a second that a
/// program may ask for.
pub static MOST_IN_A_SECOND: AtomicU32 = AtomicU32::new(100_000);

/// `kernel.perf_event_mlock_kb`: how large a ring may be, in KiB, that takes no
/// right to lock memory.
pub static RING_KIB: AtomicU32 = AtomicU32::new(516);

/// The open events that want records of what threads do beside what is counted.
static OF_RECORDS: AtomicU32 = AtomicU32::new(0);

/// The open events that count page faults.
static OF_FAULTS: AtomicU32 = AtomicU32::new(0);

/// The events that are for all that a CPU does.
static WHOLE: [Watched; MAX_CPUS] = [const { Watched::new() }; MAX_CPUS];

/// What samples take of each CPU.
static SHARES: [Taken; MAX_CPUS] = [const { Taken(IrqSpinLock::new(Share::new())) }; MAX_CPUS];

/// On a cache line of its own.
#[repr(align(64))]
struct Taken(IrqSpinLock<Share>);

/// Whether the caller may see what others do in the kernel, whatever
/// [`PARANOID`] says.
pub fn is_privileged() -> bool {
    process::capable(Capability::Perfmon) || process::capable(Capability::SysAdmin)
}

/// `EACCES` unless the caller may have an event that `wants` this.
pub fn check(wants: Wants) -> Result<(), Errno> {
    let allowed = Level(PARANOID.load(Ordering::Relaxed)).check(wants);
    allowed.or_else(|err| is_privileged().then_some(()).ok_or(err))
}

/// `EINVAL` if `rate` is more samples in a second than a program may ask for.
pub fn check_rate(rate: u64) -> Result<(), Errno> {
    match rate > MOST_IN_A_SECOND.load(Ordering::Relaxed).into() {
        true => Err(Errno::EINVAL),
        false => Ok(()),
    }
}

/// `cpu`, the calling one, whose interrupts are masked, goes from `prev` to
/// `next`, one of which has events, or the CPU has. Nothing else runs `next`
/// any more.
#[cold]
pub(crate) fn switch(cpu: &PerCpu, prev: &Task, next: &Task) {
    let whole = &WHOLE[cpu.id];
    // The CPU still has the address space of the last one.
    let moment = |task, has_memory| Moment {
        task,
        cpu: cpu.id,
        at: At::Kernel(sched::yield_now as *const () as u64),
        address: 0,
        has_memory,
        now: time::now().as_nanos(),
    };
    let last = moment(prev, true);
    records::switched(&last, next, true, prev.state() == State::Running);
    if let Some(thread) = prev.user() {
        thread.perf.leave(&last);
    }
    whole.count(Occurs::Switch, &last);
    let first = moment(next, false);
    if let Some(thread) = next.user() {
        let has_moved = thread.parked.is_elsewhere(cpu.id);
        if thread.perf.arrive(&first, has_moved) {
            thread.notify();
        }
        if has_moved {
            whole.count(Occurs::Migration, &first);
        }
    }
    records::switched(&first, prev, false, false);
}

/// `thread`, the caller, had a page fault at `address` that is over.
#[inline]
pub fn fault(thread: &Thread, address: u64, has_read: bool, from: FaultFrom) {
    if OF_FAULTS.load(Ordering::Relaxed) != 0 {
        count_fault(thread, address, has_read, from);
    }
}

#[cold]
fn count_fault(thread: &Thread, address: u64, has_read: bool, from: FaultFrom) {
    let what = Occurs::Fault { has_read };
    sched::with_current(|task| {
        // It stays on its CPU, as nobody has it switch here.
        let moment = Moment {
            task,
            cpu: percpu::this().id,
            at: match from {
                FaultFrom::User => At::Program,
                FaultFrom::Kernel => At::Kernel(uaccess::copy_from_user as *const () as u64),
            },
            address,
            has_memory: true,
            now: time::now().as_nanos(),
        };
        thread.perf.count(what, &moment);
        WHOLE[moment.cpu].count(what, &moment);
    });
}

/// The events that a new thread inherits.
pub struct Heritage(Option<Events>);

/// What a thread that `thread`, the caller, makes inherits from it. `is_thread`
/// says whether that is one more thread of the same process.
#[inline]
pub fn heritage(thread: &Thread, is_thread: bool) -> Result<Heritage, Errno> {
    match thread.perf.has_any() {
        true => thread.perf.heritage(is_thread).map(Heritage),
        false => Ok(Heritage(None)),
    }
}

impl Heritage {
    /// Gives them to `child`, which has yet to run.
    #[inline]
    pub fn go_to(self, child: &Task) {
        if let Some(events) = self.0 {
            let heir = &child.user().expect("a user task").perf;
            heir.take_over(child, events);
        }
    }
}

/// The calling thread is about to run another program. If `is_guarded`, that is
/// one that whoever looked at the last one may not look at.
#[inline]
pub fn exec(task: &Task, thread: &Thread, is_guarded: bool) {
    if thread.perf.has_any() {
        thread.perf.exec(task, is_guarded);
    }
}

/// The calling thread ends.
pub fn exit(task: &Task, thread: &Thread) {
    records::ended(task, thread);
    thread.perf.end(task);
}

/// Turns every event that the calling thread opened on or off.
pub fn set_opened_on(thread: &Thread, is_on: bool) {
    let opened = thread.perf.opened();
    opened.iter().for_each(|event| event.set_on(is_on));
}

/// Has the calling thread drop inherited events that are closed, with nothing
/// held.
#[inline]
pub fn tidy() {
    sched::with_current(|task| {
        if let Some(thread) = task.user().filter(|thread| thread.perf.is_stale()) {
            thread.perf.tidy(task);
        }
    });
}
