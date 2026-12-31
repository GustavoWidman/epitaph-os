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
mod watched;

use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use ::perf::{Level, Occurs, Wants};
use abi::Errno;
use cred::Capability;

pub use event::{Event, Target};
pub use file::EventFile;
use watched::Events;
pub use watched::Watched;

use crate::{
    percpu::{PerCpu, MAX_CPUS},
    process::{self, FaultFrom, Thread},
    sched::{self, Task},
    time,
};

/// `kernel.perf_event_paranoid`.
pub static PARANOID: AtomicI32 = AtomicI32::new(2);

/// The open events that count page faults.
static OF_FAULTS: AtomicU32 = AtomicU32::new(0);

/// The events that are for all that a CPU does.
static WHOLE: [Watched; MAX_CPUS] = [const { Watched::new() }; MAX_CPUS];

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

/// `cpu`, the calling one, whose interrupts are masked, goes from `prev` to
/// `next`, one of which has events, or the CPU has. Nothing else runs `next`
/// any more.
#[cold]
pub(crate) fn switch(cpu: &PerCpu, prev: &Task, next: &Task) {
    let now = time::now().as_nanos();
    let whole = &WHOLE[cpu.id];
    if let Some(thread) = prev.user() {
        thread.perf.leave(now);
    }
    whole.count(Occurs::Switch, true);
    let Some(thread) = next.user() else {
        return;
    };
    let has_moved = thread.parked.is_elsewhere(cpu.id);
    if thread.perf.arrive(cpu.id, now, has_moved) {
        thread.notify();
    }
    if has_moved {
        whole.count(Occurs::Migration, true);
    }
}

/// `thread`, the caller, had a page fault that is over.
#[inline]
pub fn fault(thread: &Thread, has_read: bool, from: FaultFrom) {
    if OF_FAULTS.load(Ordering::Relaxed) != 0 {
        count_fault(thread, has_read, from == FaultFrom::Kernel);
    }
}

#[cold]
fn count_fault(thread: &Thread, has_read: bool, in_kernel: bool) {
    let what = Occurs::Fault { has_read };
    let cpu = thread.perf.count(what, in_kernel);
    WHOLE[cpu].count(what, in_kernel);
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
