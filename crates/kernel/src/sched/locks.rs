//! Tasks that sleep for a lock which the VFS holds across calls into a
//! filesystem, a [`vfs::SleepyMutex`], in lines by the hash of its address.
//!
//! One may wait for such a lock while it holds another and no memory is left.
//! So a wait takes none: a task waits for one lock at a time, and is its own
//! place in the line.

use core::sync::atomic::{AtomicU32, Ordering};

use ::sched::waiters::{Waiter, Waiters};

use super::{current, sleep_until_woken, wait, wake, Task};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    process::signal,
    sync::{self, IrqSpinLock},
};

const LINES: usize = 256;

/// Each is locked as a leaf. Whoever waits keeps the lock at its address
/// alive.
static WAITERS: [IrqSpinLock<Waiters<Task>>; LINES] =
    [const { IrqSpinLock::new(Waiters::new()) }; LINES];

fn line_of(address: usize) -> &'static IrqSpinLock<Waiters<Task>> {
    let mixed = (address as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    &WAITERS[(mixed >> 32) as usize % LINES]
}

/// Has the waiters of the VFS sleep, and those of the spinlocks of other
/// crates do what the kernel's own do.
pub fn init() {
    lock::set_relax(sync::relax);
    vfs::set_sleep(vfs::Sleep {
        wait: wait_for,
        wake: wake_one,
    });
}

/// [`vfs::Sleep::wait`]. With interrupts off the caller cannot sleep.
fn wait_for(word: &AtomicU32, value: u32, killable: bool) -> bool {
    let enabled = CurrentArch::cpu().disable_interrupts();
    CurrentArch::cpu().restore_interrupts(enabled);
    if !enabled {
        sync::relax();
        return false;
    }
    let address = word.as_ptr() as usize;
    let task = current();
    let is_killed = || killable && task.user().is_some_and(signal::is_killed);
    let line = line_of(address);
    wait::leave(&task);
    {
        // The word is read under the lock a waker takes, so one that changes
        // it and then wakes cannot slip in between.
        let mut waiters = line.lock();
        if word.load(Ordering::Relaxed) != value {
            return false;
        }
        waiters.push(task.clone(), address);
    }
    sleep_until_woken(None, || !task.link().is_in_line() || is_killed());
    if task.link().is_in_line() {
        let left = line.lock().remove(&task);
        drop(left);
    }
    is_killed()
}

/// [`vfs::Sleep::wake`].
fn wake_one(address: usize) {
    let left = line_of(address).lock().take_first(address);
    if let Some(left) = left {
        wake(&left.waiter);
    }
}
