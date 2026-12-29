//! How many frames one thread takes, for a test: other threads and interrupts
//! take some of the machine's meanwhile. Those that go again on their own when
//! memory is short do not count.

use core::{
    ptr,
    sync::atomic::{AtomicIsize, AtomicUsize, Ordering},
};

use crate::{irq, sched};

/// The address of the task whose frames count, or 0.
static TASK: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicIsize = AtomicIsize::new(0);
static OF_DISKS: AtomicUsize = AtomicUsize::new(0);

fn own() -> usize {
    sched::with_current(|task| ptr::from_ref(task).addr())
}

/// Whether the frames of the caller count.
#[inline]
fn counts() -> bool {
    let task = TASK.load(Ordering::Relaxed);
    task != 0 && !irq::on_stack() && task == own()
}

/// The caller took `count` frames, or gave them back if it is negative.
#[inline]
pub(super) fn note(count: isize) {
    if counts() {
        COUNT.fetch_add(count, Ordering::Relaxed);
    }
}

/// The caller puts a page that it took in the cache of a disk, and needs it no
/// longer. The page goes as soon as somebody needs its memory, and what was read
/// ahead never comes where there is none.
pub fn give_to_cache() {
    if counts() {
        COUNT.fetch_sub(1, Ordering::Relaxed);
        OF_DISKS.fetch_add(1, Ordering::Relaxed);
    }
}

/// What a thread took.
pub struct Taken {
    /// How many more frames than it gave back.
    pub frames: usize,
    /// How many pages of disks it read, which are not among those.
    pub of_disks: usize,
}

/// Calls `make` and says what the calling thread has taken by the end of it.
/// Only one thread at a time asks.
pub fn by<T>(make: impl FnOnce() -> T) -> (T, Taken) {
    COUNT.store(0, Ordering::Relaxed);
    OF_DISKS.store(0, Ordering::Relaxed);
    let other = TASK.swap(own(), Ordering::Relaxed);
    assert_eq!(other, 0, "two threads count their frames at once");
    let made = make();
    TASK.store(0, Ordering::Relaxed);
    let taken = Taken {
        frames: COUNT.load(Ordering::Relaxed).max(0) as usize,
        of_disks: OF_DISKS.load(Ordering::Relaxed),
    };
    (made, taken)
}
