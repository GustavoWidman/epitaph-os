//! How many frames one thread takes, for a test: other threads and interrupts
//! take some of the machine's meanwhile.

use core::{
    ptr,
    sync::atomic::{AtomicIsize, AtomicUsize, Ordering},
};

use crate::{irq, sched};

/// The address of the task whose frames count, or 0.
static TASK: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicIsize = AtomicIsize::new(0);

fn own() -> usize {
    sched::with_current(|task| ptr::from_ref(task).addr())
}

/// The caller took `count` frames, or gave them back if it is negative.
#[inline]
pub(super) fn note(count: isize) {
    let task = TASK.load(Ordering::Relaxed);
    if task != 0 && !irq::on_stack() && task == own() {
        COUNT.fetch_add(count, Ordering::Relaxed);
    }
}

/// Calls `make` and says how many more frames the calling thread has taken
/// than given back by the end of it. Only one thread at a time asks.
pub fn by<T>(make: impl FnOnce() -> T) -> (T, usize) {
    COUNT.store(0, Ordering::Relaxed);
    let other = TASK.swap(own(), Ordering::Relaxed);
    assert_eq!(other, 0, "two threads count their frames at once");
    let made = make();
    TASK.store(0, Ordering::Relaxed);
    let count = COUNT.load(Ordering::Relaxed);
    (made, count.max(0) as usize)
}
