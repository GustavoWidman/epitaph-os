//! Calls that fail rather than wait.
//!
//! `RWF_NOWAIT` and the inline attempts of a ring's requests run the code
//! every system call runs, with the calling task marked: where that code
//! would wait for a peer, a device or a program, it fails with `EAGAIN`. The
//! places that wait for such things ask [`may_wait`]; the short waits for a
//! lock do not.

use core::sync::atomic::Ordering;

use super::with_current;

/// Runs `call`, which fails with `EAGAIN` where it would wait.
pub fn attempt<R>(call: impl FnOnce() -> R) -> R {
    marked(true, call)
}

/// Runs `call`, which waits as long as it must even inside an [`attempt`]:
/// a page fault in user memory has no one to tell.
pub fn patiently<R>(call: impl FnOnce() -> R) -> R {
    marked(false, call)
}

/// Whether the calling task may wait, which it may outside an [`attempt`].
pub fn may_wait() -> bool {
    with_current(|task| !task.impatient.load(Ordering::Relaxed))
}

fn marked<R>(impatient: bool, call: impl FnOnce() -> R) -> R {
    let before = with_current(|task| task.impatient.swap(impatient, Ordering::Relaxed));
    let result = call();
    with_current(|task| task.impatient.store(before, Ordering::Relaxed));
    result
}
