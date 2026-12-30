//! A gate before the filesystems that programs serve. Closed, it holds up
//! whoever is about to begin something with one, so that its server comes to
//! the end of what it has to do. Whoever has begun goes on: the gate is only
//! where a call has changed nothing yet and holds no lock.

use core::sync::atomic::{AtomicBool, Ordering};

use spin::Once;

use crate::Path;

static IS_CLOSED: AtomicBool = AtomicBool::new(false);
static WAIT: Once<fn()> = Once::new();

/// Closes the gate. `wait` holds the caller up for as long as it is to be, and
/// is the same each time.
pub fn close(wait: fn()) {
    WAIT.call_once(|| wait);
    IS_CLOSED.store(true, Ordering::Release);
}

pub fn open() {
    IS_CLOSED.store(false, Ordering::Release);
}

#[inline]
pub fn is_closed() -> bool {
    IS_CLOSED.load(Ordering::Relaxed)
}

/// Whether the closed gate is between the caller and the file at `path`.
#[inline]
pub fn is_before(path: &Path) -> bool {
    is_closed() && path.filesystem().is_served_here()
}

/// Has the caller wait if the gate [`is_before`] `path`.
#[inline]
pub fn pass(path: &Path) {
    if is_before(path) {
        if let Some(wait) = WAIT.get() {
            wait();
        }
    }
}
