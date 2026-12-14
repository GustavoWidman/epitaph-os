//! Readiness changes for `poll`. Every file whose readiness can change
//! calls `notify`; a poller re-checks its files whenever the generation
//! moves. One queue for all files keeps the files free of poller lists, at
//! the price of waking pollers that wait on other files.

use core::sync::atomic::{AtomicU64, Ordering};

use abi::Errno;

use crate::{
    process::signal::{self, Restart},
    sched::WaitQueue,
    time::Instant,
};

static GENERATION: AtomicU64 = AtomicU64::new(0);
static POLLERS: WaitQueue = WaitQueue::new();

/// The value `wait` compares against: read it before checking the files.
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

/// Some file may have become ready.
pub fn notify() {
    GENERATION.fetch_add(1, Ordering::AcqRel);
    POLLERS.wake_all();
}

/// Blocks until a `notify` after `seen` was read, or `deadline` passes,
/// and reports whether a notification came. A signal interrupts the wait
/// with `EINTR`; the call restarts only when no handler runs.
pub fn wait(seen: u64, deadline: Option<Instant>) -> Result<bool, Errno> {
    let woke = signal::wait(&POLLERS, deadline, Restart::NoHandler, || {
        (generation() != seen).then_some(())
    })?;
    Ok(woke.is_some())
}
