//! Readiness changes for `poll`. Every file whose readiness can change
//! calls `notify`; a poller re-checks its files whenever the generation
//! moves. One queue for all files keeps the files free of poller lists, at
//! the price of waking pollers that wait on other files.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::{sched::WaitQueue, time::Instant};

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

/// Blocks until a `notify` after `seen` was read, or `deadline` passes.
/// Reports whether a notification came.
pub fn wait(seen: u64, deadline: Option<Instant>) -> bool {
    POLLERS
        .wait_until_deadline(deadline, || (generation() != seen).then_some(()))
        .is_some()
}
