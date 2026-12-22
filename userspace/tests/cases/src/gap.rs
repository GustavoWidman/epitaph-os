//! How long something keeps others waiting.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// Calls `step` until `done` has a value other than 0, and returns the
/// longest time from the end of one call to the end of the next. The first
/// counts from `start`, which has to be from before what may keep the caller
/// waiting began: the caller may not run again until that is over.
pub fn longest(start: Instant, done: &AtomicU32, mut step: impl FnMut()) -> Duration {
    let mut last = start;
    let mut longest = Duration::ZERO;
    loop {
        let is_done = done.load(Ordering::SeqCst) != 0;
        step();
        let now = Instant::now();
        longest = longest.max(now - last);
        last = now;
        if is_done {
            return longest;
        }
    }
}
