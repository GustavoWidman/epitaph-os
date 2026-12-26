//! Times that go in steps, and exact ones between them.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Keeps the times of a clock that steps in order with exact ones that some
/// get between two steps: whoever asks after one was given gets no earlier
/// one. All are nanoseconds of the same clock, which never goes back. It has a
/// cache line to itself, as every CPU may change it at any time.
#[derive(Debug, Default)]
#[repr(align(64))]
pub struct Floor(AtomicU64);

impl Floor {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// The time to give for the last `step` of the clock.
    #[inline(always)]
    pub fn at_step(&self, step: u64) -> u64 {
        step.max(self.0.load(Relaxed))
    }

    /// A time after every one given so far, where the clock reads `now` and
    /// its last step was `step`.
    pub fn after_all(&self, now: u64, step: u64) -> u64 {
        let mut last = self.0.load(Relaxed);
        loop {
            let time = now.max(step.max(last) + 1);
            match self.0.compare_exchange_weak(last, time, Relaxed, Relaxed) {
                Ok(_) => return time,
                Err(other) => last = other,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{sync::atomic::AtomicBool, thread, vec::Vec};

    use super::*;

    const STEP: u64 = 1000;

    #[test]
    fn a_step_is_not_before_an_exact_time() {
        let floor = Floor::new();
        assert_eq!(floor.at_step(3000), 3000);
        assert_eq!(floor.after_all(3400, 3000), 3400);
        assert_eq!(floor.at_step(3000), 3400);
        assert_eq!(floor.at_step(4000), 4000);
    }

    #[test]
    fn an_exact_time_is_after_all_before_it() {
        let floor = Floor::new();
        // The clock reads the step itself, which others may have had.
        assert_eq!(floor.after_all(3000, 3000), 3001);
        // It has not moved since, or this CPU read it before another did.
        assert_eq!(floor.after_all(3000, 3000), 3002);
        assert_eq!(floor.after_all(2990, 2000), 3003);
    }

    #[test]
    fn times_of_many_threads_are_apart_and_in_order() {
        let (floor, clock) = (Floor::new(), AtomicU64::new(STEP));
        let done = AtomicBool::new(false);
        let mut exact: Vec<u64> = thread::scope(|scope| {
            let threads: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        let mut own = Vec::new();
                        for _ in 0..10_000 {
                            let now = clock.fetch_add(1, Relaxed);
                            let time = floor.after_all(now, now - now % STEP);
                            assert!(own.last().is_none_or(|&last| time > last));
                            own.push(time);
                        }
                        own
                    })
                })
                .collect();
            scope.spawn(|| {
                let mut last = 0;
                while !done.load(Relaxed) {
                    let now = clock.load(Relaxed);
                    let time = floor.at_step(now - now % STEP);
                    assert!(time >= last);
                    last = time;
                }
            });
            let exact = threads.into_iter().map(|thread| thread.join().unwrap());
            let exact = exact.collect::<Vec<_>>().concat();
            done.store(true, Relaxed);
            exact
        });
        let count = exact.len();
        exact.sort_unstable();
        exact.dedup();
        assert_eq!(exact.len(), count);
    }
}
