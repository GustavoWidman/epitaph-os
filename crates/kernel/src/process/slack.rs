//! How late a thread lets its timers be. It is kept and passed on as Linux
//! does; timers here fire as soon as they are due, which any slack allows.

use core::sync::atomic::{AtomicU64, Ordering};

/// What Linux gives the first process, in nanoseconds.
const DEFAULT: u64 = 50_000;

pub struct TimerSlack {
    slack: AtomicU64,
    /// What it goes back to, which is what the thread began with.
    first: AtomicU64,
}

impl TimerSlack {
    pub fn new() -> TimerSlack {
        TimerSlack {
            slack: AtomicU64::new(DEFAULT),
            first: AtomicU64::new(DEFAULT),
        }
    }

    pub fn get(&self) -> u64 {
        self.slack.load(Ordering::Relaxed)
    }

    /// Changes it to `slack`, or with 0 back to the first.
    pub fn set(&self, slack: u64) {
        let slack = match slack {
            0 => self.first.load(Ordering::Relaxed),
            slack => slack,
        };
        self.slack.store(slack, Ordering::Relaxed);
    }

    /// Begins with the slack of the thread that makes this one.
    pub(super) fn inherit(&self, parent: &TimerSlack) {
        self.slack.store(parent.get(), Ordering::Relaxed);
        self.first.store(parent.get(), Ordering::Relaxed);
    }
}
