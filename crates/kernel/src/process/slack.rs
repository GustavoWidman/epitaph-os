//! How late a thread lets the ends of its sleeps be, so that one interrupt
//! serves several of them. A thread of a real-time policy has no slack.

use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use super::current;
use crate::time::{self, Instant};

/// What Linux gives the first process, in nanoseconds.
const DEFAULT: u64 = 50_000;
/// The most that the length of a wait for files adds.
const MOST: Duration = Duration::from_millis(100);

/// The slack of the calling thread's sleeps.
pub fn own() -> Duration {
    Duration::from_nanos(current().thread().timer_slack.get())
}

/// That of its waits for files until `deadline`: a thousandth of the time
/// left if that is more, and five times as much for a nice thread.
pub fn of_poll(deadline: Option<Instant>) -> Duration {
    let own = own();
    let Some(deadline) = deadline.filter(|_| !own.is_zero()) else {
        return own;
    };
    let left = deadline.saturating_duration_since(time::now());
    let part = match current().task().nice() > 0 {
        true => 200,
        false => 1000,
    };
    own.max((left / part).min(MOST))
}

pub struct TimerSlack {
    slack: AtomicU64,
    /// What it goes back to, which is what the thread began with.
    first: AtomicU64,
}

impl TimerSlack {
    pub(super) fn new() -> TimerSlack {
        TimerSlack {
            slack: AtomicU64::new(DEFAULT),
            first: AtomicU64::new(DEFAULT),
        }
    }

    pub fn get(&self) -> u64 {
        self.slack.load(Ordering::Relaxed)
    }

    /// Both in the form that the next kernel reads.
    pub(super) fn recorded(&self) -> [u64; 2] {
        let TimerSlack { slack, first } = self;
        [slack, first].map(|slack| slack.load(Ordering::Relaxed))
    }

    /// The opposite of [`TimerSlack::recorded`].
    pub(super) fn arrived(slacks: [u64; 2]) -> TimerSlack {
        let [slack, first] = slacks.map(AtomicU64::new);
        TimerSlack { slack, first }
    }

    /// Changes it to `slack`, or with 0 back to the first.
    pub fn set(&self, slack: u64) {
        let slack = match slack {
            0 => self.first.load(Ordering::Relaxed),
            slack => slack,
        };
        self.slack.store(slack, Ordering::Relaxed);
    }

    /// Follows a change of the thread's policy.
    pub fn follow(&self, is_realtime: bool) {
        if is_realtime {
            self.slack.store(0, Ordering::Relaxed);
        } else if self.get() == 0 {
            self.set(0);
        }
    }

    /// Begins with the slack of the thread that makes this one.
    pub(super) fn inherit(&self, parent: &TimerSlack) {
        self.slack.store(parent.get(), Ordering::Relaxed);
        self.first.store(parent.get(), Ordering::Relaxed);
    }
}
