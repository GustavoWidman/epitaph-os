//! Kernel timers: a callback at an instant of the monotonic clock, run by
//! the timer interrupt of the CPU that armed it.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::{
    arch::{CurrentArch, Platform},
    percpu,
    time::Instant,
};

/// What runs when a timer is due. It runs in the timer interrupt, so it
/// must not block.
pub trait Expiry: Send + Sync {
    fn expire(self: Arc<Self>, key: TimerKey);
}

/// One arming of a timer; `cancel` takes it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimerKey {
    deadline: Instant,
    id: u64,
    cpu: usize,
}

impl TimerKey {
    pub fn deadline(self) -> Instant {
        self.deadline
    }
}

/// A CPU's armed timers, latest first, so the next one due is popped from
/// the end. The list keeps its room, so re-arming a periodic timer does not
/// allocate.
pub(super) struct Timers {
    armed: Vec<(TimerKey, Arc<dyn Expiry>)>,
}

impl Timers {
    pub(super) const fn new() -> Timers {
        Timers { armed: Vec::new() }
    }

    pub(super) fn next(&self) -> Option<Instant> {
        self.armed.last().map(|(key, _)| key.deadline)
    }

    fn insert(&mut self, key: TimerKey, expiry: Arc<dyn Expiry>) {
        let at = self.armed.partition_point(|(other, _)| *other > key);
        self.armed.insert(at, (key, expiry));
    }

    fn remove(&mut self, key: TimerKey) -> bool {
        let found = self.armed.iter().position(|(other, _)| *other == key);
        found.map(|at| self.armed.remove(at)).is_some()
    }

    fn pop_due(&mut self, now: Instant) -> Option<(TimerKey, Arc<dyn Expiry>)> {
        self.armed.pop_if(|(key, _)| key.deadline <= now)
    }
}

/// Runs `expiry` at `deadline`, or at the next timer interrupt if that has
/// passed.
pub fn arm(deadline: Instant, expiry: Arc<dyn Expiry>) -> TimerKey {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let cpu = percpu::this();
    let key = TimerKey {
        deadline,
        id: NEXT.fetch_add(1, Ordering::Relaxed),
        cpu: cpu.id,
    };
    let mut sched = cpu.sched.lock();
    sched.timers.insert(key, expiry);
    CurrentArch::arm_timer(sched.next_deadline());
    key
}

/// Takes back a timer that has not run; reports whether it was armed.
pub fn cancel(key: TimerKey) -> bool {
    let cpu = percpu::get(key.cpu).expect("a timer belongs to a CPU that is up");
    cpu.sched.lock().timers.remove(key)
}

/// Runs this CPU's timers that are due at `now`.
pub(super) fn run_due(now: Instant) {
    let cpu = percpu::this();
    loop {
        let due = cpu.sched.lock().timers.pop_due(now);
        let Some((key, expiry)) = due else {
            return;
        };
        expiry.expire(key);
    }
}
