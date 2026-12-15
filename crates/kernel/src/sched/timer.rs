//! Kernel timers: a callback at an instant of the monotonic clock, run by
//! the timer interrupt of the CPU that armed it.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use super::CpuSched;
use crate::{percpu, time::Instant};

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
        let at = self.armed.partition_point(|(other, _)| *other > key);
        let found = self.armed.get(at).is_some_and(|(other, _)| *other == key);
        found.then(|| self.armed.remove(at)).is_some()
    }

    fn pop_due(&mut self, now: Instant) -> Option<(TimerKey, Arc<dyn Expiry>)> {
        self.armed.pop_if(|(key, _)| key.deadline <= now)
    }
}

/// Runs `expiry` at `deadline`, or at the next timer interrupt if that has
/// passed.
pub fn arm(deadline: Instant, expiry: Arc<dyn Expiry>) -> TimerKey {
    percpu::this().sched.lock().add_timer(deadline, expiry)
}

impl CpuSched {
    /// [`arm`] for the CPU whose state this is, the calling one.
    pub(super) fn add_timer(&mut self, deadline: Instant, expiry: Arc<dyn Expiry>) -> TimerKey {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let key = TimerKey {
            deadline,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            cpu: self.id,
        };
        self.timers.insert(key, expiry);
        self.arm();
        key
    }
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
