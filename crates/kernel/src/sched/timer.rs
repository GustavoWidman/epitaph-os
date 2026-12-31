//! Kernel timers: a callback at an instant of the monotonic clock, run by
//! the timer interrupt of the CPU that armed it.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use super::CpuSched;
use crate::{irq, percpu, time::Instant};

/// Longer than another CPU holds a scheduler, even one of a virtual machine
/// whose host is busy.
const FOREVER: Duration = Duration::from_secs(20);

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

/// A CPU's armed timers. A program may have a hundred thousand of them, most
/// of which are far off.
pub(super) struct Timers {
    /// The next ones, latest first, so that one that is due is popped from the
    /// end. The list keeps its room, so re-arming a periodic timer does not
    /// allocate.
    near: Vec<Armed>,
    /// Those after them, with none near only if there are none at all.
    far: BTreeMap<TimerKey, Arc<dyn Expiry>>,
}

type Armed = (TimerKey, Arc<dyn Expiry>);

impl Timers {
    /// The most that are near.
    const NEAR: usize = 64;

    pub(super) const fn new() -> Timers {
        Timers {
            near: Vec::new(),
            far: BTreeMap::new(),
        }
    }

    pub(super) fn next(&self) -> Option<Instant> {
        self.near.last().map(|(key, _)| key.deadline)
    }

    fn insert(&mut self, key: TimerKey, expiry: Arc<dyn Expiry>) {
        let is_far = self
            .far
            .first_key_value()
            .is_some_and(|(far, _)| key > *far);
        if is_far {
            self.far.insert(key, expiry);
            return;
        }
        let at = self.place(key);
        self.near.insert(at, (key, expiry));
        if self.near.len() > Self::NEAR {
            let (key, expiry) = self.near.remove(0);
            self.far.insert(key, expiry);
        }
    }

    /// Where `key` is among the near, or would be.
    fn place(&self, key: TimerKey) -> usize {
        self.near.partition_point(|(other, _)| *other > key)
    }

    fn remove(&mut self, key: TimerKey) -> Option<Arc<dyn Expiry>> {
        let at = self.place(key);
        if self.near.get(at).is_none_or(|(other, _)| *other != key) {
            return self.far.remove(&key);
        }
        let (_, expiry) = self.near.remove(at);
        self.bring_near();
        Some(expiry)
    }

    fn pop_due(&mut self, now: Instant) -> Option<Armed> {
        let due = self.near.pop_if(|(key, _)| key.deadline <= now);
        self.bring_near();
        due
    }

    /// Takes some of the far once none is near.
    fn bring_near(&mut self) {
        if !self.near.is_empty() || self.far.is_empty() {
            return;
        }
        let next = core::iter::from_fn(|| self.far.pop_first());
        self.near.extend(next.take(Self::NEAR / 2));
        self.near.reverse();
    }
}

/// Runs `expiry` at `deadline`, or at the next timer interrupt if that has
/// passed.
///
/// It takes no lock but the scheduler's of this CPU, which nobody holds while
/// it drops a packet or anything else that may arm a timer. So whoever does
/// may hold any other.
pub fn arm(deadline: Instant, expiry: Arc<dyn Expiry>) -> TimerKey {
    let sched = &percpu::this().sched;
    let mut sched = match cfg!(debug_assertions) {
        true => sched
            .lock_within(FOREVER)
            .expect("a timer armed by who holds the scheduler"),
        false => sched.lock(),
    };
    let key = sched.insert_timer(deadline, expiry);
    super::let_go(sched);
    key
}

/// [`arm`] on every CPU, each with an `expiry` of its own.
pub fn arm_everywhere(deadline: Instant, expiry: impl Fn() -> Arc<dyn Expiry>) {
    for cpu in percpu::online().iter().filter_map(percpu::get) {
        let expiry = expiry();
        let mut sched = cpu.sched.lock();
        sched.insert_timer(deadline, expiry);
    }
    // Each sets its own timer for what it has.
    super::rearm_timers();
}

impl CpuSched {
    fn insert_timer(&mut self, deadline: Instant, expiry: Arc<dyn Expiry>) -> TimerKey {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let key = TimerKey {
            deadline,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            cpu: self.id,
        };
        self.timers.insert(key, expiry);
        key
    }
}

/// Takes back a timer that has not run; reports whether it was armed.
pub fn cancel(key: TimerKey) -> bool {
    let cpu = percpu::get(key.cpu).expect("a timer belongs to a CPU that is up");
    let removed = cpu.sched.lock().timers.remove(key);
    // Dropped here, as what goes with the last reference may arm a timer.
    removed.is_some()
}

/// Sees to the groups that this CPU was told of, and runs its timers that are
/// due at `now`.
pub(super) fn run_due(now: Instant) {
    let cpu = percpu::this();
    loop {
        let (group, due) = {
            let mut sched = cpu.sched.lock();
            match sched.starving.take() {
                Some(group) => (Some(group), None),
                None => (None, sched.timers.pop_due(now)),
            }
        };
        if let Some(group) = group {
            irq::time::defer();
            group.release_all();
        } else if let Some((key, expiry)) = due {
            irq::time::defer();
            expiry.expire(key);
        } else {
            return irq::time::resume();
        }
    }
}
