//! Kernel timers: a callback at an instant of the monotonic clock, run by
//! the timer interrupt of the CPU that armed it.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    num::NonZeroU64,
    ptr::NonNull,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use ::sched::tree::{Place, Tree};

use super::CpuSched;
use crate::{irq, percpu, sync::IrqSpinLockGuard, time::Instant};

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
    due: Due,
    cpu: usize,
}

/// When a timer runs. Of those with one deadline the one that was armed first
/// runs first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Due {
    deadline: Instant,
    id: NonZeroU64,
}

impl Due {
    fn new(deadline: Instant) -> Due {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NonZeroU64::new(NEXT.fetch_add(1, Ordering::Relaxed));
        let id = id.expect("more timers than anybody can arm");
        Due { deadline, id }
    }
}

impl TimerKey {
    /// A new one on the CPU `cpu`.
    fn new(deadline: Instant, cpu: usize) -> TimerKey {
        let due = Due::new(deadline);
        TimerKey { due, cpu }
    }

    pub fn deadline(self) -> Instant {
        self.due.deadline
    }
}

/// What an object has for being armed with [`arm_in`], once at a time.
#[derive(Default)]
pub struct Slot(Place<dyn Expiry, Due>);

impl Slot {
    pub const fn new() -> Slot {
        Slot(Place::new())
    }

    /// Takes back what is armed and has not run; reports whether there was
    /// anything.
    pub fn cancel(&self) -> bool {
        // It may be armed on another CPU meanwhile.
        while let Some(cpu) = self.0.tree() {
            let cpu = percpu::get(cpu).expect("a timer belongs to a CPU that is up");
            let removed = cpu.sched.lock().timers.slots.remove(&self.0);
            // Never the last reference, as whoever lends the slot has one.
            if removed.is_some() {
                return true;
            }
        }
        false
    }

    /// For when it is armed, if not for later than `deadline`. Takes that back
    /// otherwise.
    fn armed_by(&self, deadline: Instant) -> Option<Instant> {
        while let Some(cpu) = self.0.tree() {
            let cpu = percpu::get(cpu).expect("a timer belongs to a CPU that is up");
            let mut sched = cpu.sched.lock();
            let slots = &mut sched.timers.slots;
            let Some(due) = slots.key_of(&self.0) else {
                continue;
            };
            if due.deadline <= deadline {
                return Some(due.deadline);
            }
            let removed = slots.remove(&self.0);
            drop(sched);
            drop(removed);
            return None;
        }
        None
    }
}

/// A CPU's armed timers. A program may have a hundred thousand of them, most
/// of which are far off.
pub(super) struct Timers {
    /// Those that are armed in a [`Slot`].
    slots: Tree<dyn Expiry, Due>,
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

    /// Those of the CPU `number`.
    ///
    /// # Safety
    ///
    /// No other timers have this number.
    pub(super) const unsafe fn new(number: usize) -> Timers {
        Timers {
            // SAFETY: as the caller says.
            slots: unsafe { Tree::new(number) },
            near: Vec::new(),
            far: BTreeMap::new(),
        }
    }

    pub(super) fn next(&self) -> Option<Instant> {
        let first = self.slots.first().into_iter().chain(self.next_listed());
        first.min().map(|due| due.deadline)
    }

    fn next_listed(&self) -> Option<Due> {
        self.near.last().map(|(key, _)| key.due)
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
        let listed = self.next_listed();
        let is_due = |due: &Due| due.deadline <= now && listed.is_none_or(|listed| *due < listed);
        if let Some((due, expiry)) = self.slots.pop_if(is_due) {
            let cpu = self.slots.number();
            return Some((TimerKey { due, cpu }, expiry));
        }
        let due = self.near.pop_if(|(key, _)| key.due.deadline <= now);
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
    let mut sched = lock_own();
    let key = sched.insert_timer(deadline, expiry);
    super::let_go(sched);
    key
}

/// [`arm`] by the `slot` of `expiry`, which takes no memory. What is armed in
/// that already is taken back.
pub fn arm_in<E: Expiry + 'static>(
    deadline: Instant,
    expiry: &Arc<E>,
    slot: for<'a> fn(&'a E) -> &'a Slot,
) -> TimerKey {
    loop {
        slot(expiry).cancel();
        // Another CPU may arm it meanwhile.
        if let Some(key) = arm_free(deadline, expiry, slot) {
            return key;
        }
    }
}

/// [`arm_in`], but what is armed for earlier stays. Returns for when it is
/// armed.
pub fn arm_by<E: Expiry + 'static>(
    deadline: Instant,
    expiry: &Arc<E>,
    slot: for<'a> fn(&'a E) -> &'a Slot,
) -> Instant {
    loop {
        if let Some(armed) = slot(expiry).armed_by(deadline) {
            return armed;
        }
        if arm_free(deadline, expiry, slot).is_some() {
            return deadline;
        }
    }
}

/// [`arm_in`] if nothing is armed in the slot.
fn arm_free<E: Expiry + 'static>(
    deadline: Instant,
    expiry: &Arc<E>,
    slot: for<'a> fn(&'a E) -> &'a Slot,
) -> Option<TimerKey> {
    let mut sched = lock_own();
    let key = sched.insert_free(deadline, expiry, slot);
    super::let_go(sched);
    key
}

fn lock_own() -> IrqSpinLockGuard<'static, CpuSched> {
    let sched = &percpu::this().sched;
    match cfg!(debug_assertions) {
        true => sched
            .lock_within(FOREVER)
            .expect("a timer armed by who holds the scheduler"),
        false => sched.lock(),
    }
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
    pub(super) fn insert_timer(&mut self, deadline: Instant, expiry: Arc<dyn Expiry>) -> TimerKey {
        let key = TimerKey::new(deadline, self.id);
        self.timers.insert(key, expiry);
        key
    }

    /// Arms the `slot` of `expiry` here if nothing is armed in it.
    pub(super) fn insert_free<E: Expiry + 'static>(
        &mut self,
        deadline: Instant,
        expiry: &Arc<E>,
        slot: impl for<'a> FnOnce(&'a E) -> &'a Slot,
    ) -> Option<TimerKey> {
        let key = TimerKey::new(deadline, self.id);
        let place = NonNull::from(&slot(expiry).0);
        // SAFETY: the slot is borrowed from `expiry`, so it is there as long as
        // that.
        let pushed = unsafe { self.timers.slots.push(expiry.clone(), place, key.due) };
        pushed.is_ok().then_some(key)
    }
}

/// Takes back a timer that has not run; reports whether it was armed.
pub fn cancel(key: TimerKey) -> bool {
    let cpu = percpu::get(key.cpu).expect("a timer belongs to a CPU that is up");
    let removed = cpu.sched.lock().timers.remove(key);
    // Dropped here, as what goes with the last reference may arm a timer.
    removed.is_some()
}

/// Runs this CPU's timers that are due at `now`.
pub(super) fn run_due(now: Instant) {
    let cpu = percpu::this();
    loop {
        let due = cpu.sched.lock().timers.pop_due(now);
        let Some((key, expiry)) = due else {
            return irq::time::resume();
        };
        irq::time::defer();
        expiry.expire(key);
    }
}
