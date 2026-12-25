//! Kernel timers: a callback at an instant of the monotonic clock, run by
//! the timer interrupt of the CPU that armed it.

use alloc::sync::Arc;
use core::{
    num::NonZeroU64,
    ptr::{self, NonNull},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use ::sched::tree::{Place, Tree};

use super::CpuSched;
use crate::{
    irq,
    percpu::{self, PerCpu},
    sync::IrqSpinLockGuard,
    time::Instant,
};

/// Longer than another CPU holds a scheduler, even one of a virtual machine
/// whose host is busy.
const FOREVER: Duration = Duration::from_secs(20);

/// What runs when a timer is due. It runs in the timer interrupt, so it
/// must not block.
pub trait Expiry: Send + Sync {
    fn expire(self: Arc<Self>, key: TimerKey);
}

/// One arming of a timer. Of those with one deadline the one that was armed
/// first runs first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimerKey {
    deadline: Instant,
    /// How many were armed before, and the tag in the lowest bits.
    id: NonZeroU64,
}

impl TimerKey {
    /// How many bits a tag has. The others last for longer than a machine if
    /// it arms ten million timers in a second.
    const TAG: u32 = 12;

    fn new(deadline: Instant, tag: u32) -> TimerKey {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        debug_assert!(tag < 1 << TimerKey::TAG);
        let id = NEXT.fetch_add(1, Ordering::Relaxed) << TimerKey::TAG | u64::from(tag);
        let id = NonZeroU64::new(id).expect("more timers than anybody can arm");
        TimerKey { deadline, id }
    }

    pub fn deadline(self) -> Instant {
        self.deadline
    }

    /// Which of its slots an object was armed in, as [`arm_as`] got told.
    pub fn tag(self) -> u32 {
        self.id.get() as u32 & ((1 << TimerKey::TAG) - 1)
    }
}

/// What an object has for being armed, once at a time.
#[derive(Default)]
pub struct Slot(Place<dyn Expiry, TimerKey>);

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
            let removed = cpu.sched.lock().timers.0.remove(&self.0);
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
            let timers = &mut sched.timers.0;
            let Some(key) = timers.key_of(&self.0) else {
                continue;
            };
            if key.deadline <= deadline {
                return Some(key.deadline);
            }
            let removed = timers.remove(&self.0);
            drop(sched);
            drop(removed);
            return None;
        }
        None
    }
}

/// A CPU's armed timers. A program may have a hundred thousand of them, most
/// of which are far off.
pub(super) struct Timers(Tree<dyn Expiry, TimerKey>);

impl Timers {
    /// Those of the CPU `number`.
    ///
    /// # Safety
    ///
    /// No other timers have this number.
    pub(super) const unsafe fn new(number: usize) -> Timers {
        // SAFETY: as the caller says.
        Timers(unsafe { Tree::new(number) })
    }

    pub(super) fn next(&self) -> Option<Instant> {
        self.0.first().map(|key| key.deadline)
    }

    fn pop_due(&mut self, now: Instant) -> Option<(TimerKey, Arc<dyn Expiry>)> {
        self.0.pop_if(|key| key.deadline <= now)
    }
}

/// Runs `expiry` at `deadline`, or at the next timer interrupt if that has
/// passed. It is armed by its `slot`, so this takes no memory; what is armed in
/// that already is taken back.
///
/// It takes no lock but a scheduler's, which nobody holds while it drops a
/// packet or anything else that may arm a timer. So whoever does may hold any
/// other.
pub fn arm_in<E: Expiry + 'static>(
    deadline: Instant,
    expiry: &Arc<E>,
    slot: impl for<'a> Fn(&'a E) -> &'a Slot,
) -> TimerKey {
    arm_as(deadline, expiry, 0, slot)
}

/// [`arm_in`] for an object with several slots, which `tag` tells apart when
/// it runs.
pub fn arm_as<E: Expiry + 'static>(
    deadline: Instant,
    expiry: &Arc<E>,
    tag: u32,
    slot: impl for<'a> Fn(&'a E) -> &'a Slot,
) -> TimerKey {
    loop {
        slot(expiry).cancel();
        // Another CPU may arm it meanwhile.
        if let Some(key) = arm_free(deadline, expiry, tag, &slot) {
            return key;
        }
    }
}

/// [`arm_in`], but what is armed for earlier stays. Returns for when it is
/// armed.
pub fn arm_by<E: Expiry + 'static>(
    deadline: Instant,
    expiry: &Arc<E>,
    slot: impl for<'a> Fn(&'a E) -> &'a Slot,
) -> Instant {
    loop {
        if let Some(armed) = slot(expiry).armed_by(deadline) {
            return armed;
        }
        if arm_free(deadline, expiry, 0, &slot).is_some() {
            return deadline;
        }
    }
}

/// [`arm_as`] if nothing is armed in the slot.
fn arm_free<E: Expiry + 'static>(
    deadline: Instant,
    expiry: &Arc<E>,
    tag: u32,
    slot: impl for<'a> Fn(&'a E) -> &'a Slot,
) -> Option<TimerKey> {
    let mut sched = lock_own();
    let key = sched.insert_free(deadline, expiry, tag, slot);
    super::let_go(sched);
    key
}

/// [`arm_in`] for the timers of `cpu`. Unless that is the calling one, it sets
/// its own for this once [`super::rearm_timers`] says so.
pub fn arm_on<E: Expiry + 'static>(
    cpu: &PerCpu,
    deadline: Instant,
    expiry: &Arc<E>,
    slot: impl for<'a> Fn(&'a E) -> &'a Slot,
) {
    loop {
        slot(expiry).cancel();
        let mut sched = cpu.sched.lock();
        let key = sched.insert_free(deadline, expiry, 0, &slot);
        match ptr::eq(cpu, percpu::this()) {
            true => super::let_go(sched),
            false => drop(sched),
        }
        if key.is_some() {
            return;
        }
    }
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

impl CpuSched {
    /// [`arm_as`] for who holds the scheduler and has its CPU set the timer, if
    /// nothing is armed in the slot.
    pub(super) fn insert_free<E: Expiry + 'static>(
        &mut self,
        deadline: Instant,
        expiry: &Arc<E>,
        tag: u32,
        slot: impl for<'a> Fn(&'a E) -> &'a Slot,
    ) -> Option<TimerKey> {
        let key = TimerKey::new(deadline, tag);
        let place = NonNull::from(&slot(expiry).0);
        // SAFETY: the slot is borrowed from `expiry`, so it is there as long as
        // that.
        let pushed = unsafe { self.timers.0.push(expiry.clone(), place, key) };
        pushed.is_ok().then_some(key)
    }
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
