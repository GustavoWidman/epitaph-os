//! Kernel timers: a callback at an instant of the monotonic clock, run by
//! the timer interrupt of the CPU that armed it.

use alloc::{sync::Arc, vec::Vec};
use core::{
    mem,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use sorted::{Member, Place, Sorted};

use super::CpuSched;
use crate::{
    irq,
    percpu::{self, PerCpu},
    smp,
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
///
/// Nothing here takes memory, as the scheduler is locked: who arms one that may
/// be far brings a [`Far`] along.
pub(super) struct Timers {
    /// The next ones, latest first, so that one that is due is popped from the
    /// end. It has room for all that are near and one more.
    near: Vec<Armed>,
    /// Those after them, with none near only if there are none at all.
    far: Sorted<Far>,
    /// The last one that was far and left, for the next that is.
    spare: Option<Arc<Far>>,
}

type Armed = (TimerKey, Arc<dyn Expiry>);

/// What a timer that is far off has among the others.
struct Far {
    place: Place<Far, TimerKey>,
    /// `None` while it is in no use.
    expiry: Option<Arc<dyn Expiry>>,
}

// SAFETY: the place is its own.
unsafe impl Member for Far {
    type Key = TimerKey;

    fn place(&self) -> &Place<Far, TimerKey> {
        &self.place
    }
}

impl Far {
    fn new() -> Arc<Far> {
        Arc::new(Far {
            place: Place::new(),
            expiry: None,
        })
    }

    fn expiry(far: &mut Arc<Far>) -> &mut Option<Arc<dyn Expiry>> {
        let far = Arc::get_mut(far).expect("nobody else has what is not armed");
        &mut far.expiry
    }
}

impl Timers {
    /// The most that are near.
    const NEAR: usize = 64;

    pub(super) const fn new() -> Timers {
        Timers {
            near: Vec::new(),
            far: Sorted::new(),
            spare: None,
        }
    }

    pub(super) fn next(&self) -> Option<Instant> {
        self.near.last().map(|(key, _)| key.deadline)
    }

    /// Whether a timer at `deadline` is far, or has another one be.
    fn needs_far(&self, deadline: Instant) -> bool {
        let far = self.far.first();
        self.near.len() >= Self::NEAR || far.is_some_and(|far| deadline >= far.deadline)
    }

    /// Adds a timer. One that [needs it](Timers::needs_far) comes with a
    /// `spare`.
    fn insert(&mut self, key: TimerKey, expiry: Arc<dyn Expiry>) {
        if self.far.first().is_some_and(|far| key > far) {
            return self.insert_far(key, expiry);
        }
        let at = self.place(key);
        self.near.insert(at, (key, expiry));
        if self.near.len() > Self::NEAR {
            let (key, expiry) = self.near.remove(0);
            self.insert_far(key, expiry);
        }
    }

    fn insert_far(&mut self, key: TimerKey, expiry: Arc<dyn Expiry>) {
        let mut far = self.spare.take().expect("a far timer brings its place");
        *Far::expiry(&mut far) = Some(expiry);
        self.far.push(far, key);
    }

    /// Where `key` is among the near, or would be.
    fn place(&self, key: TimerKey) -> usize {
        self.near.partition_point(|(other, _)| *other > key)
    }

    /// What `far`, which left, was armed for.
    fn disarm(&mut self, mut far: Arc<Far>) -> Option<Arc<dyn Expiry>> {
        let expiry = Far::expiry(&mut far).take();
        self.spare = Some(far);
        expiry
    }

    fn remove(&mut self, key: TimerKey) -> Option<Arc<dyn Expiry>> {
        let at = self.place(key);
        if self.near.get(at).is_none_or(|(other, _)| *other != key) {
            let far = self.far.take(key)?;
            return self.disarm(far);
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
        for _ in 0..Self::NEAR / 2 {
            let Some(key) = self.far.first() else {
                break;
            };
            let far = self.far.pop();
            if let Some(expiry) = far.and_then(|far| self.disarm(far)) {
                self.near.push((key, expiry));
            }
        }
        self.near.reverse();
    }
}

/// Gives `cpu` the room for the timers that are near.
pub(super) fn init_cpu(cpu: &PerCpu) {
    let mut near = Vec::with_capacity(Timers::NEAR + 1);
    let mut sched = cpu.sched.lock();
    near.append(&mut sched.timers.near);
    mem::swap(&mut near, &mut sched.timers.near);
    drop(sched);
}

/// Runs `expiry` at `deadline`, or at the next timer interrupt if that has
/// passed.
///
/// It takes no lock but the scheduler's of this CPU, which nobody holds while
/// it drops a packet or anything else that may arm a timer. So whoever does
/// may hold any other.
pub fn arm(deadline: Instant, expiry: Arc<dyn Expiry>) -> TimerKey {
    let (sched, key) = insert(percpu::this, deadline, expiry);
    super::let_go(sched);
    key
}

/// [`arm`] on `cpu`, which is up.
pub fn arm_on(cpu: usize, deadline: Instant, expiry: Arc<dyn Expiry>) -> TimerKey {
    let own = percpu::this();
    if cpu == own.id {
        return arm(deadline, expiry);
    }
    let cpu = percpu::get(cpu).expect("a CPU that is up");
    let (sched, key) = insert(|| cpu, deadline, expiry);
    drop(sched);
    // It sets its own timer for that.
    smp::kick(cpu);
    key
}

/// [`arm`] on every CPU, each with an `expiry` of its own.
pub fn arm_everywhere(deadline: Instant, expiry: impl Fn() -> Arc<dyn Expiry>) {
    for cpu in percpu::online().iter().filter_map(percpu::get) {
        insert(|| cpu, deadline, expiry());
    }
    // Each sets its own timer for what it has.
    super::rearm_timers();
}

/// Adds a timer to those of the CPU that `whose` says, and returns with its
/// scheduler locked. The caller may go to another CPU until then.
fn insert(
    whose: impl Fn() -> &'static PerCpu,
    deadline: Instant,
    expiry: Arc<dyn Expiry>,
) -> (IrqSpinLockGuard<'static, CpuSched>, TimerKey) {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut brought = None;
    let mut sched = loop {
        let sched = &whose().sched;
        let sched = match cfg!(debug_assertions) {
            true => sched
                .lock_within(FOREVER)
                .expect("a timer armed by who holds the scheduler"),
            false => sched.lock(),
        };
        let timers = &sched.timers;
        if brought.is_some() || timers.spare.is_some() || !timers.needs_far(deadline) {
            break sched;
        }
        drop(sched);
        brought = Some(Far::new());
    };
    let key = TimerKey {
        deadline,
        id: NEXT.fetch_add(1, Ordering::Relaxed),
        cpu: sched.id,
    };
    if let Some(far) = brought {
        sched.timers.spare.get_or_insert(far);
    }
    sched.timers.insert(key, expiry);
    (sched, key)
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
