//! Control groups as the scheduler has them: what the tasks of a group ran,
//! its weight, and the time its `cpu.max` lets it run.
//!
//! A task outside the root's own has a [`Place`], which says where its time
//! counts and whose weight and limits it runs under. The place changes
//! under the task's `wake_lock` and the lock of the CPU it is on, so either
//! keeps it as it is.
//!
//! Each CPU takes its time from the pool of a limited group in slices and
//! runs them down. A task that finds no time left stops on its way back to
//! user mode, where it holds nothing in the kernel that others wait for,
//! until the pool has some again. Until then it runs in the kernel as if it
//! had no limit, and gives others their turns. What it ran beyond its time is
//! taken off the next slices. The threads of a process that never go to user
//! mode, its workers and the pollers of its rings, stop between two pieces of
//! work.

use alloc::{boxed::Box, sync::Arc};
use core::{
    pin::Pin,
    ptr,
    sync::atomic::{AtomicBool, AtomicI64, Ordering},
    time::Duration,
};

use ::pressure::{Cpu as Pressure, Watch};
use cgroup::{
    cpu::{self, Pool, Room, Settings, Share, Slot, Slots, SLICE as PORTION},
    Id,
};
use line::{Line, Place as Link};

use super::{
    cputime::Counter,
    current, let_go, pressure, schedule,
    timer::{self, Expiry, TimerKey},
    CpuSched, Sample, Split, State, Task, WaitQueue, SLICE,
};
use crate::{
    percpu::{self, PerCpu},
    process::signal,
    sync::{IrqSpinLock, Mutex},
    time::{self, Instant},
};

/// What a CPU keeps of a slice that its tasks did not use up, in
/// nanoseconds.
const KEEP: i64 = 1_000_000;

pub struct Group {
    id: Id,
    slot: OwnSlot,
    /// The group above, unless that is the root.
    above: Option<Arc<Group>>,
    share: Share,
    parts: Box<[Part]>,
    /// Whether the group has a quota.
    limited: AtomicBool,
    budget: IrqSpinLock<Budget>,
    /// Tasks that stopped until there is time again.
    stopped: WaitQueue,
    /// What groups below that are gone used.
    gone: IrqSpinLock<Sample>,
    /// What the group was last said to have used.
    shown: IrqSpinLock<Split>,
    /// Whether the group keeps the time of its pressure states, which
    /// `cgroup.pressure` says.
    keeps_pressure: AtomicBool,
    /// The pressure states of the group that someone watches.
    pressure_watch: Watch,
}

/// What a CPU has of a group.
#[repr(align(64))]
struct Part {
    /// What the group's own tasks used here.
    time: Counter,
    /// The nanoseconds the group and those below it may still run here.
    /// Only the CPU takes from it.
    left: AtomicI64,
    /// The pressure of the group and those below it here.
    pressure: Pressure,
    /// Where it is among those that got time back; see [`Told`].
    told: Link<Arc<Group>>,
}

/// The slots of all groups, and those that are free.
static SLOTS: IrqSpinLock<Slots> = IrqSpinLock::new(Slots::new());

/// The slot of a group, for as long as that is there.
struct OwnSlot(Slot);

impl OwnSlot {
    /// Has every CPU make room for more groups if there is no free slot.
    fn take() -> OwnSlot {
        static GROWS: Mutex<()> = Mutex::new(());
        if let Some(slot) = SLOTS.lock().take() {
            return OwnSlot(slot);
        }
        let _grows = GROWS.lock();
        loop {
            let blocks = {
                let mut slots = SLOTS.lock();
                if let Some(slot) = slots.take() {
                    return OwnSlot(slot);
                }
                slots.blocks()
            };
            for cpu in percpu::all() {
                let mut room = Room::new(blocks);
                cpu.sched.lock().queue.grow(&mut room);
            }
            let mut room = Room::new(blocks);
            SLOTS.lock().grow(&mut room);
        }
    }
}

impl Drop for OwnSlot {
    fn drop(&mut self) {
        SLOTS.lock().give(self.0);
    }
}

struct Budget {
    pool: Pool,
    /// When the timer comes that lets tasks go on.
    armed: Option<u64>,
}

/// What `cpu.stat` says of a limit: periods, those with a CPU that had to
/// stop, and for how long in nanoseconds.
#[derive(Clone, Copy, Debug, Default)]
pub struct Throttling {
    pub periods: u64,
    pub throttled_periods: u64,
    pub throttled_time: u64,
}

/// A group on its way to the next kernel.
pub struct Kept {
    pub pool: cpu::Kept,
    /// What its own tasks used, and groups that were below it.
    pub used: Sample,
    /// What it was last said to have used.
    pub shown: Split,
}

impl Drop for Group {
    /// The groups above go one after the other, not one within the other:
    /// they have no greatest depth.
    fn drop(&mut self) {
        let mut next = self.above.take();
        while let Some(above) = next {
            next = Arc::into_inner(above).and_then(|mut above| above.above.take());
        }
    }
}

impl Group {
    pub fn new(id: Id, above: Option<Arc<Group>>) -> Arc<Group> {
        let cpus = percpu::all().count();
        let part = |_| Part {
            time: Counter::new(),
            left: AtomicI64::new(0),
            pressure: Pressure::new(),
            told: Link::new(),
        };
        Arc::new(Group {
            id,
            slot: OwnSlot::take(),
            above,
            share: Share::new(Settings::DEFAULT.shares),
            parts: (0..cpus).map(part).collect(),
            limited: AtomicBool::new(false),
            budget: IrqSpinLock::new(Budget {
                pool: Pool::new(),
                armed: None,
            }),
            stopped: WaitQueue::new(),
            gone: IrqSpinLock::new(Sample::default()),
            shown: IrqSpinLock::new(Split::default()),
            keeps_pressure: AtomicBool::new(true),
            pressure_watch: Watch::new(),
        })
    }

    /// The group above, unless that is the root.
    pub fn above(&self) -> Option<&Group> {
        self.above.as_deref()
    }

    /// The pressure of the group on `cpu`.
    pub(super) fn pressure(&self, cpu: usize) -> &Pressure {
        &self.parts[cpu].pressure
    }

    /// Whether the group keeps the time of its pressure states.
    pub fn keeps_pressure(&self) -> bool {
        self.keeps_pressure.load(Ordering::Relaxed)
    }

    pub(super) fn keep_pressure(&self, kept: bool) {
        self.keeps_pressure.store(kept, Ordering::Relaxed);
    }

    /// The pressure states of the group that someone watches, and whether
    /// they were told.
    pub fn pressure_watch(&self) -> &Watch {
        &self.pressure_watch
    }

    /// Runs the group by `settings` from now on. A limit that is set begins
    /// with its whole quota.
    pub fn configure(&self, settings: Settings) {
        self.share.set(settings.shares);
        let stopped = {
            let mut budget = self.budget.lock();
            let limited = settings.limit.quota.is_some();
            if !limited && !self.limited.load(Ordering::Relaxed) {
                return;
            }
            let was = self.limited.swap(limited, Ordering::Relaxed);
            if !was {
                for part in &self.parts {
                    part.left.store(0, Ordering::Relaxed);
                }
            }
            budget.pool.set(settings.limit, time::now().as_nanos())
        };
        if stopped {
            self.stopped.wake_all();
        }
    }

    /// Forgets what the limits did so far.
    pub fn reset(&self) {
        self.configure(Settings::DEFAULT);
        self.budget.lock().pool.reset_counts();
    }

    pub fn throttling(&self) -> Throttling {
        let mut budget = self.budget.lock();
        budget.pool.look(time::now().as_nanos());
        Throttling {
            periods: budget.pool.periods,
            throttled_periods: budget.pool.throttled_periods,
            throttled_time: budget.pool.throttled_time,
        }
    }

    pub fn kept(&self) -> Kept {
        let pool = {
            let mut budget = self.budget.lock();
            let parts = self.parts.iter();
            let parts = parts.map(|part| part.left.load(Ordering::Relaxed));
            // Without a limit those are what the last one left.
            let parts = match self.limited.load(Ordering::Relaxed) {
                true => parts.sum(),
                false => 0,
            };
            budget.pool.kept(parts, time::now().as_nanos())
        };
        Kept {
            pool,
            used: self.time(),
            shown: *self.shown.lock(),
        }
    }

    /// Goes on by `settings` from what the last kernel `kept`, before a task is
    /// in the group.
    pub fn go_on(&self, settings: Settings, kept: &Kept) {
        self.configure(settings);
        let debt = {
            let mut budget = self.budget.lock();
            let now = time::now().as_nanos();
            budget.pool.go_on(settings.limit, kept.pool, now)
        };
        // Whichever CPU has it, the next slice there is shorter.
        self.parts[0].left.store(debt, Ordering::Relaxed);
        *self.gone.lock() = kept.used;
        *self.shown.lock() = kept.shown;
    }

    /// Whether a task here that found the group out of time may go on
    /// without waiting for the next period.
    #[cfg(feature = "ktest")]
    pub fn has_time_here(self: &Arc<Self>) -> bool {
        self.refill().is_ok()
    }

    /// Whether `cpu` has more time for the group than it keeps when none of
    /// the tasks is there.
    #[cfg(feature = "ktest")]
    pub fn has_spare_time(&self, cpu: usize) -> bool {
        self.parts[cpu].left.load(Ordering::Relaxed) > KEEP
    }

    /// What the tasks of the group and those below it weigh that have
    /// something to run, and the busy ones of them.
    #[cfg(feature = "ktest")]
    pub fn tasks(&self) -> (u64, u64) {
        self.share.tasks()
    }

    /// What the group's own tasks used, and groups that were below it.
    pub fn time(&self) -> Sample {
        let mut sum = *self.gone.lock();
        self.parts
            .iter()
            .for_each(|part| sum.add(part.time.sample()));
        sum
    }

    /// The user and system time of the group and those below it, which used
    /// `sample` together.
    pub fn show(&self, sample: Sample) -> Split {
        self.shown.lock().advance(sample)
    }

    /// Lets go of the group, which is removed: no task is in it or comes to
    /// be. The group above keeps what it used.
    pub fn retire(&self) {
        if let Some(above) = &self.above {
            above.gone.lock().add(self.time());
        }
        for cpu in percpu::all() {
            cpu.sched.lock().queue.forget(self);
        }
    }

    fn told(&self, cpu: usize) -> Pin<&Link<Arc<Group>>> {
        // SAFETY: the parts stay in their box for as long as the group is there.
        unsafe { Pin::new_unchecked(&self.parts[cpu].told) }
    }

    /// The groups from this one up that have a quota.
    fn limits(self: &Arc<Self>) -> impl Iterator<Item = &Arc<Group>> {
        core::iter::successors(Some(self), |group| group.above.as_ref())
            .filter(|group| group.limited.load(Ordering::Relaxed))
    }

    /// Gives the pool what `cpu` has no use for, as no task of the group is
    /// left there; reports whether another CPU waits for it.
    fn give_back(&self, cpu: usize) -> bool {
        let left = &self.parts[cpu].left;
        let unused = left.load(Ordering::Relaxed) - KEEP;
        if unused <= 0 {
            return false;
        }
        left.fetch_sub(unused, Ordering::Relaxed);
        let mut budget = self.budget.lock();
        budget.pool.give(unused as u64);
        budget.pool.is_starving()
    }

    /// Gets this CPU a slice. Without one, returns how often tasks were let
    /// go on until now.
    fn refill(self: &Arc<Self>) -> Result<(), u64> {
        let (end, releases) = {
            let mut budget = self.budget.lock();
            // `configure` lifts a quota under this lock. A task that found
            // the group out of time before that has no period to wait for.
            if !self.limited.load(Ordering::Relaxed) {
                return Ok(());
            }
            let cpu = percpu::this().id;
            let left = &self.parts[cpu].left;
            let now = time::now().as_nanos();
            let has = left.load(Ordering::Relaxed);
            let got = budget.pool.take((PORTION as i64 - has) as u64, now) as i64;
            if left.fetch_add(got, Ordering::Relaxed) + got > 0 {
                return Ok(());
            }
            budget.pool.starve(cpu, now);
            let end = budget.pool.end();
            let releases = budget.pool.releases();
            if budget.armed == Some(end) {
                return Err(releases);
            }
            budget.armed = Some(end);
            (end, releases)
        };
        timer::arm(Instant::from_nanos(end), self.clone());
        Err(releases)
    }
}

impl Expiry for Group {
    fn expire(self: Arc<Self>, _key: TimerKey) {
        self.release();
    }
}

impl Group {
    /// [`Group::release`] for this group and all above it that have a quota.
    pub(super) fn release_all(self: &Arc<Self>) {
        self.limits().for_each(Group::release);
    }

    /// Lets the tasks go on that stopped, if there is time for them.
    fn release(self: &Arc<Self>) {
        let again = {
            let mut budget = self.budget.lock();
            let now = time::now().as_nanos();
            budget.armed = budget.armed.filter(|&armed| armed > now);
            if !budget.pool.is_starving() {
                return;
            }
            budget.pool.look(now);
            if budget.pool.can_release() || !self.limited.load(Ordering::Relaxed) {
                budget.pool.release(now);
                None
            } else {
                let end = budget.pool.end();
                let again = budget.armed.is_none().then_some(end);
                budget.armed = budget.armed.or(again);
                again
            }
        };
        match again {
            Some(end) => {
                timer::arm(Instant::from_nanos(end), self.clone());
            }
            None => {
                self.stopped.wake_all();
            }
        }
    }
}

impl cgroup::cpu::Group for Group {
    fn id(&self) -> Id {
        self.id
    }

    fn slot(&self) -> Slot {
        self.slot.0
    }

    fn above(&self) -> Option<&Arc<Group>> {
        self.above.as_ref()
    }

    fn share(&self) -> &Share {
        &self.share
    }
}

/// The group a task is in, and the nearest one with the `cpu` controller,
/// itself or above it, whose weight and limits the task runs under.
#[derive(Clone)]
pub struct Place {
    pub group: Arc<Group>,
    pub weighed: Option<Arc<Group>>,
}

/// What the run queue knows of a place.
fn weighed(place: Option<&Place>) -> Option<&Arc<Group>> {
    place?.weighed.as_ref()
}

/// A group that got time back which another CPU waits for, or is below one that
/// did.
#[derive(Default)]
#[must_use]
pub(super) struct Starving(Option<Arc<Group>>);

impl Starving {
    /// Has the calling CPU, whose scheduler `sched` is, see to it once the
    /// caller has set the timer.
    pub(super) fn tell(self, sched: &mut CpuSched, now: Instant) {
        if let Some(group) = self.0 {
            sched.starving.add(sched.id, group, now);
        }
    }

    /// [`Starving::tell`] for a caller that has no scheduler's lock.
    pub(super) fn tell_here(self) {
        if self.0.is_some() {
            let mut sched = percpu::this().sched.lock();
            self.tell(&mut sched, time::now());
            let_go(sched);
        }
    }
}

/// The groups of [`Starving`] that a CPU was told of and has not seen to.
pub(super) struct Told {
    groups: Line<Arc<Group>>,
    since: Instant,
}

impl Told {
    pub(super) const fn new() -> Told {
        Told {
            groups: Line::new(),
            since: Instant::from_nanos(0),
        }
    }

    /// Adds `group` for `cpu`, whose groups these are.
    fn add(&mut self, cpu: usize, group: Arc<Group>, now: Instant) {
        if self.groups.is_empty() {
            self.since = now;
        }
        let member = group.clone();
        let link = group.told(cpu);
        // Only this CPU's line takes it.
        if link.is_free() {
            self.groups.push(link, member);
        }
    }

    pub(super) fn take(&mut self) -> Option<Arc<Group>> {
        self.groups.take_first()
    }

    /// Since when a group waits here, if one does.
    #[inline]
    pub(super) fn since(&self) -> Option<Instant> {
        (!self.groups.is_empty()).then_some(self.since)
    }
}

impl CpuSched {
    /// Queues `task`, which comes to this CPU to run.
    pub(super) fn add(&mut self, task: Arc<Task>) {
        if task.rank().is_realtime() {
            return self.add_realtime(task);
        }
        task.clone().in_place(|place| {
            self.queue.join(weighed(place), &task);
            self.queue.push(weighed(place), task);
        });
    }

    /// Queues the ordinary `task`, which wakes up here, next to `current`,
    /// another one, which this CPU runs and which was just charged. Returns
    /// how far `task` is behind it, in nanoseconds of a task of the usual
    /// weight.
    pub(super) fn add_next_to(&mut self, current: &Task, task: &Arc<Task>) -> i64 {
        // A copy, so as not to hold the places of two tasks.
        let others = current.in_place(|place| weighed(place).cloned());
        task.in_place(|place| {
            let group = weighed(place);
            self.queue.join(group, task);
            let running = (others.as_ref(), current);
            let lag = self.queue.lag((group, task), running);
            self.queue.push(group, task.clone());
            lag
        })
    }

    /// Counts `task`, which this CPU runs, after it left as something else.
    pub(super) fn join(&mut self, task: &Task) {
        if !task.rank().is_realtime() {
            task.in_place(|place| self.queue.join(weighed(place), task));
        }
    }

    /// Takes `task`, which waits here, out of the queue.
    pub(super) fn remove(&mut self, task: &Arc<Task>) -> Option<Arc<Task>> {
        match task.rank().is_realtime() {
            true => self.take_realtime(|other| ptr::eq(other, Arc::as_ptr(task))),
            false => task.in_place(|place| self.queue.remove(weighed(place), task)),
        }
    }

    /// Queues `task`, which this CPU ran and will go on with.
    pub(super) fn requeue(&mut self, task: Arc<Task>) {
        if task.rank().is_realtime() {
            return self.requeue_realtime(task);
        }
        task.clone()
            .in_place(|place| self.queue.push(weighed(place), task));
    }

    /// The current task `task` turns out to be busy.
    pub(super) fn turn_busy(&mut self, task: &Task) {
        task.in_place(|place| self.queue.turn_busy(weighed(place), task));
    }

    /// The current task `task` lets others run that could do with its turn.
    pub(super) fn give_turn(&mut self, task: &Task) {
        let turn = SLICE.as_nanos() as u64;
        task.in_place(|place| self.queue.give_turn(weighed(place), task, turn));
    }

    /// `task`, which this CPU ran, has nothing to run any more, or not
    /// here.
    pub(super) fn leave(&mut self, task: &Task) -> Starving {
        if task.rank().is_realtime() {
            self.leave_realtime();
            return Starving::default();
        }
        task.in_place(|place| self.queue.leave(weighed(place), task));
        self.give_back(task)
    }

    /// The groups of `task`, which this CPU has nothing to do with any more,
    /// get the time back that they have here if it was the last of theirs.
    pub(super) fn give_back(&self, task: &Task) -> Starving {
        if task.rank().is_realtime() {
            return Starving::default();
        }
        task.in_place(|place| {
            let limits = weighed(place).into_iter().flat_map(Group::limits);
            let left = limits.filter(|group| self.queue.count(group) == 0);
            let mut starving = false;
            left.for_each(|group| starving |= group.give_back(self.id));
            Starving(weighed(place).filter(|_| starving).cloned())
        })
    }

    /// Counts the `spent` nanoseconds of `task` for its groups.
    pub(super) fn charge_groups(&mut self, task: &Task, spent: u64) {
        if task.rank().is_realtime() {
            return self.charge_realtime(task, spent);
        }
        task.in_place(|place| {
            self.queue.charge(weighed(place), task, spent);
            let Some(place) = place else {
                return;
            };
            place.group.parts[self.id].time.ran(spent);
            for group in place.weighed.iter().flat_map(Group::limits) {
                let left = &group.parts[self.id].left;
                left.fetch_sub(spent as i64, Ordering::Relaxed);
            }
        });
    }

    /// Counts the `spent` nanoseconds of `task` for its group, and nothing
    /// else.
    pub(super) fn count_group(&self, task: &Task, spent: u64) {
        task.in_place(|place| {
            if let Some(place) = place {
                place.group.parts[self.id].time.ran(spent);
            }
        });
    }

    /// Counts a tick that hit `task` for its group.
    pub(super) fn tick_group(&self, task: &Task, user: bool) {
        task.in_place(|place| {
            if let Some(place) = place {
                place.group.parts[self.id].time.ticked(user);
            }
        });
    }

    /// Works out when the time of `current` is over, which this `cpu`
    /// runs. If it is, the task stops on its way back to user mode.
    pub(super) fn ration(&mut self, cpu: &PerCpu, current: &Task, now: Instant) {
        if current.rank().is_realtime() {
            self.runs_out = None;
            return;
        }
        let left = current.in_place(|place| {
            let limits = weighed(place).into_iter().flat_map(Group::limits);
            limits
                .map(|group| group.parts[self.id].left.load(Ordering::Relaxed))
                .min()
        });
        self.runs_out = None;
        match left {
            Some(left) if left > 0 => self.runs_out = Some(now + Duration::from_nanos(left as u64)),
            Some(_) => cpu.starved.store(true, Ordering::Relaxed),
            None => {}
        }
    }
}

/// Makes `task` one of the group that `place` names, or of the root for
/// `None`.
pub fn set_place(task: &Arc<Task>, place: Option<Place>) {
    let _waking = task.wake_lock.lock();
    loop {
        let cpu = percpu::get(task.cpu()).expect("task belongs to a CPU that is not up");
        let mut sched = cpu.sched.lock();
        if task.cpu() != cpu.id {
            continue;
        }
        let moment = sched.moment();
        let now = moment.now;
        let runs = ptr::eq(cpu.current.load(Ordering::Relaxed), Arc::as_ptr(task));
        let mut queued = None;
        let mut starving = Starving::default();
        if runs {
            sched.charge(task, moment);
            starving = sched.leave(task);
        } else if task.state() == State::Runnable {
            queued = sched.remove(task);
            starving = sched.give_back(task);
        }
        pressure::moved(cpu.id, task, now, || task.change_place(place));
        if runs {
            sched.join(task);
            // Its next tick finds out what limits the task has now.
            sched.runs_out = None;
        } else if let Some(task) = queued {
            sched.add(task);
        }
        drop(sched);
        starving.tell_here();
        return;
    }
}

/// Keeps the current task from going on while a group it is in has no time
/// left here, as [`super::stop_if_starved`] says. A real-time task goes on, and
/// so does one that becomes one meanwhile.
#[cold]
pub(super) fn stop_while_starved(is_over: impl Fn() -> bool) {
    let task = current();
    let ends = || is_over() || task.user().is_some_and(signal::ends);
    let goes_on = || ends() || task.rank().is_realtime();
    loop {
        let cpu = percpu::this().id;
        let starved = task.in_place(|place| {
            let mut limits = weighed(place).into_iter().flat_map(Group::limits);
            limits
                .find(|group| group.parts[cpu].left.load(Ordering::Relaxed) <= 0)
                .cloned()
        });
        let Some(group) = starved else {
            break;
        };
        let Err(releases) = group.refill() else {
            continue;
        };
        let released = || group.budget.lock().pool.releases() != releases;
        // It waits for time to run, as a runnable task waits for a CPU.
        task.stalls.hold(true);
        group
            .stopped
            .wait_until(|| (goes_on() || released()).then_some(()));
        task.stalls.hold(false);
        if goes_on() {
            return;
        }
    }
    if !task.affinity().contains(percpu::this().id) {
        schedule();
    }
    let cpu = percpu::this();
    let mut sched = cpu.sched.lock();
    sched.ration(cpu, &task, time::now());
    let_go(sched);
}
