//! What the policies besides `SCHED_OTHER` and `SCHED_BATCH` change.
//!
//! Each task has a [`Rank`], and each CPU that of the task it runs. A task
//! that comes to a CPU with a lower rank takes it over at the next way back
//! to user mode. Real-time tasks wait in a queue of their own, which goes
//! before the one that groups share by weight, and take no part in weights
//! and limits; tasks of `SCHED_IDLE` give way in the latter. The paths all
//! tasks take only compare ranks and come here when one is not ordinary.

use alloc::sync::Arc;
use core::{
    cell::Cell,
    ptr,
    sync::atomic::{fence, AtomicU32, AtomicU64, Ordering},
    time::Duration,
};

use ::sched::{Policy, Queue, Rank, Relief, Scheduling};
use abi::Errno;

use super::{
    choose_cpu, enqueue, group::Starving, let_go, pressure, schedule, task::Starved, wake,
    with_current, CpuSched, State, Task, SHORT_SLICE, SLICE,
};
use crate::{
    percpu::{self, CpuSet, PerCpu},
    smp,
    time::{self, Instant},
};

/// `/proc/sys/kernel/sched_rr_timeslice_ms`.
pub static ROUND_MS: AtomicU32 = AtomicU32::new(USUAL_ROUND_MS);
pub const USUAL_ROUND_MS: u32 = 100;

/// How long a task of `SCHED_RR` runs before the next of its priority.
pub fn round() -> Duration {
    Duration::from_millis(ROUND_MS.load(Ordering::Relaxed).into())
}

/// The CPUs whose current task is of a rank that is not ordinary.
static UNUSUAL: AtomicU64 = AtomicU64::new(0);
/// The CPUs in whose queue a real-time task waits.
static WAITING: AtomicU64 = AtomicU64::new(0);

/// The real-time tasks that wait on a CPU.
pub(super) struct Realtime {
    queue: Queue<Arc<Task>>,
    relief: Relief,
}

impl Realtime {
    pub(super) const fn new() -> Realtime {
        Realtime {
            queue: Queue::new(),
            relief: Relief::new(),
        }
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.queue.len()
    }
}

impl PerCpu {
    /// The rank of the task the CPU runs.
    #[inline]
    pub(super) fn rank(&self) -> Rank {
        Rank::from_bits(self.rank.load(Ordering::Relaxed))
    }

    /// Whether the CPU runs no task.
    #[inline]
    pub(crate) fn is_idle(&self) -> bool {
        self.rank() == Rank::NOTHING
    }

    /// The CPU goes from a task of rank `was` to one of `rank`.
    pub(super) fn set_rank(&self, was: Rank, rank: Rank) {
        self.rank.store(rank.to_bits(), Ordering::Relaxed);
        let bit = 1 << self.id;
        let is_usual = |rank| [Rank::NOTHING, Rank::ORDINARY].contains(&rank);
        if !is_usual(rank) {
            UNUSUAL.fetch_or(bit, Ordering::AcqRel);
        } else if !is_usual(was) {
            UNUSUAL.fetch_and(!bit, Ordering::AcqRel);
        }
        if rank == Rank::NOTHING {
            super::IDLE.fetch_or(bit, Ordering::AcqRel);
        } else if was == Rank::NOTHING {
            super::IDLE.fetch_and(!bit, Ordering::AcqRel);
        }
    }
}

impl Task {
    /// Whether the task has to let the others of its rank run.
    fn is_turn_over(&self) -> bool {
        self.turn.load(Ordering::Relaxed) <= 0
    }

    fn begin_turn(&self) {
        self.turn
            .store(round().as_nanos() as i64, Ordering::Relaxed);
    }
}

impl CpuSched {
    /// Whether a task waits.
    #[inline]
    pub(super) fn waits(&self) -> bool {
        !self.queue.is_empty() || !self.realtime.is_empty()
    }

    /// A task that waits here and `is`.
    #[cold]
    pub(super) fn find_waiting(&self, is: impl Fn(&Task) -> bool) -> Option<&Task> {
        let realtime = self.realtime.queue.find(|task| is(task));
        realtime.map(|task| &**task).or_else(|| self.queue.find(is))
    }

    /// Whether a task waits that goes before one of `rank`.
    fn has_above(&self, rank: Rank) -> bool {
        self.realtime.queue.highest() > Some(rank) || rank == Rank::IDLE && !self.queue.is_empty()
    }

    /// Queues the real-time `task`, which comes to this CPU.
    #[cold]
    pub(super) fn add_realtime(&mut self, task: Arc<Task>) {
        WAITING.fetch_or(1 << self.id, Ordering::AcqRel);
        self.realtime.queue.push_back(task.rank(), task);
    }

    /// Queues the real-time `task`, which this CPU ran: it stays the first
    /// of its rank until its turn is over.
    #[cold]
    pub(super) fn requeue_realtime(&mut self, task: Arc<Task>) {
        if task.is_turn_over() {
            task.begin_turn();
            return self.add_realtime(task);
        }
        WAITING.fetch_or(1 << self.id, Ordering::AcqRel);
        self.realtime.queue.push_front(task.rank(), task);
    }

    /// The real-time task this CPU ran has nothing to run any more, or not
    /// here.
    #[cold]
    pub(super) fn leave_realtime(&mut self) {
        if self.realtime.is_empty() {
            self.realtime.relief.pause(self.switched_at.as_nanos());
        }
    }

    /// Takes the first real-time task that waits and `fits`.
    fn pop_realtime(&mut self, fits: impl Fn(&Task) -> bool) -> Option<Arc<Task>> {
        let task = self.realtime.queue.take(|task| fits(task));
        if self.realtime.is_empty() {
            WAITING.fetch_and(!(1 << self.id), Ordering::AcqRel);
        }
        task
    }

    /// Takes the first real-time task that waits and `fits`, for another
    /// CPU.
    #[cold]
    pub(super) fn take_realtime(&mut self, fits: impl Fn(&Task) -> bool) -> Option<Arc<Task>> {
        let task = self.pop_realtime(fits);
        let runs = percpu::get(self.id).is_some_and(|cpu| cpu.rank().is_realtime());
        if !runs {
            self.leave_realtime();
        }
        task
    }

    /// The task that runs next at `now`, while real-time tasks wait.
    #[cold]
    pub(super) fn pick(&mut self, now: Instant) -> Option<Arc<Task>> {
        let now = now.as_nanos();
        if self.queue.is_empty() {
            self.realtime.relief.clear();
        } else if self.realtime.relief.serves(now) {
            return self.queue.pop(now);
        }
        self.pop_realtime(|_| true)
    }

    /// When the slice of `task` ends, which this CPU runs from `now` on: one
    /// that is not ordinary, or runs while real-time tasks wait.
    #[cold]
    pub(super) fn unusual_slice(&self, task: &Task, now: Instant) -> Option<Instant> {
        let rank = task.rank();
        let end = match rank {
            Rank::NOTHING => return None,
            Rank::IDLE => now + SHORT_SLICE,
            Rank::ORDINARY => now + SLICE,
            _ if task.scheduling().policy == Policy::RoundRobin => {
                let left = task.turn.load(Ordering::Relaxed).max(0);
                now + Duration::from_nanos(left as u64)
            }
            _ => Instant::NEVER,
        };
        // Only while both kinds have something to run does the other's turn
        // come.
        let both = !self.queue.is_empty() || !rank.is_realtime();
        let relief = self.realtime.relief.ends().filter(|_| both);
        Some(relief.map_or(end, |relief| end.min(Instant::from_nanos(relief))))
    }

    /// A task of `rank` was queued on `cpu`, whose state this is and which
    /// runs one of rank `running`, another one. Reports whether `cpu` has to
    /// know.
    #[cold]
    pub(super) fn meet(&mut self, cpu: &PerCpu, rank: Rank, running: Rank) -> bool {
        if rank > running {
            cpu.ask_to_switch();
            return true;
        }
        let first = running.is_realtime() && !rank.is_realtime() && self.queue.len() == 1;
        if first {
            self.realtime.relief.begin(time::now().as_nanos());
            let ends = self.realtime.relief.ends().map(Instant::from_nanos);
            self.slice_end = self.slice_end.min(ends);
        }
        first
    }

    /// Gives the `spent` nanoseconds to the real-time `task`, which groups
    /// count but do not limit.
    #[cold]
    pub(super) fn charge_realtime(&self, task: &Task, spent: u64) {
        if task.scheduling().policy == Policy::RoundRobin {
            task.turn.fetch_sub(spent as i64, Ordering::Relaxed);
        }
        self.count_group(task, spent);
    }
}

impl PerCpu {
    /// Has the CPU switch tasks on its next way back to user mode. The
    /// caller has its scheduler's lock.
    pub(super) fn ask_to_switch(&self) {
        self.need_resched.store(true, Ordering::SeqCst);
    }
}

/// Whether some CPU runs a task that is not ordinary.
#[inline]
pub(super) fn any_unusual() -> bool {
    UNUSUAL.load(Ordering::Relaxed) != 0
}

/// The CPU of `allowed` that runs the task of the lowest rank: `home` before
/// others, then from this CPU on.
#[cold]
pub(super) fn lowest(allowed: CpuSet, home: usize) -> Option<(usize, Rank)> {
    let me = percpu::this().id;
    let cpus = allowed.iter().filter_map(percpu::get);
    cpus.map(|cpu| (cpu.id, cpu.rank()))
        .min_by_key(|&(id, rank)| {
            let away = (id + percpu::MAX_CPUS - me) % percpu::MAX_CPUS;
            (rank, id != home, away)
        })
}

/// After a switch of `cpu`, this one, to or from a real-time task: sends one
/// that waits here to a CPU that runs something lower, and takes one that
/// waits elsewhere if it goes before the task this CPU runs.
#[cold]
pub(super) fn spread(cpu: &PerCpu) {
    let online = percpu::online();
    let others = CpuSet(online.0 & !(1 << cpu.id));
    let target = Cell::new(None);
    let sent = {
        let mut sched = cpu.sched.lock();
        let sent = sched.take_realtime(|task| {
            let found = lowest(task.affinity().intersect(others), cpu.id);
            let found = found.filter(|&(_, rank)| rank < task.rank());
            target.set(found.and_then(|(id, _)| percpu::get(id)));
            target.get().is_some()
        });
        if let (Some(task), Some(target)) = (&sent, target.get()) {
            pressure::dequeued(cpu.id, task, time::now());
            task.set_cpu(target.id);
        }
        sent
    };
    if let (Some(task), Some(target)) = (sent, target.get()) {
        enqueue(target, task);
    }
    pull(cpu);
}

/// Takes a real-time task that waits elsewhere and goes before the one that
/// `cpu`, this one, runs. Reports whether it did.
#[inline]
pub(super) fn pull(cpu: &PerCpu) -> bool {
    let others = CpuSet(WAITING.load(Ordering::Acquire) & !(1 << cpu.id));
    !others.is_empty() && pull_from(cpu, others)
}

#[cold]
fn pull_from(cpu: &PerCpu, others: CpuSet) -> bool {
    let taken = others.iter().filter_map(percpu::get).find_map(|other| {
        let mut sched = other.sched.lock();
        let task = sched
            .take_realtime(|task| task.affinity().contains(cpu.id) && task.rank() > cpu.rank())?;
        pressure::dequeued(other.id, &task, time::now());
        task.set_cpu(cpu.id);
        Some(task)
    });
    let found = taken.is_some();
    if let Some(task) = taken {
        enqueue(cpu, task);
    }
    found
}

/// Lets the others of the current task's priority run, which is real-time.
#[cold]
pub(super) fn end_turn() {
    with_current(|task| {
        task.turn.store(0, Ordering::Relaxed);
        schedule();
        // Nothing may have waited.
        if task.is_turn_over() {
            task.begin_turn();
        }
    });
}

/// Changes how `task` is scheduled to what `change` makes of it.
pub fn set_scheduling(
    task: &Arc<Task>,
    change: impl FnOnce(Scheduling) -> Result<Scheduling, Errno>,
) -> Result<(), Errno> {
    {
        let _waking = task.wake_lock.lock();
        let new = change(task.scheduling())?;
        reclass(task, new, task.lent());
    }
    lift_limits(task);
    Ok(())
}

/// Lends `task` `rank` from here on, which it runs with if its own is lower,
/// or takes back what it was lent for [`Rank::NOTHING`]. It keeps its policy.
pub fn lend(task: &Arc<Task>, rank: Rank) {
    {
        let _waking = task.wake_lock.lock();
        reclass(task, task.scheduling(), rank);
    }
    lift_limits(task);
}

/// Wakes `task` if it waits for its group to get time and is real-time, which
/// groups do not limit. One that is about to wait sees that it is.
fn lift_limits(task: &Arc<Task>) {
    fence(Ordering::SeqCst);
    if task.rank().is_realtime() && task.stalls.is_held() {
        wake(task);
    }
}

/// Has `task` run as `new` says, or with the rank it is `lent` if that is
/// higher. The caller has its `wake_lock`.
fn reclass(task: &Arc<Task>, new: Scheduling, lent: Rank) {
    let (old, was) = (task.scheduling(), task.rank());
    let rank = new.rank().max(lent);
    let turns = |scheduling: Scheduling| scheduling.policy == Policy::RoundRobin;
    let shares = |scheduling: Scheduling| cgroup::cpu::shares(scheduling.nice.into());
    let weighs = !rank.is_realtime() && shares(new) != shares(old);
    if (rank, turns(new)) == (was, turns(old)) && !weighs {
        task.store_scheduling(new, lent);
        return;
    }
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
        let slice_end = sched.slice_end;
        if runs {
            sched.charge(task, moment);
            starving = sched.leave(task);
        } else if task.state() == State::Runnable {
            queued = sched.remove(task);
            starving = sched.give_back(task);
        }
        // Only ordinary tasks count as busy.
        task.busy.store(false, Ordering::Relaxed);
        task.starved.store(Starved::NO, Ordering::Relaxed);
        task.store_scheduling(new, lent);
        task.standing.reweigh(shares(old), shares(new));
        task.begin_turn();
        if runs {
            sched.join(task);
            cpu.set_rank(cpu.rank(), rank);
            if !sched.queue.is_empty() {
                if rank.is_realtime() {
                    sched.realtime.relief.resume(now.as_nanos());
                } else if was.is_realtime() {
                    cpu.ask_to_switch();
                }
            }
            sched.slice_end = sched.unusual_slice(task, now);
            if rank == was && slice_end.is_some() {
                // A new nice value does not begin a new slice.
                sched.slice_end = sched.slice_end.min(slice_end);
            }
            // Its next tick finds out what limits the task has.
            sched.runs_out = None;
            if sched.has_above(rank) {
                cpu.ask_to_switch();
            }
            if ptr::eq(cpu, percpu::this()) {
                let_go(sched);
                pull(cpu);
            } else {
                drop(sched);
                smp::kick(cpu);
            }
        } else if let Some(task) = queued {
            pressure::dequeued(cpu.id, &task, now);
            sched.show(cpu);
            drop(sched);
            let target = choose_cpu(&task, cpu.id);
            enqueue(
                percpu::get(target).expect("chose a CPU that is not up"),
                task,
            );
        }
        starving.tell_here();
        return;
    }
}
