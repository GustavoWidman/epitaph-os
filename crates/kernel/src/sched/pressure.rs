//! Pressure stall information: what the tasks of each control group lost
//! for want of a CPU, of memory and of I/O.
//!
//! A task counts in its groups and the machine's on one CPU: the one whose
//! queue holds it, that runs it, or that it went to sleep on. It is runnable
//! from when it wakes, is new, or comes from another CPU, and runs while it
//! is current. It stops being runnable when it sleeps, dies or leaves for
//! another CPU, where it starts again. A task that stops for the `cpu.max`
//! of a group stays runnable, like one that waits for a CPU. A task that
//! sleeps while it waits for I/O ([`io_wait`]) or is stalled on memory
//! ([`memory_stall`]) counts as such until it wakes.
//!
//! Each change goes up the task's groups to the machine within the CPU's
//! sequence count, under the CPU's lock. A switch between two tasks of a
//! group changes the groups above it only for what else differs.
//!
//! A change that begins a state that someone watches, or that finds the
//! averaging clock stopped, wakes those who wait in [`wait`] once the CPU's
//! lock is let go.

use core::{
    ptr,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
};

use ::pressure::{Cpu, Flags, Reading, Seq, Watch};

use super::{current, with_current, Group, Task, WaitQueue};
use crate::{
    arch::{Arch, Cpu as _, CurrentArch},
    cmdline,
    percpu::{self, MAX_CPUS},
    time::{self, Instant},
};

/// What a task counts as in the pressure of its groups.
pub(super) struct Stalls {
    /// The [`Flags`] it counts as on its CPU, which change under the lock
    /// of that CPU.
    counted: AtomicU8,
    /// Set while it waits for I/O.
    io: AtomicBool,
    /// Set while it is stalled on memory. Changes under the lock of its CPU.
    memory: AtomicBool,
    /// Set while it stops for the `cpu.max` of a group.
    held: AtomicBool,
    /// Set while it waits alone in the queue of an idle CPU, which counts it
    /// once it runs it. Changes under the lock of that CPU.
    idle_wake: AtomicBool,
}

impl Stalls {
    pub(super) const fn new() -> Stalls {
        Stalls {
            counted: AtomicU8::new(0),
            io: AtomicBool::new(false),
            memory: AtomicBool::new(false),
            held: AtomicBool::new(false),
            idle_wake: AtomicBool::new(false),
        }
    }

    fn counted(&self) -> Flags {
        Flags::from_bits(self.counted.load(Ordering::Relaxed))
    }

    fn count(&self, clear: Flags, set: Flags) {
        let counted = self.counted();
        debug_assert!(
            counted.contains(clear) && !counted.intersects(set),
            "pressure: a task that counts as {counted:?} cannot go from {clear:?} to {set:?}",
        );
        let counted = Flags::from_bits((counted.bits() & !clear.bits()) | set.bits());
        self.counted.store(counted.bits(), Ordering::Relaxed);
    }

    fn stalls_on_memory(&self) -> bool {
        self.memory.load(Ordering::Relaxed)
    }

    /// What the task counts as while it is runnable.
    fn runnable(&self) -> Flags {
        match self.stalls_on_memory() {
            true => Flags::RUNNING | Flags::MEMSTALL | Flags::MEMSTALL_RUNNING,
            false => Flags::RUNNING,
        }
    }

    /// Has the task count as runnable while it stops for a limit.
    pub(super) fn hold(&self, held: bool) {
        self.held.store(held, Ordering::Relaxed);
    }

    /// Whether the task stops for a limit.
    pub(super) fn is_held(&self) -> bool {
        self.held.load(Ordering::Relaxed)
    }
}

impl Task {
    /// Whether the task waits for I/O ([`io_wait`]), which it does
    /// uninterruptibly: Linux's `D` state while it sleeps.
    pub fn waits_for_io(&self) -> bool {
        self.stalls.io.load(Ordering::Relaxed)
    }
}

/// Whether pressure is kept: `psi=0` on the command line leaves it out.
static KEPT: AtomicBool = AtomicBool::new(true);

/// What each CPU has of the machine's pressure.
#[repr(align(64))]
struct Slot {
    seq: Seq,
    machine: Cpu,
    /// Whether the task the CPU runs is stalled on memory.
    reclaims: AtomicBool,
    /// Set when a change made on this CPU is to wake those who wait.
    tells: AtomicBool,
}

impl Slot {
    const fn new() -> Slot {
        Slot {
            seq: Seq::new(),
            machine: Cpu::new(),
            reclaims: AtomicBool::new(false),
            tells: AtomicBool::new(false),
        }
    }
}

static SLOTS: [Slot; MAX_CPUS] = [const { Slot::new() }; MAX_CPUS];

/// The states of the machine that someone watches.
static MACHINE: Watch = Watch::new();
/// Watches for a group not to be idle while the averaging clock is stopped.
static CLOCK: Watch = Watch::new();
/// Those who wait for a change that tells.
static WAITERS: WaitQueue = WaitQueue::new();
/// Set when a change told, until a waiter sees it.
static TOLD: AtomicBool = AtomicBool::new(false);

/// Reads `psi=` from the command line.
pub fn init() {
    if cmdline::value("psi") == Some("0") {
        KEPT.store(false, Ordering::Relaxed);
    }
}

/// Whether pressure is kept.
pub fn kept() -> bool {
    KEPT.load(Ordering::Relaxed)
}

/// The states of the machine that someone watches, and whether they were
/// told; [`wait`] wakes up when one of them begins.
pub fn machine_watch() -> &'static Watch {
    &MACHINE
}

/// What the averaging clock watches while it is stopped: set it to
/// `NonIdle` then, and [`wait`] wakes up when a task anywhere stops being
/// idle.
pub fn clock_watch() -> &'static Watch {
    &CLOCK
}

/// Has the next change to what `watch` watches tell again. The caller looks
/// at the states after this, and sees every change that did not tell for it.
///
/// A CPU makes a change and looks for watches with its lock held. Between the
/// lock and the look is a barrier: the lock itself on x86_64, the sequence
/// count on aarch64. So one that missed the watch has the lock still, or let
/// go of it.
pub fn rearm(watch: &Watch) {
    watch.rearm();
    percpu::all().for_each(|cpu| cpu.sched.pass());
}

/// What `group`, or the machine for `None`, had on `cpu` at `now`, in
/// nanoseconds of the monotonic clock.
pub fn read(group: Option<&Group>, cpu: usize, now: u64) -> Reading {
    let slot = &SLOTS[cpu];
    let state = group.map_or(&slot.machine, |group| group.pressure(cpu));
    slot.seq.read(|| state.read(now))
}

/// Sleeps until a change tells, or until `deadline`.
pub fn wait(deadline: Option<Instant>) {
    WAITERS.wait_until_deadline(deadline, || {
        TOLD.swap(false, Ordering::Acquire).then_some(())
    });
}

/// Wakes those who wait if a change on this CPU told. The caller holds no
/// scheduler lock.
pub(super) fn tell() {
    let slot = &SLOTS[percpu::this().id];
    if slot.tells.load(Ordering::Relaxed) && slot.tells.swap(false, Ordering::Relaxed) {
        TOLD.store(true, Ordering::Release);
        WAITERS.wake_all();
    }
}

/// One of the places a task counts in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Group(*const Group),
    Machine,
}

/// Makes the changes that `step` asks for in the pressure of `task`'s
/// groups on `cpu`, its own first and the machine's last, until it asks
/// for none. The caller has the lock of `cpu` and is within its sequence
/// count.
fn climb(
    task: &Task,
    cpu: usize,
    now: u64,
    reclaims: bool,
    mut step: impl FnMut(Level, &Cpu) -> Option<(Flags, Flags)>,
) {
    let mut tells = false;
    let ended = task.in_place(|place| {
        let mut group = place.map(|place| &*place.group);
        while let Some(here) = group {
            let state = here.pressure(cpu);
            let Some((clear, set)) = step(Level::Group(ptr::from_ref(here)), state) else {
                return true;
            };
            let held = state.change(clear, set, now, here.keeps_pressure(), reclaims);
            tells |= here.pressure_watch().tells(held) | CLOCK.tells(held);
            group = here.above();
        }
        false
    });
    let machine = &SLOTS[cpu].machine;
    if let Some((clear, set)) = (!ended).then(|| step(Level::Machine, machine)).flatten() {
        let held = machine.change(clear, set, now, true, reclaims);
        tells |= MACHINE.tells(held) | CLOCK.tells(held);
    }
    if tells {
        SLOTS[percpu::this().id]
            .tells
            .store(true, Ordering::Relaxed);
    }
}

/// Counts `task` as no longer `clear` and now `set` on `cpu`, whose lock the
/// caller has.
fn change(cpu: usize, task: &Task, clear: Flags, set: Flags, now: u64) {
    let slot = &SLOTS[cpu];
    let reclaims = slot.reclaims.load(Ordering::Relaxed);
    slot.seq
        .write(|| climb(task, cpu, now, reclaims, |_, _| Some((clear, set))));
    task.stalls.count(clear, set);
}

/// `task` becomes runnable on `cpu`: it woke up, is new, or came from
/// another CPU. The caller has the lock of `cpu`.
pub(super) fn queued(cpu: usize, task: &Task, now: Instant) {
    if kept() {
        task.stalls.idle_wake.store(false, Ordering::Relaxed);
        change(
            cpu,
            task,
            Flags::NONE,
            task.stalls.runnable(),
            now.as_nanos(),
        );
    }
}

/// `task` becomes runnable on `cpu`, which is idle and has nothing else
/// queued. It counts as runnable from when `cpu` switches to it, as on
/// Linux when a wakeup goes through the list of the idle CPU, so that the
/// waker does not write to what that CPU keeps. Another task that joins
/// the queue before `cpu` switches may run first, so this one counts from
/// when that one comes, which finds it [`uncounted`]. The caller has the
/// lock of `cpu`.
pub(super) fn queued_on_idle(task: &Task) {
    if kept() {
        debug_assert!(task.stalls.counted().is_empty());
        task.stalls.idle_wake.store(true, Ordering::Relaxed);
    }
}

/// Whether `task` waits in the queue of an idle CPU and does not count yet.
pub(super) fn uncounted(task: &Task) -> bool {
    task.stalls.idle_wake.load(Ordering::Relaxed)
}

/// `task` stops counting on `cpu`, whose lock the caller has: it leaves the
/// queue for another CPU, or it wakes from a sleep in which it counted.
pub(super) fn dequeued(cpu: usize, task: &Task, now: Instant) {
    let counted = task.stalls.counted();
    if !counted.is_empty() {
        change(cpu, task, counted, Flags::NONE, now.as_nanos());
    }
}

/// Whether `task` counts on its CPU while it is not runnable, so that its
/// waker must take that back.
pub(super) fn counts_asleep(task: &Task) -> bool {
    !task.stalls.counted().is_empty()
}

/// Has `task`, which counts on `cpu` and is on it or in its queue, count in
/// the groups it is in after `moving` instead. The caller has the lock of
/// `cpu`.
pub(super) fn moved(cpu: usize, task: &Task, now: Instant, moving: impl FnOnce()) {
    let counted = task.stalls.counted();
    if counted.is_empty() {
        return moving();
    }
    change(cpu, task, counted, Flags::NONE, now.as_nanos());
    moving();
    change(cpu, task, Flags::NONE, counted, now.as_nanos());
}

/// What becomes of the task that a CPU switches away from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Left {
    /// It stays in the queue.
    Queued,
    /// It goes to sleep.
    Slept,
    /// It goes to another CPU's queue.
    Moved,
    /// It died.
    Died,
}

/// `cpu`, whose lock the caller has, switches from `prev`, of which what
/// `left` says becomes, to `next`; `None` is the idle task.
pub(super) fn switched(
    cpu: usize,
    prev: Option<&Task>,
    left: Left,
    next: Option<&Task>,
    now: Instant,
) {
    if !kept() {
        return;
    }
    let now = now.as_nanos();
    let slot = &SLOTS[cpu];
    let next_reclaims = next.is_some_and(|next| next.stalls.stalls_on_memory());
    let prev_reclaims = prev.is_some_and(|prev| prev.stalls.stalls_on_memory());
    slot.reclaims.store(next_reclaims, Ordering::Relaxed);
    slot.seq.write(|| {
        // The groups `next` runs in up to the first that `prev` ran in,
        // which stays one that runs a task.
        let mut meet = None;
        if let Some(next) = next {
            // One that woke up to run here at once counts as runnable now.
            let woke = match next.stalls.idle_wake.load(Ordering::Relaxed) {
                true => {
                    next.stalls.idle_wake.store(false, Ordering::Relaxed);
                    next.stalls.runnable()
                }
                false => Flags::NONE,
            };
            climb(next, cpu, now, next_reclaims, |level, state| {
                if meet.is_none() && state.runs() {
                    meet = Some(level);
                }
                match (meet, woke.is_empty()) {
                    (None, _) => Some((Flags::NONE, Flags::ONCPU | woke)),
                    (Some(_), true) => None,
                    (Some(_), false) => Some((Flags::NONE, woke)),
                }
            });
            next.stalls.count(Flags::NONE, Flags::ONCPU | woke);
        }
        let Some(prev) = prev else {
            return;
        };
        let stalls = &prev.stalls;
        let (clear, set) = match left {
            Left::Queued => (Flags::ONCPU, Flags::NONE),
            Left::Slept if stalls.held.load(Ordering::Relaxed) => (Flags::ONCPU, Flags::NONE),
            Left::Slept => {
                let mut clear = Flags::ONCPU | Flags::RUNNING;
                if prev_reclaims {
                    clear |= Flags::MEMSTALL_RUNNING;
                }
                let io = stalls.io.load(Ordering::Relaxed);
                (clear, if io { Flags::IOWAIT } else { Flags::NONE })
            }
            Left::Moved | Left::Died => (stalls.counted(), Flags::NONE),
        };
        // Above where the two meet, only what else differs changes, and
        // whether the task that runs reclaims.
        let rest = (clear.without(Flags::ONCPU), set);
        let climbs = !rest.0.is_empty() || !rest.1.is_empty() || prev_reclaims != next_reclaims;
        let mut met = false;
        climb(prev, cpu, now, next_reclaims, |level, _| {
            met = met || meet == Some(level);
            match (met, climbs) {
                (false, _) => Some((clear, set)),
                (true, true) => Some(rest),
                (true, false) => None,
            }
        });
        stalls.count(clear, set);
    });
}

/// Runs `wait`, in which the current task waits for I/O: if it sleeps, it
/// counts as waiting for I/O until it wakes.
pub fn io_wait<R>(wait: impl FnOnce() -> R) -> R {
    // A disk may answer before the scheduler starts, while there is no task.
    if percpu::this().current.load(Ordering::Relaxed).is_null() {
        return wait();
    }
    let waited = with_current(|task| task.stalls.io.swap(true, Ordering::Relaxed));
    let done = wait();
    if !waited {
        with_current(|task| task.stalls.io.store(false, Ordering::Relaxed));
    }
    done
}

/// Runs `work`, in which the current task is stalled on memory: it reclaims
/// memory, or waits for it. Only a task that may sleep counts, one that
/// called with interrupts on.
pub fn memory_stall<R>(work: impl FnOnce() -> R) -> R {
    let interrupts = CurrentArch::cpu().disable_interrupts();
    let task = percpu::this().current.load(Ordering::Acquire);
    let counts = interrupts
        && kept()
        && !task.is_null()
        && !with_current(|task| task.stalls.stalls_on_memory());
    CurrentArch::cpu().restore_interrupts(interrupts);
    if !counts {
        return work();
    }
    let task = current();
    stall(&task, true);
    let done = work();
    stall(&task, false);
    done
}

/// Has `task`, the current one, count as stalled on memory or no longer.
fn stall(task: &Task, stalls: bool) {
    let cpu = percpu::this();
    {
        let sched = cpu.sched.lock();
        if !sched.is_idle(ptr::from_ref(task)) {
            task.stalls.memory.store(stalls, Ordering::Relaxed);
            SLOTS[cpu.id].reclaims.store(stalls, Ordering::Relaxed);
            let flags = Flags::MEMSTALL | Flags::MEMSTALL_RUNNING;
            let (clear, set) = match stalls {
                true => (Flags::NONE, flags),
                false => (flags, Flags::NONE),
            };
            change(cpu.id, task, clear, set, time::now().as_nanos());
        }
    }
    tell();
}

/// Has `group` keep the time of its states, or only count its tasks, as
/// `cgroup.pressure` says; it takes up the states its tasks are in at once.
pub fn keep(group: &Group, kept: bool) {
    group.keep_pressure(kept);
    for cpu in percpu::all() {
        let _sched = cpu.sched.lock();
        let slot = &SLOTS[cpu.id];
        let reclaims = slot.reclaims.load(Ordering::Relaxed);
        let now = time::now().as_nanos();
        let state = group.pressure(cpu.id);
        let held = slot
            .seq
            .write(|| state.change(Flags::NONE, Flags::NONE, now, kept, reclaims));
        if group.pressure_watch().tells(held) | CLOCK.tells(held) {
            SLOTS[percpu::this().id]
                .tells
                .store(true, Ordering::Relaxed);
        }
    }
    tell();
}
