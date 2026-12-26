//! Pressure stall information without a kernel: for how long the tasks of a
//! group could not go on for want of a CPU, of memory or of I/O, counted the
//! way Linux counts it.
//!
//! A group keeps a [`Cpu`] for every CPU. The scheduler tells it of each task
//! of the group, or of a group below, that starts or stops being runnable,
//! running, waiting for I/O or stalled on memory there. It keeps how many
//! tasks are in each of those, and for how long each state of the group
//! lasted:
//!
//! - `some` of a resource: at least one task waited for it;
//! - `full` of a resource: every task that was not idle waited for it, so
//!   the CPU got nothing done for the group;
//! - non-idle: a task was runnable, waited for I/O or was stalled on memory,
//!   which weighs the CPU in what the group's tasks lost over all CPUs.
//!
//! Only the scheduler of the CPU changes a [`Cpu`], under that CPU's lock;
//! others read it within the CPU's [`Seq`].

#![no_std]

extern crate alloc;

mod average;
mod trigger;
pub use average::{Averages, Kept, Line, Totals, PERIOD, STALLS};
pub use trigger::{Resource, Threshold, Trigger};

#[cfg(test)]
mod tests;

use core::{
    hint::spin_loop,
    ops::{BitOr, BitOrAssign},
    sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering},
};

/// The counts a group keeps of its tasks on a CPU.
const IOWAIT: usize = 0;
const MEMSTALL: usize = 1;
const RUNNING: usize = 2;
const MEMSTALL_RUNNING: usize = 3;
pub const COUNTS: usize = 4;

/// What a task counts as in its groups.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags(u8);

impl Flags {
    pub const NONE: Flags = Flags(0);
    /// Waits for I/O.
    pub const IOWAIT: Flags = Flags(1 << IOWAIT);
    /// Is stalled on memory: waits for it, or reclaims it, runnable or not.
    pub const MEMSTALL: Flags = Flags(1 << MEMSTALL);
    /// Runnable: runs, or waits for a CPU.
    pub const RUNNING: Flags = Flags(1 << RUNNING);
    /// Runnable while stalled on memory, which gets nothing done.
    pub const MEMSTALL_RUNNING: Flags = Flags(1 << MEMSTALL_RUNNING);
    /// Runs on the CPU. One task at a time does, so no count is kept.
    pub const ONCPU: Flags = Flags(1 << COUNTS);

    pub const fn bits(self) -> u8 {
        self.0
    }

    /// The flags of `bits`, less any that mean nothing.
    pub const fn from_bits(bits: u8) -> Flags {
        Flags(bits & ((1 << (COUNTS + 1)) - 1))
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn intersects(self, other: Flags) -> bool {
        self.0 & other.0 != 0
    }

    pub const fn without(self, other: Flags) -> Flags {
        Flags(self.0 & !other.0)
    }
}

impl BitOr for Flags {
    type Output = Flags;

    fn bitor(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }
}

impl BitOrAssign for Flags {
    fn bitor_assign(&mut self, other: Flags) {
        self.0 |= other.0;
    }
}

/// A state of a group on a CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    IoSome,
    IoFull,
    MemSome,
    MemFull,
    CpuSome,
    CpuFull,
    /// Only kept per CPU, to weigh the CPU in what a group lost.
    NonIdle,
}

pub const STATES: usize = 7;

impl State {
    pub const ALL: [State; STATES] = [
        State::IoSome,
        State::IoFull,
        State::MemSome,
        State::MemFull,
        State::CpuSome,
        State::CpuFull,
        State::NonIdle,
    ];
}

/// A set of [`State`]s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct States(u32);

impl States {
    pub const NONE: States = States(0);

    pub const fn of(state: State) -> States {
        States(1 << state as u32)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn from_bits(bits: u32) -> States {
        States(bits & ((1 << STATES) - 1))
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, state: State) -> bool {
        self.0 & (1 << state as u32) != 0
    }

    pub const fn intersects(self, other: States) -> bool {
        self.0 & other.0 != 0
    }
}

impl BitOr for States {
    type Output = States;

    fn bitor(self, other: States) -> States {
        States(self.0 | other.0)
    }
}

impl BitOrAssign for States {
    fn bitor_assign(&mut self, other: States) {
        self.0 |= other.0;
    }
}

/// The bit of [`Cpu::mask`] that says a task of the group runs.
const ONCPU: u32 = 1 << STATES;

/// The states that `tasks` put a group in, which has a task on the CPU if
/// `runs`.
fn states(tasks: &[u32; COUNTS], runs: bool) -> States {
    let mut states = 0;
    if tasks[IOWAIT] > 0 {
        states |= 1 << State::IoSome as u32;
        if tasks[RUNNING] == 0 {
            states |= 1 << State::IoFull as u32;
        }
    }
    if tasks[MEMSTALL] > 0 {
        states |= 1 << State::MemSome as u32;
        if tasks[RUNNING] == tasks[MEMSTALL_RUNNING] {
            states |= 1 << State::MemFull as u32;
        }
    }
    if tasks[RUNNING] > u32::from(runs) {
        states |= 1 << State::CpuSome as u32;
    }
    if tasks[RUNNING] > 0 && !runs {
        states |= 1 << State::CpuFull as u32;
    }
    if tasks[IOWAIT] > 0 || tasks[MEMSTALL] > 0 || tasks[RUNNING] > 0 {
        states |= 1 << State::NonIdle as u32;
    }
    States(states)
}

/// What a group has on one CPU.
pub struct Cpu {
    tasks: [AtomicU32; COUNTS],
    /// The states that hold, and [`ONCPU`] while a task of the group runs.
    mask: AtomicU32,
    /// When the states that hold began, in nanoseconds.
    start: AtomicU64,
    /// For how long each state held until `start`, in nanoseconds.
    times: [AtomicU64; STATES],
}

impl Default for Cpu {
    fn default() -> Cpu {
        Cpu::new()
    }
}

impl Cpu {
    pub const fn new() -> Cpu {
        Cpu {
            tasks: [const { AtomicU32::new(0) }; COUNTS],
            mask: AtomicU32::new(0),
            start: AtomicU64::new(0),
            times: [const { AtomicU64::new(0) }; STATES],
        }
    }

    /// Whether a task of the group runs on the CPU.
    pub fn runs(&self) -> bool {
        self.mask.load(Ordering::Relaxed) & ONCPU != 0
    }

    /// Counts a task of the group that stopped being what `clear` says and
    /// became what `set` says at `now`, in nanoseconds, and returns the
    /// states that hold after. A group that keeps no time (its
    /// `cgroup.pressure` is 0) still counts its tasks, to start again where
    /// they are, but is in no state. The CPU runs a task that is stalled on
    /// memory if `reclaims`: while that runs for the group, the group gets
    /// nothing done, whatever else is runnable.
    ///
    /// Only the CPU's scheduler calls this, under its lock and within its
    /// [`Seq`].
    #[inline]
    pub fn change(
        &self,
        clear: Flags,
        set: Flags,
        now: u64,
        timed: bool,
        reclaims: bool,
    ) -> States {
        let old = self.mask.load(Ordering::Relaxed);
        let runs = if clear.contains(Flags::ONCPU) {
            false
        } else if set.contains(Flags::ONCPU) {
            true
        } else {
            old & ONCPU != 0
        };
        let mut tasks = [0; COUNTS];
        for count in 0..COUNTS {
            tasks[count] = self.tasks[count].load(Ordering::Relaxed);
        }
        // A count that one flag clears and another sets stays.
        let mut changed = (clear.0 ^ set.0) & ((1 << COUNTS) - 1);
        while changed != 0 {
            let count = changed.trailing_zeros() as usize;
            changed &= changed - 1;
            let task = &mut tasks[count];
            match set.0 & (1 << count) != 0 {
                true => *task += 1,
                false => {
                    debug_assert!(*task > 0, "pressure: no task to take from count {count}");
                    *task = task.saturating_sub(1);
                }
            }
            self.tasks[count].store(*task, Ordering::Relaxed);
        }
        let held = States::from_bits(old);
        let now_held = match timed {
            true => {
                let mut held = states(&tasks, runs);
                if runs && reclaims {
                    held |= States::of(State::MemFull);
                }
                held
            }
            false => States::NONE,
        };
        if now_held != held {
            self.record(held, now);
        }
        self.mask
            .store(now_held.0 | if runs { ONCPU } else { 0 }, Ordering::Relaxed);
        now_held
    }

    /// Adds the time from `start` to `now` to the states `held`, which held
    /// in it, and starts again at `now`.
    fn record(&self, held: States, now: u64) {
        let lasted = now.saturating_sub(self.start.load(Ordering::Relaxed));
        self.start.store(now, Ordering::Relaxed);
        let mut states = held.0;
        while states != 0 {
            let time = &self.times[states.trailing_zeros() as usize];
            states &= states - 1;
            time.store(time.load(Ordering::Relaxed) + lasted, Ordering::Relaxed);
        }
    }

    /// What the group had on the CPU at `now`, the states that hold counted
    /// up to then. Others than the CPU's scheduler read within the CPU's
    /// [`Seq`].
    pub fn read(&self, now: u64) -> Reading {
        let held = States::from_bits(self.mask.load(Ordering::Relaxed));
        let start = self.start.load(Ordering::Relaxed);
        let mut reading = Reading {
            states: held,
            ..Reading::default()
        };
        for (time, slot) in reading.times.iter_mut().zip(self.times.iter()) {
            *time = slot.load(Ordering::Relaxed);
        }
        for (task, slot) in reading.tasks.iter_mut().zip(self.tasks.iter()) {
            *task = slot.load(Ordering::Relaxed);
        }
        let lasted = now.saturating_sub(start);
        for state in State::ALL.into_iter().filter(|&state| held.contains(state)) {
            reading.times[state as usize] += lasted;
        }
        reading
    }
}

/// A group's [`Cpu`] at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    /// For how long each [`State`] held, in nanoseconds.
    pub times: [u64; STATES],
    /// The states that held.
    pub states: States,
    /// How many tasks waited for I/O, were stalled on memory, were runnable
    /// and were runnable while stalled on memory.
    pub tasks: [u32; COUNTS],
}

impl Reading {
    pub fn time(&self, state: State) -> u64 {
        self.times[state as usize]
    }

    /// The tasks that were runnable: running or waiting to.
    pub fn runnable(&self) -> u32 {
        self.tasks[RUNNING]
    }

    /// The tasks that slept waiting for I/O.
    pub fn waiting_for_io(&self) -> u32 {
        self.tasks[IOWAIT]
    }
}

/// The sequence count of one CPU's pressure, which tells a reader on another
/// CPU whether it saw a change half made. A change covers every group of
/// the task that changed.
pub struct Seq(AtomicU32);

impl Default for Seq {
    fn default() -> Seq {
        Seq::new()
    }
}

impl Seq {
    pub const fn new() -> Seq {
        Seq(AtomicU32::new(0))
    }

    /// Makes `change`. Only the CPU's scheduler calls this, under its lock.
    pub fn write<R>(&self, change: impl FnOnce() -> R) -> R {
        let count = self.0.load(Ordering::Relaxed);
        self.0.store(count.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        let made = change();
        self.0.store(count.wrapping_add(2), Ordering::Release);
        made
    }

    /// What `look` sees when no change comes in between.
    pub fn read<R>(&self, mut look: impl FnMut() -> R) -> R {
        loop {
            let before = self.0.load(Ordering::Acquire);
            if before & 1 == 0 {
                let seen = look();
                fence(Ordering::Acquire);
                if self.0.load(Ordering::Relaxed) == before {
                    return seen;
                }
            }
            spin_loop();
        }
    }
}

/// The states of a group that someone waits to see hold, and whether they
/// were told since they last looked.
pub struct Watch {
    states: AtomicU32,
    told: AtomicBool,
}

impl Default for Watch {
    fn default() -> Watch {
        Watch::new()
    }
}

impl Watch {
    pub const fn new() -> Watch {
        Watch {
            states: AtomicU32::new(0),
            told: AtomicBool::new(false),
        }
    }

    /// The states watched.
    pub fn states(&self) -> States {
        States(self.states.load(Ordering::Relaxed))
    }

    /// Watches `states` from now on.
    pub fn set(&self, states: States) {
        self.states.store(states.0, Ordering::Relaxed);
    }

    /// Whether the watcher is to hear that `held` hold now: once, for
    /// those it watches, until it calls [`Watch::rearm`].
    pub fn tells(&self, held: States) -> bool {
        held.0 & self.states.load(Ordering::Relaxed) != 0
            && !self.told.load(Ordering::Relaxed)
            && !self.told.swap(true, Ordering::AcqRel)
    }

    /// Whether this watch has fired since its last rearm.
    pub fn told(&self) -> bool {
        self.told.load(Ordering::Acquire)
    }

    /// Has the next change that `tells` tell again. A watcher looks at the
    /// states after this, for those that came before. One that comes at the
    /// same time may miss this without being there for that look yet: the
    /// watcher waits for whoever makes a change meanwhile.
    pub fn rearm(&self) {
        self.told.store(false, Ordering::Release);
        fence(Ordering::SeqCst);
    }
}
