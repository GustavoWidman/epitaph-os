//! The time CPUs spend on tasks.
//!
//! A task's time is exact: the scheduler reads the clock at each switch and
//! gives what passed since the last one to the task it leaves. Whether a
//! task spent it in user mode or in the kernel is sampled, so that entering
//! the kernel costs nothing: a tick every [`TICK`] looks at which of the two
//! it interrupted. A CPU ticks only while it runs tasks.

use core::{
    ptr,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use super::{CpuSched, Task};
use crate::{
    percpu::{self, PerCpu},
    time::{self, Instant},
};

pub const TICK: Duration = Duration::from_millis(10);

/// What a task, or several, spent: nanoseconds on a CPU, and the ticks that
/// found it in user mode and in the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    pub ran: u64,
    pub user_ticks: u64,
    pub system_ticks: u64,
}

impl Sample {
    pub fn add(&mut self, other: Sample) {
        self.ran += other.ran;
        self.user_ticks += other.user_ticks;
        self.system_ticks += other.system_ticks;
    }
}

/// Nanoseconds in user mode and in the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Split {
    pub user: u64,
    pub system: u64,
}

impl Split {
    pub fn total(self) -> u64 {
        self.user + self.system
    }

    pub fn add(&mut self, other: Split) {
        self.user += other.user;
        self.system += other.system;
    }

    /// Moves on to what `sample` says: the two add up to the time it has
    /// and share it as the ticks do, but for neither to go back from what
    /// it was. All of it counts as user time while no tick hit the kernel.
    pub fn advance(&mut self, sample: Sample) -> Split {
        if self.total() < sample.ran {
            let ticks = u128::from(sample.user_ticks + sample.system_ticks);
            let system = (u128::from(sample.ran) * u128::from(sample.system_ticks))
                .checked_div(ticks)
                .unwrap_or(0) as u64;
            let system = system.clamp(self.system, sample.ran - self.user);
            *self = Split {
                user: sample.ran - system,
                system,
            };
        }
        *self
    }
}

/// The count a task keeps. Only the CPU that runs the task writes it, under
/// its scheduler's lock.
#[derive(Default)]
pub(super) struct Counter {
    ran: AtomicU64,
    user_ticks: AtomicU64,
    system_ticks: AtomicU64,
}

fn bump(count: &AtomicU64, by: u64) {
    count.store(count.load(Ordering::Relaxed) + by, Ordering::Relaxed);
}

impl Counter {
    pub(super) const fn new() -> Counter {
        Counter {
            ran: AtomicU64::new(0),
            user_ticks: AtomicU64::new(0),
            system_ticks: AtomicU64::new(0),
        }
    }

    fn sample(&self) -> Sample {
        Sample {
            ran: self.ran.load(Ordering::Relaxed),
            user_ticks: self.user_ticks.load(Ordering::Relaxed),
            system_ticks: self.system_ticks.load(Ordering::Relaxed),
        }
    }
}

/// What a CPU did since it came up, in nanoseconds.
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuTimes {
    pub user: u64,
    pub system: u64,
    pub idle: u64,
    /// Time with tasks since the last tick, which comes to be the user's
    /// or the system's with the next.
    unsampled: u64,
}

impl CpuTimes {
    pub(super) const ZERO: CpuTimes = CpuTimes {
        user: 0,
        system: 0,
        idle: 0,
        unsampled: 0,
    };
}

impl CpuSched {
    /// Gives the time until `now` to `current`, which this CPU runs.
    pub(super) fn charge(&mut self, current: &Task, now: Instant) {
        let spent = now.saturating_duration_since(self.switched_at).as_nanos() as u64;
        self.switched_at = now;
        if self.is_idle(current) {
            self.times.idle += spent;
        } else {
            self.times.unsampled += spent;
            bump(&current.time.ran, spent);
        }
    }

    /// The tick, if it is due: `user` says whether it came in user mode.
    /// Reports whether it hit a task.
    pub(super) fn tick(&mut self, current: &Task, now: Instant, user: bool) -> bool {
        if self.tick.is_none_or(|tick| tick > now) {
            return false;
        }
        self.charge(current, now);
        let unsampled = core::mem::take(&mut self.times.unsampled);
        let (total, ticks) = if user {
            (&mut self.times.user, &current.time.user_ticks)
        } else {
            (&mut self.times.system, &current.time.system_ticks)
        };
        *total += unsampled;
        if self.is_idle(current) {
            self.tick = None;
            return false;
        }
        bump(ticks, 1);
        self.tick = Some(now + TICK);
        true
    }
}

/// What `cpu` did until now.
pub fn cpu_times(cpu: &PerCpu) -> CpuTimes {
    let sched = cpu.sched.lock();
    let mut times = sched.times;
    if sched.is_idle(cpu.current.load(Ordering::Relaxed)) {
        times.idle += sched.since_switch();
    }
    times
}

impl CpuSched {
    fn since_switch(&self) -> u64 {
        time::now()
            .saturating_duration_since(self.switched_at)
            .as_nanos() as u64
    }
}

impl Task {
    /// What the task spent until now.
    pub fn time(&self) -> Sample {
        loop {
            let cpu = percpu::get(self.cpu()).expect("task belongs to a CPU that is not up");
            let sched = cpu.sched.lock();
            if self.cpu() != cpu.id {
                continue;
            }
            let mut sample = self.time.sample();
            if ptr::eq(cpu.current.load(Ordering::Relaxed), self) {
                sample.ran += sched.since_switch();
            }
            return sample;
        }
    }

    /// What the task had spent when it was last charged, which is a tick
    /// ago or less. Takes no lock.
    pub fn time_charged(&self) -> Sample {
        self.time.sample()
    }
}
