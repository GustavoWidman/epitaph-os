//! The load averages of `/proc/loadavg` and `sysinfo`: every five seconds
//! and a tick, a timer counts the tasks that run, wait to run or sleep
//! waiting for I/O, and the averages over one, five and fifteen minutes
//! take that in as Linux's do.

use alloc::sync::Arc;
use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use ::sched::{Loads, Rank};

use super::{
    pressure,
    timer::{self, Expiry, Slot, TimerKey},
};
use crate::{percpu, time};

/// How often the averages take a sample: Linux's `LOAD_FREQ`.
const PERIOD: Duration = Duration::from_nanos(5_000_000_000 + 1_000_000_000 / time::HZ);

/// The averages, in Linux's fixed point. The timer is their only writer.
static AVERAGES: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// The tasks on every CPU at one moment.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tasks {
    /// Those that run or wait to run.
    pub runnable: u64,
    /// Those asleep waiting for I/O.
    pub waiting_for_io: u64,
}

/// The tasks on every CPU now. With pressure kept, a task woken onto an idle
/// CPU counts once that CPU runs it; without, the tasks that wait for I/O are
/// not known.
pub fn tasks() -> Tasks {
    let mut tasks = Tasks::default();
    if pressure::kept() {
        let now = time::now().as_nanos();
        for cpu in percpu::online().iter() {
            let reading = pressure::read(None, cpu, now);
            tasks.runnable += u64::from(reading.runnable());
            tasks.waiting_for_io += u64::from(reading.waiting_for_io());
        }
        return tasks;
    }
    for cpu in percpu::online().iter().filter_map(percpu::get) {
        let waiting = super::waiting(cpu) as u64;
        let runs = cpu.rank() != Rank::NOTHING;
        tasks.runnable += waiting + u64::from(runs);
    }
    tasks
}

/// The averages over one, five and fifteen minutes.
pub fn averages() -> Loads {
    Loads(AVERAGES.each_ref().map(|load| load.load(Ordering::Relaxed)))
}

#[derive(Default)]
struct Sample(Slot);

impl Expiry for Sample {
    fn expire(self: Arc<Self>, key: TimerKey) {
        // A timer that came late took the periods it missed with it.
        let now = time::now();
        let mut next = key.deadline() + PERIOD;
        let mut periods = 1;
        while next <= now {
            next = next + PERIOD;
            periods += 1;
        }
        let tasks = tasks();
        let mut loads = averages();
        loads.sample(tasks.runnable + tasks.waiting_for_io, periods);
        for (average, load) in AVERAGES.iter().zip(loads.0) {
            average.store(load, Ordering::Relaxed);
        }
        timer::arm_in(next, &self, |sample| &sample.0);
    }
}

/// Starts the samples, on the calling CPU.
pub fn start() {
    let sample = Arc::new(Sample::default());
    timer::arm_in(time::now() + PERIOD, &sample, |sample| &sample.0);
}

/// Every thread: those of processes, zombies included, and the kernel's.
pub fn threads() -> u64 {
    crate::process::threads() + super::report::kernel_threads() as u64
}
