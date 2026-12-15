//! The CPU time of processes and threads, and what comes of it: the interval
//! timers `ITIMER_VIRTUAL` and `ITIMER_PROF`, and `RLIMIT_CPU`.
//!
//! A process's time is that of its threads, added up when somebody asks, and
//! what the threads that ended left behind. The timers are looked at by the
//! tick of a CPU that runs one of its threads.

use alloc::sync::Arc;
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use abi::{Rlimit, Signal};

use super::{
    alarm::Setting,
    limits::{RLIMIT_CPU, RLIM_INFINITY},
    signal::{self, SI_KERNEL},
    usage::{self, Events, Usage},
    Process, Thread,
};
use crate::{
    sched::{Sample, Split, Task, TICK},
    sync::IrqSpinLock,
};

/// What a process keeps of its CPU time, and of what else it used. Its lock comes after that of the
/// process's threads and before that of its limits.
pub struct Account {
    state: IrqSpinLock<State>,
    /// Whether the tick has a timer or a limit to look at.
    watched: AtomicBool,
}

#[derive(Default)]
struct State {
    /// What the threads that ended spent.
    ended: Sample,
    /// What the process was last said to have spent.
    shown: Split,
    /// What happened to the threads that ended.
    ended_events: Events,
    /// The most pages in memory of the address spaces the process has left.
    most_resident: u64,
    /// What the children used that it waited for, with theirs.
    children: Usage,
    timers: [Timer; 2],
}

/// The timers that run on a process's CPU time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuTimer {
    /// `ITIMER_VIRTUAL`, on its user time.
    Virtual,
    /// `ITIMER_PROF`, on all of it.
    Prof,
}

impl CpuTimer {
    const ALL: [CpuTimer; 2] = [CpuTimer::Virtual, CpuTimer::Prof];

    fn signal(self) -> Signal {
        match self {
            CpuTimer::Virtual => Signal::SIGVTALRM,
            CpuTimer::Prof => Signal::SIGPROF,
        }
    }

    /// The nanoseconds `sample` has on the timer's clock.
    fn clock(self, sample: Sample) -> u64 {
        match self {
            CpuTimer::Virtual => sample.user_ticks * TICK.as_nanos() as u64,
            CpuTimer::Prof => sample.ran,
        }
    }
}

/// One of them, in nanoseconds of its clock.
#[derive(Clone, Copy, Default)]
struct Timer {
    interval: u64,
    /// When the signal is due.
    due: Option<u64>,
}

impl Timer {
    fn setting(&self, now: u64) -> Setting {
        let left = |due: u64| due.saturating_sub(now).max(1000);
        Setting {
            value: Duration::from_nanos(self.due.map_or(0, left)),
            interval: Duration::from_nanos(self.interval),
        }
    }

    /// Whether the signal is due, which then comes again after the
    /// interval.
    fn expire(&mut self, now: u64) -> bool {
        let Some(due) = self.due.filter(|&due| due <= now) else {
            return false;
        };
        self.due = (now - due)
            .checked_div(self.interval)
            .map(|missed| due + (missed + 1) * self.interval);
        true
    }
}

impl Account {
    /// That of a new process whose limit is `limit`.
    pub(super) fn new(limit: Rlimit) -> Account {
        Account {
            state: IrqSpinLock::new(State::default()),
            watched: AtomicBool::new(limit.rlim_cur != RLIM_INFINITY),
        }
    }

    pub(super) fn ended_events(&self) -> Events {
        self.state.lock().ended_events
    }

    pub(super) fn most_resident(&self) -> u64 {
        self.state.lock().most_resident
    }

    pub(super) fn note_resident(&self, pages: u64) {
        let mut state = self.state.lock();
        state.most_resident = state.most_resident.max(pages);
    }
}

impl Process {
    /// The time of every thread there is, as `time` tells it, and was.
    fn sample(&self, time: impl Fn(&Task) -> Sample) -> Sample {
        self.with_threads(|threads| {
            let mut sum = self.account.state.lock().ended;
            threads.iter().for_each(|task| sum.add(time(task)));
            sum
        })
    }

    /// The nanoseconds the process has run.
    pub fn cpu_clock(&self) -> u64 {
        self.sample(Task::time).ran
    }

    /// The nanoseconds of the process that ticks found in user mode, and
    /// those and the ones in the kernel, which `ITIMER_VIRTUAL` and
    /// Linux's profiling clock count by.
    pub fn ticked(&self) -> Split {
        let sample = self.sample(Task::time_charged);
        let tick = TICK.as_nanos() as u64;
        Split {
            user: sample.user_ticks * tick,
            system: sample.system_ticks * tick,
        }
    }

    /// The user and system time of the process.
    pub fn cpu_time(&self) -> Split {
        let sample = self.sample(Task::time);
        self.account.state.lock().shown.advance(sample)
    }

    /// What the children used that the process waited for, with what those
    /// used that they waited for.
    pub fn children_usage(&self) -> Usage {
        self.account.state.lock().children
    }

    /// Keeps what `child` used, which the process waited for.
    pub(super) fn inherit_usage(&self, child: &Process) {
        let usage = child.usage_with_children();
        self.account.state.lock().children.add(usage);
    }

    /// Keeps what `task` used, the caller's, which ends. Called as it leaves
    /// the threads, under their lock.
    pub(super) fn keep_usage(&self, task: &Task) {
        let mut state = self.account.state.lock();
        state.ended.add(task.time());
        state.ended_events.add(usage::events_of(task));
    }

    pub fn cpu_timer(&self, timer: CpuTimer) -> Setting {
        let now = timer.clock(self.sample(Task::time));
        self.account.state.lock().timers[timer as usize].setting(now)
    }

    /// Sets a timer, or takes it back for a zero value, and returns the old
    /// setting.
    pub fn set_cpu_timer(&self, timer: CpuTimer, new: Setting) -> Setting {
        let now = timer.clock(self.sample(Task::time));
        let mut state = self.account.state.lock();
        let slot = &mut state.timers[timer as usize];
        let old = slot.setting(now);
        let value = new.value.as_nanos() as u64;
        // The tick that is under way counts whole on the clock of user
        // time.
        let slack = match timer {
            CpuTimer::Virtual => TICK.as_nanos() as u64,
            CpuTimer::Prof => 0,
        };
        *slot = Timer {
            interval: new.interval.as_nanos() as u64,
            due: (value != 0).then(|| now.saturating_add(value).saturating_add(slack)),
        };
        if value != 0 {
            // Under the lock that the tick decides under whether to go on
            // looking.
            self.account.watched.store(true, Ordering::Relaxed);
        }
        old
    }

    /// Has the tick look at `RLIMIT_CPU`, which may be one now.
    pub(super) fn watch_cpu_limit(&self) {
        if self.rlimit(RLIMIT_CPU).rlim_cur != RLIM_INFINITY {
            let _state = self.account.state.lock();
            self.account.watched.store(true, Ordering::Relaxed);
        }
    }

    /// The tick of a CPU that runs a thread of the process: sends the
    /// signals of the timers that are due and of `RLIMIT_CPU`.
    pub(crate) fn check_cpu_timers(self: &Arc<Self>) {
        if self.account.watched.load(Ordering::Relaxed) {
            self.run_cpu_timers();
        }
    }

    #[cold]
    fn run_cpu_timers(self: &Arc<Self>) {
        let sample = self.sample(Task::time_charged);
        let mut due = [None; 3];
        {
            const SECOND: u64 = 1_000_000_000;
            let mut state = self.account.state.lock();
            let mut left = false;
            for (timer, due) in CpuTimer::ALL.into_iter().zip(&mut due) {
                let slot = &mut state.timers[timer as usize];
                if slot.expire(timer.clock(sample)) {
                    *due = Some(timer.signal());
                }
                left |= slot.due.is_some();
            }
            let limit = &mut self.rlimits.lock()[RLIMIT_CPU];
            let seconds = sample.ran / SECOND;
            if seconds >= limit.rlim_max {
                due[2] = Some(Signal::SIGKILL);
            } else if seconds >= limit.rlim_cur {
                // The next one comes a second later.
                limit.rlim_cur += 1;
                due[2] = Some(Signal::SIGXCPU);
            }
            if !left && limit.rlim_cur == RLIM_INFINITY {
                self.account.watched.store(false, Ordering::Relaxed);
            }
        }
        for signal in due.into_iter().flatten() {
            let _ = signal::send_process(self, signal::info(signal, SI_KERNEL));
        }
    }
}

impl Thread {
    /// The user and system time of the thread, which is the one of `task`.
    pub fn cpu_time(&self, task: &Task) -> Split {
        self.shown_time.lock().advance(task.time())
    }
}
