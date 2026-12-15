//! The CPU time of processes and threads, and what comes of it: the clocks
//! that show it, the interval timers `ITIMER_VIRTUAL` and `ITIMER_PROF`, the
//! timers of `timer_create` on those clocks, and `RLIMIT_CPU`.
//!
//! A process's time is that of its threads, added up when somebody asks, and
//! what the threads that ended left behind. The timers are looked at by the
//! tick of a CPU that runs one of its threads.

use alloc::{sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use abi::{Errno, Rlimit, Signal};

use super::{
    alarm::Setting,
    current,
    limits::{RLIMIT_CPU, RLIM_INFINITY},
    signal::{self, SI_KERNEL},
    timers::PosixTimer,
    usage::{self, Events, Usage},
    Pid, Process, Thread,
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
    watches: Vec<Watch>,
}

/// A timer that waits for a [`CpuClock`] of the process to read `due`.
struct Watch {
    clock: CpuClock,
    due: u64,
    timer: Arc<PosixTimer>,
}

const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
/// The bit of a negative clock id that says a thread's.
const CPUCLOCK_PERTHREAD: i32 = 4;

/// A clock of the CPU time of a process or a thread.
#[derive(Clone)]
pub struct CpuClock {
    of: Subject,
    kind: Kind,
}

#[derive(Clone)]
enum Subject {
    Process(Arc<Process>),
    Thread(Arc<Task>),
}

/// What of the CPU time a clock shows: both kinds of time or user time, as
/// ticks count them, or all of it to the nanosecond.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Prof,
    Virtual,
    Sched,
}

impl Kind {
    /// The nanoseconds of `sample` the clock shows.
    fn of(self, sample: Sample) -> u64 {
        let tick = TICK.as_nanos() as u64;
        match self {
            Kind::Prof => (sample.user_ticks + sample.system_ticks) * tick,
            Kind::Virtual => sample.user_ticks * tick,
            Kind::Sched => sample.ran,
        }
    }
}

impl CpuClock {
    /// The CPU clock `id` names. The negative ones hold a pid, or a tid when
    /// they are of a thread, which must be one of the caller's process.
    pub fn from_id(id: i32) -> Result<CpuClock, Errno> {
        let current = current();
        let own_process = || Subject::Process(current.process().clone());
        let own_thread = || Subject::Thread(current.task().clone());
        let clock = |of, kind| Ok(CpuClock { of, kind });
        match id {
            CLOCK_PROCESS_CPUTIME_ID => return clock(own_process(), Kind::Sched),
            CLOCK_THREAD_CPUTIME_ID => return clock(own_thread(), Kind::Sched),
            id if id >= 0 => return Err(Errno::EINVAL),
            _ => {}
        }
        let kind = match id & 3 {
            0 => Kind::Prof,
            1 => Kind::Virtual,
            2 => Kind::Sched,
            _ => return Err(Errno::EINVAL),
        };
        let pid: Pid = !(id >> 3);
        let own = pid == 0 || pid == current.thread().tid();
        let of = match (id & CPUCLOCK_PERTHREAD != 0, own) {
            (true, true) => Some(own_thread()),
            (true, false) => current.process().with_threads(|threads| {
                let named = |task: &&Arc<Task>| task.user().is_some_and(|it| it.tid() == pid);
                threads.iter().find(named).cloned().map(Subject::Thread)
            }),
            (false, true) => Some(own_process()),
            (false, false) => super::find(pid).map(Subject::Process),
        };
        clock(of.ok_or(Errno::EINVAL)?, kind)
    }

    pub fn now(&self) -> Duration {
        let sample = match (&self.of, self.kind) {
            (Subject::Process(process), Kind::Sched) => process.sample(Task::time),
            (Subject::Process(process), _) => process.sample(Task::time_charged),
            (Subject::Thread(task), _) => task.time(),
        };
        Duration::from_nanos(self.kind.of(sample))
    }

    pub fn resolution(&self) -> Duration {
        match self.kind {
            Kind::Sched => Duration::from_nanos(1),
            Kind::Prof | Kind::Virtual => TICK,
        }
    }

    /// What the clock read at the last tick or switch of its threads, when
    /// the process it is of had spent `process`.
    fn charged(&self, process: Sample) -> u64 {
        self.kind.of(match &self.of {
            Subject::Process(_) => process,
            Subject::Thread(task) => task.time_charged(),
        })
    }

    fn account(&self) -> Option<&Account> {
        match &self.of {
            Subject::Process(process) => Some(&process.account),
            Subject::Thread(task) => task.user().map(|thread| &thread.process().account),
        }
    }

    /// Has the ticks run `timer` out once the clock reads `due`.
    pub(super) fn watch(&self, due: u64, timer: Arc<PosixTimer>) {
        let Some(account) = self.account() else {
            return;
        };
        let clock = self.clone();
        let mut state = account.state.lock();
        state.watches.push(Watch { clock, due, timer });
        account.watched.store(true, Ordering::Relaxed);
    }

    pub(super) fn unwatch(&self, timer: &Arc<PosixTimer>) {
        let Some(account) = self.account() else {
            return;
        };
        let is = |watch: &Watch| Arc::ptr_eq(&watch.timer, timer);
        let watch = {
            let mut state = account.state.lock();
            let found = state.watches.iter().position(is);
            found.map(|at| state.watches.swap_remove(at))
        };
        drop(watch);
    }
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
        let mut run_out = Vec::new();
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
            let is_due = |watch: &mut Watch| watch.clock.charged(sample) >= watch.due;
            run_out.extend(state.watches.extract_if(.., is_due));
            left |= !state.watches.is_empty();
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
        for Watch { due, timer, .. } in run_out {
            timer.run_out(due);
        }
    }
}

impl Thread {
    /// The user and system time of the thread, which is the one of `task`.
    pub fn cpu_time(&self, task: &Task) -> Split {
        self.shown_time.lock().advance(task.time())
    }
}
