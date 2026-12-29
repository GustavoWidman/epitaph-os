//! The CPU time of processes and threads, and what comes of it: the clocks
//! that show it, the interval timers `ITIMER_VIRTUAL` and `ITIMER_PROF`, the
//! timers of `timer_create` and the sleeps of `clock_nanosleep` on those
//! clocks, and `RLIMIT_CPU`.
//!
//! A process's time is that of its threads, added up when somebody asks, and
//! what the threads that ended left behind. The timers are looked at by the
//! tick of a CPU that runs one of its threads. While there are any, the
//! threads also add their time to a sum as they spend it, so that a tick only
//! compares that with when the first timer is due, however many threads and
//! timers there are.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    ops::RangeInclusive,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use abi::{Errno, Rlimit, Signal};
use handover::parts::{self, TimeKind, Worker};

use super::{
    alarm::Setting,
    current,
    limits::{RLIMIT_CPU, RLIM_INFINITY},
    signal::{self, Restart, SI_KERNEL},
    timers::PosixTimer,
    usage::{self, Events, Usage},
    Pid, Process, Thread,
};
use crate::{
    sched::{Sample, Split, Sum, Task, WaitQueue, TICK},
    sync::IrqSpinLock,
    time::nanos,
};

/// What a process keeps of its CPU time, and of what else it used. Its lock comes after that of the
/// process's threads and before that of its limits.
pub struct Account {
    state: IrqSpinLock<State>,
    /// Whether the tick has a timer or a limit to look at. It changes under
    /// the lock, and comes to be set under that of the threads as well.
    watched: AtomicBool,
    /// The time of the threads there are and were, as far as they were
    /// charged with it, while `watched` is set.
    sum: Sum,
    /// When the first timer on each clock of the process is due.
    next: Next,
}

/// What each [`Kind`] of a clock reads when the first timer on it is due.
pub(super) struct Next([AtomicU64; Kind::ALL.len()]);

impl Next {
    pub(super) const fn never() -> Next {
        Next([const { AtomicU64::new(u64::MAX) }; Kind::ALL.len()])
    }

    fn set(&self, kind: Kind, due: u64) {
        self.0[kind as usize].store(due, Ordering::Relaxed);
    }

    /// Whether a timer is due once `sample` was spent.
    fn is_due(&self, sample: Sample) -> bool {
        let is = |kind: Kind| kind.of(sample) >= self.0[kind as usize].load(Ordering::Relaxed);
        Kind::ALL.into_iter().any(is)
    }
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
    watches: BTreeMap<Place, Watch>,
}

/// Somebody who waits for a [`CpuClock`] of the process to read what its
/// [`Place`] says.
struct Watch {
    /// Which keeps the thread it may be of.
    _clock: CpuClock,
    waiter: Waiter,
}

#[derive(Clone)]
pub(super) enum Waiter {
    Timer(Arc<PosixTimer>),
    /// A thread in `clock_nanosleep`.
    Sleeper(Arc<Sleeper>),
}

pub(super) struct Sleeper {
    is_over: AtomicBool,
    queue: WaitQueue,
}

impl Waiter {
    fn address(&self) -> usize {
        match self {
            Waiter::Timer(timer) => address(&**timer),
            Waiter::Sleeper(sleeper) => address(&**sleeper),
        }
    }

    /// The clock reads `due`, which the waiter waited for.
    fn run_out(&self, due: u64) {
        match self {
            Waiter::Timer(timer) => timer.run_out(due),
            Waiter::Sleeper(sleeper) => {
                sleeper.is_over.store(true, Ordering::Release);
                sleeper.queue.wake_all();
            }
        }
    }
}

/// Where a [`Watch`] is: behind those of the same clock that are due before.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    /// The address of the task of a thread's clock, or 0 for the process's.
    task: usize,
    kind: Kind,
    due: u64,
    /// The address of the waiter.
    waiter: usize,
}

impl Place {
    /// Those of the clock of `kind` of `task` that are due up to `due`.
    fn up_to(task: usize, kind: Kind, due: u64) -> RangeInclusive<Place> {
        let place = |due, waiter| Place {
            task,
            kind,
            due,
            waiter,
        };
        place(0, 0)..=place(due, usize::MAX)
    }
}

/// How many timers of `timer_create` and sleeps one tick runs out at most. The
/// next goes on with the others.
const MOST_AT_ONCE: usize = 32;

impl State {
    /// When the first timer on the clock of `kind` of `task` is due.
    fn first(&self, task: usize, kind: Kind) -> u64 {
        let mut watches = self.watches.range(Place::up_to(task, kind, u64::MAX));
        watches.next().map_or(u64::MAX, |(place, _)| place.due)
    }

    /// Tells the ticks of the thread of `task` when to look.
    fn set_next_of(&self, task: &Task, thread: &Thread) {
        for kind in Kind::ALL {
            thread.cpu_next.set(kind, self.first(address(task), kind));
        }
    }

    /// Takes out who waits for what the clocks of `task` read once it has spent
    /// `sample`.
    fn run_out(&mut self, task: usize, sample: Sample, out: &mut Vec<(u64, Waiter)>) {
        for kind in Kind::ALL {
            let due = Place::up_to(task, kind, kind.of(sample));
            while out.len() < MOST_AT_ONCE {
                let Some((&place, _)) = self.watches.range(due.clone()).next() else {
                    break;
                };
                let watch = self.watches.remove(&place).expect("it was found");
                out.push((place.due, watch.waiter));
            }
        }
    }
}

fn address<T>(of: &T) -> usize {
    core::ptr::from_ref(of) as usize
}

const SECOND: u64 = 1_000_000_000;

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
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Prof,
    Virtual,
    Sched,
}

impl Kind {
    const ALL: [Kind; 3] = [Kind::Prof, Kind::Virtual, Kind::Sched];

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
        let own = pid == 0 || pid == current.thread().shown_tid();
        let of = match (id & CPUCLOCK_PERTHREAD != 0, own) {
            (true, true) => Some(own_thread()),
            (true, false) => super::sibling(pid).map(Subject::Thread),
            (false, true) => Some(own_process()),
            (false, false) => super::find_here(pid).map(Subject::Process),
        };
        clock(of.ok_or(Errno::EINVAL)?, kind)
    }

    /// That of all that `process` runs.
    #[cfg(feature = "ktest")]
    pub fn of_process(process: Arc<Process>) -> Self {
        Self {
            of: Subject::Process(process),
            kind: Kind::Sched,
        }
    }

    /// That in the record, or none if what it is of is gone.
    pub(super) fn recorded(&self) -> Option<parts::CpuTime> {
        let Self { of, kind } = self;
        let of = match of {
            Subject::Process(process) => {
                (!process.reaped()).then(|| Worker::Process(process.pid()))?
            }
            Subject::Thread(task) => {
                let thread = task.user()?;
                let there = thread.process().thread(thread.tid())?;
                Arc::ptr_eq(&there, task).then(|| Worker::Thread(thread.tid()))?
            }
        };
        let kind = match kind {
            Kind::Prof => TimeKind::Ticks,
            Kind::Virtual => TimeKind::UserTicks,
            Kind::Sched => TimeKind::All,
        };
        Some(parts::CpuTime { of, kind })
    }

    /// The opposite of [`CpuClock::recorded`], among the processes and threads
    /// that these find.
    pub(super) fn arrived(
        left: &parts::CpuTime,
        process: impl FnOnce(Pid) -> Option<Arc<Process>>,
        thread: impl FnOnce(Pid) -> Option<Arc<Task>>,
    ) -> Option<Self> {
        let parts::CpuTime { of, kind } = left;
        Some(Self {
            of: match *of {
                Worker::Process(pid) => Subject::Process(process(pid)?),
                Worker::Thread(tid) => Subject::Thread(thread(tid)?),
            },
            kind: match kind {
                TimeKind::Ticks => Kind::Prof,
                TimeKind::UserTicks => Kind::Virtual,
                TimeKind::All => Kind::Sched,
            },
        })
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

    /// The process with whose timers those on the clock are, and the task it
    /// is of if it is a thread's.
    fn owner(&self) -> Option<(&Arc<Process>, Option<&Task>)> {
        match &self.of {
            Subject::Process(process) => Some((process, None)),
            Subject::Thread(task) => task.user().map(|user| (user.process(), Some(&**task))),
        }
    }

    /// Whether it is that of the calling thread.
    pub fn is_own(&self) -> bool {
        matches!(&self.of, Subject::Thread(task) if Arc::ptr_eq(task, current().task()))
    }

    /// Has the calling thread sleep until the clock reads `due`, or a signal
    /// comes. The ticks of the threads whose time it is end the sleep.
    pub fn sleep_until(&self, due: Duration, restart: Restart) -> Result<(), Errno> {
        let sleeper = Arc::new(Sleeper {
            is_over: AtomicBool::new(false),
            queue: WaitQueue::new(),
        });
        let waiter = Waiter::Sleeper(sleeper.clone());
        let is_over = || sleeper.is_over.load(Ordering::Acquire).then_some(());
        self.watch(nanos(due), waiter.clone());
        // Only once somebody watches: nothing may run any more that would find
        // the time over later.
        let slept = match self.now() >= due {
            true => Ok(None),
            false => signal::wait(&sleeper.queue, None, restart, is_over),
        };
        self.unwatch(nanos(due), &waiter);
        slept.map(|_| ())
    }

    fn place(&self, task: Option<&Task>, due: u64, waiter: &Waiter) -> Place {
        Place {
            task: task.map_or(0, address),
            kind: self.kind,
            due,
            waiter: waiter.address(),
        }
    }

    /// Has the ticks tell `waiter` once the clock reads `due`.
    pub(super) fn watch(&self, due: u64, waiter: Waiter) {
        let Some((process, task)) = self.owner() else {
            return;
        };
        let place = self.place(task, due, &waiter);
        let watch = Watch {
            _clock: self.clone(),
            waiter,
        };
        process.change_watches(task, |state| state.watches.insert(place, watch));
    }

    /// Takes back [`CpuClock::watch`].
    pub(super) fn unwatch(&self, due: u64, waiter: &Waiter) {
        let Some((process, task)) = self.owner() else {
            return;
        };
        let place = self.place(task, due, waiter);
        process.change_watches(task, |state| state.watches.remove(&place));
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

    fn kind(self) -> Kind {
        match self {
            CpuTimer::Virtual => Kind::Virtual,
            CpuTimer::Prof => Kind::Sched,
        }
    }

    /// What the timer counts of `time`.
    fn used(self, time: Split) -> u64 {
        match self {
            CpuTimer::Virtual => time.user,
            CpuTimer::Prof => time.total(),
        }
    }

    /// The nanoseconds `sample` has on the timer's clock.
    fn clock(self, sample: Sample) -> u64 {
        self.kind().of(sample)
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
            sum: Sum::default(),
            next: Next::never(),
        }
    }

    /// That of a process whose limit is `limit`, and what it used under the
    /// last kernel: `ended` are its threads that ended, and `own` is the one
    /// that goes on.
    pub(super) fn arrived(limit: Rlimit, ended: &Usage, own: &Usage, children: Usage) -> Account {
        let mut shown = ended.time;
        shown.add(own.time);
        let state = State {
            ended: ended.time.sample(),
            shown,
            ended_events: ended.events,
            most_resident: ended.most_resident,
            children,
            timers: Default::default(),
            watches: BTreeMap::new(),
        };
        Account {
            sum: Sum::of(state.ended),
            state: IrqSpinLock::new(state),
            ..Account::new(limit)
        }
    }

    /// Whether `state` or `limit`, that of the process's CPU time, has
    /// something for the tick to look at.
    fn has_watches(state: &State, limit: u64) -> bool {
        let timers = state.timers.iter().any(|timer| timer.due.is_some());
        timers || !state.watches.is_empty() || limit != RLIM_INFINITY
    }

    /// Tells the ticks when the first timer of the process is due.
    fn set_next(&self, state: &State) {
        for kind in Kind::ALL {
            let on_it = CpuTimer::ALL
                .into_iter()
                .filter(|timer| timer.kind() == kind);
            let timers = on_it.filter_map(|timer| state.timers[timer as usize].due);
            let first = timers.fold(state.first(0, kind), u64::min);
            self.next.set(kind, first);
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

    /// The user and system time of the threads that ended.
    pub(super) fn ended_time(&self) -> Split {
        Split::default().advance(self.account.state.lock().ended)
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
        let time = task.time();
        let mut state = self.account.state.lock();
        state.ended.add(time);
        task.add_last_time(&self.account.sum, time);
        state.ended_events.add(usage::events_of(task));
    }

    pub fn cpu_timer(&self, timer: CpuTimer) -> Setting {
        let now = timer.clock(self.sample(Task::time));
        self.account.state.lock().timers[timer as usize].setting(now)
    }

    /// `ITIMER_VIRTUAL` and `ITIMER_PROF` in the form that the next kernel
    /// reads. They run out at a time that the process will have used, in user
    /// mode or in all, counted from what [`Process::cpu_time`] shows.
    pub(super) fn recorded_cpu_timers(&self) -> [handover::parts::Timer; 2] {
        let used = self.cpu_time();
        CpuTimer::ALL.map(|timer| {
            let Setting { value, interval } = self.cpu_timer(timer);
            let next = match value {
                Duration::ZERO => 0,
                left => timer.used(used) + left.as_nanos() as u64,
            };
            let interval = interval.as_nanos() as u64;
            handover::parts::Timer { next, interval }
        })
    }

    /// The opposite of [`Process::recorded_cpu_timers`], for a process that
    /// has none and whose threads are those that it has.
    pub(super) fn go_on_with_recorded_cpu_timers(&self, left: &[handover::parts::Timer; 2]) {
        let used = self.cpu_time();
        let sample = self.sample(Task::time);
        let timers = CpuTimer::ALL.map(|timer| {
            let handover::parts::Timer { next, interval } = left[timer as usize];
            let left = next.saturating_sub(timer.used(used));
            let due = timer.clock(sample).saturating_add(left);
            Timer {
                interval,
                due: (next != 0).then_some(due),
            }
        });
        self.change_watches(None, |state| state.timers = timers);
    }

    /// Sets a timer, or takes it back for a zero value, and returns the old
    /// setting.
    pub fn set_cpu_timer(&self, timer: CpuTimer, new: Setting) -> Setting {
        let now = timer.clock(self.sample(Task::time));
        let value = new.value.as_nanos() as u64;
        // The tick that is under way counts whole on the clock of user
        // time.
        let slack = match timer {
            CpuTimer::Virtual => TICK.as_nanos() as u64,
            CpuTimer::Prof => 0,
        };
        self.change_watches(None, |state| {
            let slot = &mut state.timers[timer as usize];
            let old = slot.setting(now);
            *slot = Timer {
                interval: new.interval.as_nanos() as u64,
                due: (value != 0).then(|| now.saturating_add(value).saturating_add(slack)),
            };
            old
        })
    }

    /// Has the tick look at `RLIMIT_CPU`, which changed.
    pub(super) fn watch_cpu_limit(&self) {
        self.change_watches(None, |_| ());
    }

    /// Runs `change` on the timers, those on the clocks of `task` if it names
    /// one, and has the ticks go by what that leaves.
    fn change_watches<R>(&self, task: Option<&Task>, change: impl FnOnce(&mut State) -> R) -> R {
        let account = &self.account;
        let (result, begins) = {
            let mut state = account.state.lock();
            let result = change(&mut state);
            account.set_next(&state);
            if let Some((task, thread)) = task.and_then(|task| Some((task, task.user()?))) {
                state.set_next_of(task, thread);
            }
            let has_watches = Account::has_watches(&state, self.soft_limit(RLIMIT_CPU));
            if !has_watches {
                account.watched.store(false, Ordering::Relaxed);
            }
            let begins = has_watches && !account.watched.load(Ordering::Relaxed);
            (result, begins)
        };
        if begins {
            self.begin_watch();
        }
        result
    }

    /// Has the threads add their time to the sum, which then is that of all
    /// of them, and the ticks look at it.
    fn begin_watch(&self) {
        self.with_threads(|threads| {
            let account = &self.account;
            let state = account.state.lock();
            if Account::has_watches(&state, self.soft_limit(RLIMIT_CPU)) {
                account.watched.store(true, Ordering::Relaxed);
                for task in threads {
                    task.follow();
                    task.add_time(&account.sum);
                }
            }
        });
    }

    /// `task` becomes one of the threads, under their lock.
    pub(super) fn follow_time(&self, task: &Task) {
        if self.account.watched.load(Ordering::Relaxed) {
            task.follow();
        }
    }

    /// Adds what `task`, a thread of the process, was charged to the sum, if
    /// anybody looks at that.
    pub(crate) fn count_time(&self, task: &Task) {
        if self.account.watched.load(Ordering::Relaxed) {
            task.add_time(&self.account.sum);
        }
    }

    /// The tick of a CPU that runs `thread` of the process, the one of
    /// `task`: sends the signals of the timers that are due and of
    /// `RLIMIT_CPU`.
    pub(crate) fn check_cpu_timers(self: &Arc<Self>, task: &Task, thread: &Thread) {
        let account = &self.account;
        if !account.watched.load(Ordering::Relaxed) {
            return;
        }
        if task.is_followed() {
            task.add_time(&account.sum);
        }
        let sample = account.sum.sample();
        let is_due = account.next.is_due(sample)
            || thread.cpu_next.is_due(task.time_charged())
            || sample.ran / SECOND >= self.soft_limit(RLIMIT_CPU);
        if is_due {
            self.run_cpu_timers(sample, task, thread);
        }
    }

    /// Runs out what is due once the process has spent `sample`, unless
    /// another CPU has the timers. The next tick finds what is left.
    #[cold]
    fn run_cpu_timers(self: &Arc<Self>, sample: Sample, task: &Task, thread: &Thread) {
        let mut due = [None; 3];
        let mut run_out = Vec::new();
        {
            let Some(mut state) = self.account.state.try_lock() else {
                return;
            };
            for (timer, due) in CpuTimer::ALL.into_iter().zip(&mut due) {
                if state.timers[timer as usize].expire(timer.clock(sample)) {
                    *due = Some(timer.signal());
                }
            }
            state.run_out(0, sample, &mut run_out);
            state.run_out(address(task), task.time_charged(), &mut run_out);
            state.set_next_of(task, thread);
            self.account.set_next(&state);
            let seconds = sample.ran / SECOND;
            due[2] = self.rlimits.change(RLIMIT_CPU, |limit| {
                if seconds >= limit.rlim_max {
                    return Some(Signal::SIGKILL);
                }
                // The next one comes a second later.
                let is_over = seconds >= limit.rlim_cur;
                limit.rlim_cur += u64::from(is_over);
                is_over.then_some(Signal::SIGXCPU)
            });
            if !Account::has_watches(&state, self.soft_limit(RLIMIT_CPU)) {
                self.account.watched.store(false, Ordering::Relaxed);
            }
        }
        for signal in due.into_iter().flatten() {
            let _ = signal::send_process(self, signal::info(signal, SI_KERNEL));
        }
        for (due, waiter) in run_out {
            waiter.run_out(due);
        }
    }
}

impl Thread {
    /// The user and system time of the thread, which is the one of `task`.
    pub fn cpu_time(&self, task: &Task) -> Split {
        self.shown_time.lock().advance(task.time())
    }
}
