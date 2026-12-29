//! The time CPUs spend on tasks.
//!
//! A task's time is exact: the scheduler reads the clock at each switch and
//! gives what passed since the last one to the task it leaves. Whether a
//! task spent it in user mode or in the kernel is sampled, so that entering
//! the kernel costs nothing: a tick every [`TICK`] looks at which of the two
//! it interrupted. A CPU ticks only while it runs tasks.
//!
//! A task's time has the interrupts that came meanwhile in it. The time of a
//! CPU does not: it is that of its tasks, of nothing to do, and of interrupts,
//! each on its own.
//!
//! The time that the host of a virtual machine took from a CPU is no time of a
//! task, nor of its groups, nor of nothing to do, as in Linux. How long tasks
//! wait and stall goes by the clock, with that time in it.

use core::{
    ptr,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    time::Duration,
};

use ::sched::Rank;

use super::{
    stolen_time::{self, Moment},
    task::Starved,
    CpuSched, Switches, Task, STARVES,
};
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

    /// A sample that this may be said of: as much time, and as many ticks of
    /// each kind as fit in it.
    pub fn sample(self) -> Sample {
        let ticks = |nanos: u64| nanos / TICK.as_nanos() as u64;
        Sample {
            ran: self.total(),
            user_ticks: ticks(self.user),
            system_ticks: ticks(self.system),
        }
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

/// The count a task keeps, or a CPU for a group. One CPU writes it at a
/// time, under its scheduler's lock.
#[derive(Default)]
pub(super) struct Counter {
    ran: AtomicU64,
    /// The most that a reader saw of a time that was not charged yet.
    shown: AtomicU64,
    user_ticks: AtomicU64,
    system_ticks: AtomicU64,
}

impl Counter {
    pub(super) const fn new() -> Counter {
        Counter {
            ran: AtomicU64::new(0),
            shown: AtomicU64::new(0),
            user_ticks: AtomicU64::new(0),
            system_ticks: AtomicU64::new(0),
        }
    }

    pub(super) fn ran(&self, nanos: u64) {
        Self::bump(&self.ran, nanos);
    }

    pub(super) fn ticked(&self, user: bool) {
        let ticks = match user {
            true => &self.user_ticks,
            false => &self.system_ticks,
        };
        Self::bump(ticks, 1);
    }

    /// `ran`, or what this returned before if that was more. The caller holds
    /// the lock.
    fn show(&self, ran: u64) -> u64 {
        let ran = ran.max(self.shown.load(Ordering::Relaxed));
        self.shown.store(ran, Ordering::Relaxed);
        ran
    }

    fn bump(count: &AtomicU64, by: u64) {
        count.store(count.load(Ordering::Relaxed) + by, Ordering::Relaxed);
    }

    pub(super) fn sample(&self) -> Sample {
        Sample {
            ran: self.ran.load(Ordering::Relaxed),
            user_ticks: self.user_ticks.load(Ordering::Relaxed),
            system_ticks: self.system_ticks.load(Ordering::Relaxed),
        }
    }

    /// Starts from `sample`, for a task that has not run.
    fn start_from(&self, sample: Sample) {
        self.ran.store(sample.ran, Ordering::Relaxed);
        self.user_ticks.store(sample.user_ticks, Ordering::Relaxed);
        self.system_ticks
            .store(sample.system_ticks, Ordering::Relaxed);
    }
}

/// The time of the tasks of a process together, while it has somebody look at
/// that in every tick. Any CPU adds to it.
#[derive(Default)]
pub struct Sum {
    ran: AtomicU64,
    user_ticks: AtomicU64,
    system_ticks: AtomicU64,
}

impl Sum {
    pub fn of(sample: Sample) -> Sum {
        Sum {
            ran: AtomicU64::new(sample.ran),
            user_ticks: AtomicU64::new(sample.user_ticks),
            system_ticks: AtomicU64::new(sample.system_ticks),
        }
    }

    pub fn sample(&self) -> Sample {
        Sample {
            ran: self.ran.load(Ordering::Relaxed),
            user_ticks: self.user_ticks.load(Ordering::Relaxed),
            system_ticks: self.system_ticks.load(Ordering::Relaxed),
        }
    }

    /// The counts, each with that of `sample`.
    fn with(&self, sample: Sample) -> [(&AtomicU64, u64); 3] {
        [
            (&self.ran, sample.ran),
            (&self.user_ticks, sample.user_ticks),
            (&self.system_ticks, sample.system_ticks),
        ]
    }
}

/// The part of a task's time that is in the [`Sum`] of its process.
#[derive(Default)]
pub(super) struct Shared {
    /// Whether the task adds to it whenever it is charged.
    follows: AtomicBool,
    passed: Sum,
}

fn micros(nanos: u64) -> u32 {
    (nanos / 1000) as u32
}

/// The waits of a task in run queues, as Linux's `sched_info` counts them
/// for `/proc/<pid>/schedstat`: when the task joined a queue, how long it
/// waited in all, and how many times it came to run after a wait. Written
/// under the lock of the CPU whose queue has the task; read without one.
pub(super) struct Queued {
    /// When the task joined a queue, or zero while it does not wait.
    since: AtomicU64,
    /// The microseconds that were stolen by then from the CPU whose queue has
    /// it, less full turns of the counter.
    stolen: AtomicU32,
    delay: AtomicU64,
    runs: AtomicU64,
}

impl Queued {
    pub(super) const fn new() -> Queued {
        Queued {
            since: AtomicU64::new(0),
            stolen: AtomicU32::new(0),
            delay: AtomicU64::new(0),
            runs: AtomicU64::new(0),
        }
    }

    /// The task waits from `moment` on, unless it waits already: a move to
    /// another CPU's queue does not start its wait again.
    pub(super) fn wait(&self, moment: Moment) {
        if self.since.load(Ordering::Relaxed) == 0 {
            let now = moment.now.as_nanos();
            self.since.store(now.max(1), Ordering::Relaxed);
            self.stolen.store(micros(moment.stolen), Ordering::Relaxed);
        }
    }

    /// The task belongs to the CPU `to` and no longer to `from`, and goes on
    /// waiting there if it waits.
    pub(super) fn moves(&self, from: usize, to: usize) {
        if self.since.load(Ordering::Relaxed) != 0 && stolen_time::is_told() {
            let of = |cpu| micros(stolen_time::total(cpu));
            let stolen = self.stolen.load(Ordering::Relaxed);
            let stolen = of(to).wrapping_sub(of(from).wrapping_sub(stolen));
            self.stolen.store(stolen, Ordering::Relaxed);
        }
    }

    /// Whether the wait that ends at `moment`, of `waited` nanoseconds, was a
    /// long one also without what was stolen meanwhile.
    fn starved(&self, waited: u64, moment: Moment) -> bool {
        let least = STARVES.as_nanos() as u64;
        if waited < least {
            return false;
        }
        let before = self.stolen.load(Ordering::Relaxed);
        let stolen = micros(moment.stolen).wrapping_sub(before);
        waited.saturating_sub(u64::from(stolen) * 1000) >= least
    }

    /// The task comes to run at `now`, and how long it waited if it did.
    fn ends(&self, now: Instant) -> Option<u64> {
        let since = self.since.load(Ordering::Relaxed);
        if since == 0 {
            return None;
        }
        self.since.store(0, Ordering::Relaxed);
        let waited = now.as_nanos().saturating_sub(since);
        Counter::bump(&self.delay, waited);
        Counter::bump(&self.runs, 1);
        Some(waited)
    }

    /// Nanoseconds waited and the runs that ended a wait.
    pub(super) fn sample(&self) -> (u64, u64) {
        (
            self.delay.load(Ordering::Relaxed),
            self.runs.load(Ordering::Relaxed),
        )
    }
}

/// What `/proc/schedstat` says of a CPU: nanoseconds it ran tasks, and the
/// waits that ended on it, in nanoseconds and in number.
#[derive(Clone, Copy, Debug, Default)]
pub struct QueueTimes {
    pub ran: u64,
    pub waited: u64,
    pub runs: u64,
}

/// What a CPU did since it came up, in nanoseconds.
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuTimes {
    pub user: u64,
    pub system: u64,
    /// Without a task to run, and none that waits for a disk.
    pub idle: u64,
    /// Without a task to run while one waits for a disk that went to sleep
    /// on this CPU.
    pub iowait: u64,
    pub irq: u64,
    /// The deferred work of interrupts, in them and in the threads that go on
    /// with it.
    pub softirq: u64,
    /// Time with tasks since the last tick, which comes to be the user's
    /// or the system's with the next.
    unsampled: u64,
    /// What interrupts took of the time of tasks.
    interrupted: u64,
    /// What the host took of the time of tasks.
    stolen: u64,
}

impl CpuTimes {
    /// What the CPU did other than wait, interrupts included.
    pub fn busy(self) -> Split {
        Split {
            user: self.user,
            system: self.system + self.unsampled + self.irq + self.softirq,
        }
    }

    /// What the CPU ran tasks, by the clock: with the interrupts that came
    /// meanwhile and what the host took.
    fn ran(self) -> u64 {
        self.busy().total() + self.interrupted + self.stolen
    }

    pub(super) const ZERO: CpuTimes = CpuTimes {
        user: 0,
        system: 0,
        idle: 0,
        iowait: 0,
        irq: 0,
        softirq: 0,
        unsampled: 0,
        interrupted: 0,
        stolen: 0,
    };
}

impl CpuSched {
    /// Now, on this CPU.
    #[inline(always)]
    pub(super) fn moment(&self) -> Moment {
        stolen_time::moment(self.id)
    }

    /// Gives the time until `moment` to `current`, which this CPU runs, but
    /// for what the host took. From another CPU it does nothing while the host
    /// has this one off its own: only once it is back it says since when.
    #[inline]
    pub(super) fn charge(&mut self, current: &Task, moment: Moment) {
        let stolen = match stolen_time::is_told() {
            true => match self.take_stolen(current, moment) {
                Some(stolen) => stolen,
                None => return,
            },
            false => 0,
        };
        let spent = self.since_switch(moment.now) - stolen;
        // Another CPU may have charged it later than an interrupt began.
        self.switched_at = self.switched_at.max(moment.now);
        let interrupted = self.interrupted(spent);
        let left = spent - interrupted;
        if self.is_idle(current) {
            match self.disk_waits {
                0 => self.times.idle += left,
                _ => self.times.iowait += left,
            }
        } else {
            self.times.unsampled += left;
            self.times.interrupted += interrupted;
            self.times.stolen += stolen;
            current.time.ran(spent);
            if current.is_followed() {
                current.count_for_process();
            }
            self.charge_groups(current, spent);
        }
    }

    /// What the host took of the time until `moment` that `current` is about
    /// to be charged for; `None` if that is not known yet.
    fn take_stolen(&mut self, current: &Task, moment: Moment) -> Option<u64> {
        let spent = self.since_switch(moment.now);
        if self.id == percpu::this().id {
            return Some(self.stolen.charge(moment.stolen, spent));
        }
        // A CPU that halted is off as well, and has nothing to say.
        if !self.is_idle(current) && stolen_time::is_off(self.id) {
            return None;
        }
        Some(self.stolen.charge_from_outside(moment.stolen, spent))
    }

    /// How many of the last `spent` nanoseconds went to interrupts. One that
    /// is not over, or took longer, counts the next time.
    fn interrupted(&mut self, spent: u64) -> u64 {
        let served = percpu::get(self.id).map_or(0, |cpu| cpu.served.total());
        let interrupted = served.saturating_sub(self.served).min(spent);
        self.served += interrupted;
        interrupted
    }

    /// A task that waits for a disk goes to sleep on this CPU.
    pub(super) fn wait_for_disk(&mut self) {
        self.disk_waits += 1;
    }

    /// Such a task wakes up, while this CPU runs `current`.
    pub(super) fn disk_answered(&mut self, current: &Task) {
        if self.is_idle(current) {
            self.charge(current, self.moment());
        }
        self.disk_waits -= 1;
    }

    /// `next` comes to run on this CPU at `moment`, ending its wait.
    pub(super) fn arrive(&mut self, next: &Task, moment: Moment) {
        let Some(waited) = next.queued.ends(moment.now) else {
            return;
        };
        self.waited += waited;
        self.arrivals += 1;
        if next.queued.starved(waited, moment) && next.rank() == Rank::ORDINARY {
            let counts = next.counts_as_busy();
            next.starved.store(Starved::NOW, Ordering::Relaxed);
            if !counts {
                self.turn_busy(next);
            }
        }
    }

    /// The tick, if it is due: `user` says whether it came in user mode.
    /// Reports whether it hit a task.
    pub(super) fn tick(&mut self, current: &Task, moment: Moment, user: bool) -> bool {
        if self.tick.is_none_or(|tick| tick > moment.now) {
            return false;
        }
        self.charge(current, moment);
        let unsampled = core::mem::take(&mut self.times.unsampled);
        match user {
            true => self.times.user += unsampled,
            false if current.deferred.load(Ordering::Relaxed) => self.times.softirq += unsampled,
            false => self.times.system += unsampled,
        }
        if self.is_idle(current) {
            self.tick = None;
            return false;
        }
        current.time.ticked(user);
        self.tick_group(current, user);
        if current.rank() == Rank::ORDINARY && !current.busy.load(Ordering::Relaxed) {
            let counts = current.counts_as_busy();
            current.busy.store(true, Ordering::Relaxed);
            if !counts {
                self.turn_busy(current);
            }
        }
        self.ticks = self.ticks.wrapping_add(1);
        self.tick = Some(moment.now + TICK);
        true
    }
}

/// What `cpu` did until now.
pub fn cpu_times(cpu: &PerCpu) -> CpuTimes {
    let mut sched = cpu.sched.lock();
    // SAFETY: the current task stays the CPU's until it switches, for which
    // it needs the lock of this.
    let current = unsafe { cpu.current.load(Ordering::Relaxed).as_ref() };
    if let Some(idle) = current.filter(|task| sched.is_idle(*task)) {
        let moment = sched.moment();
        sched.charge(idle, moment);
    }
    let mut times = sched.times;
    let served = cpu.served.times();
    times.irq += served.handlers;
    times.softirq += served.deferred;
    times
}

/// The nanoseconds that the host of a virtual machine took from `cpu`.
pub fn stolen(cpu: &PerCpu) -> u64 {
    stolen_time::total(cpu.id)
}

/// What `cpu` ran and how long tasks waited for it, until now.
pub fn queue_times(cpu: &PerCpu) -> QueueTimes {
    let sched = cpu.sched.lock();
    let mut ran = sched.times.ran();
    if !sched.is_idle(cpu.current.load(Ordering::Relaxed)) {
        ran += sched.since_switch(time::now());
    }
    QueueTimes {
        ran,
        waited: sched.waited,
        runs: sched.arrivals,
    }
}

/// How many times `cpu` switched from one task to another.
pub fn context_switches(cpu: &PerCpu) -> u64 {
    cpu.sched.lock().switches
}

impl CpuSched {
    /// How long before `now` this CPU last charged or switched tasks.
    fn since_switch(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.switched_at).as_nanos() as u64
    }

    /// What the running task is to be charged for until now.
    fn uncharged(&self) -> u64 {
        let moment = self.moment();
        let spent = self.since_switch(moment.now);
        match stolen_time::is_told() {
            true if self.id != percpu::this().id && stolen_time::is_off(self.id) => 0,
            true => spent - self.stolen.of(moment.stolen, spent),
            false => spent,
        }
    }
}

impl Task {
    /// Has the time of the task, a kernel thread that goes on with the
    /// deferred work of interrupts, count as that of such work.
    pub fn count_as_deferred(&self) {
        self.deferred.store(true, Ordering::Relaxed);
    }

    /// Has the task, which has not run, count on from what it spent under the
    /// last kernel.
    pub fn count_on_from(&self, spent: Sample, switches: Switches) {
        self.time.start_from(spent);
        self.start_switches_from(switches);
    }

    /// What the task spent until now. It does not go back when the host tells
    /// late what it took. Reading it charges nobody: the reader may hold locks
    /// that a charge takes for the timers of the process.
    pub fn time(&self) -> Sample {
        loop {
            let cpu = percpu::get(self.cpu()).expect("task belongs to a CPU that is not up");
            let sched = cpu.sched.lock();
            if self.cpu() != cpu.id {
                continue;
            }
            let mut sample = self.time.sample();
            if ptr::eq(cpu.current.load(Ordering::Relaxed), self) {
                sample.ran += sched.uncharged();
            }
            if stolen_time::is_told() {
                sample.ran = self.time.show(sample.ran);
            }
            return sample;
        }
    }

    /// What the task had spent when it was last charged, which is a tick
    /// ago or less. Takes no lock.
    pub fn time_charged(&self) -> Sample {
        self.time.sample()
    }

    /// Whether the time of the task is part of the sum its process keeps.
    pub fn is_followed(&self) -> bool {
        self.shared.follows.load(Ordering::Relaxed)
    }

    /// Has the task add its time to that sum from here on.
    pub fn follow(&self) {
        self.shared.follows.store(true, Ordering::Relaxed);
    }

    #[cold]
    fn count_for_process(&self) {
        if let Some(thread) = self.user() {
            thread.process().count_time(self);
        }
    }

    /// Adds to `sum` what the task was charged since it last did. The parts
    /// add up to the time of the task, whoever else does so at once.
    pub fn add_time(&self, sum: &Sum) {
        let counts = self.shared.passed.with(self.time_charged());
        for ((passed, now), (sum, _)) in counts.into_iter().zip(sum.with(Sample::default())) {
            let before = passed.fetch_max(now, Ordering::Relaxed);
            sum.fetch_add(now.saturating_sub(before), Ordering::Relaxed);
        }
    }

    /// Adds to `sum` what is left of the `time` the task counts with in the
    /// end. It adds nothing after that.
    pub fn add_last_time(&self, sum: &Sum, time: Sample) {
        let counts = self.shared.passed.with(time);
        for ((passed, now), (sum, _)) in counts.into_iter().zip(sum.with(Sample::default())) {
            let before = passed.swap(u64::MAX, Ordering::Relaxed);
            sum.fetch_add(now.saturating_sub(before), Ordering::Relaxed);
        }
    }

    /// Nanoseconds the task waited in run queues, and how many times it
    /// came to run after a wait.
    pub fn queue_waits(&self) -> (u64, u64) {
        self.queued.sample()
    }
}
