use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use core::{
    hint::{black_box, spin_loop},
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use ::sched::{Policy, Scheduling};
use cgroup::cpu::{Limit, Settings};
use spin::Once;

use super::{
    check,
    smp::{comes_within, only},
    Test, TestResult,
};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    device, irq,
    mm::{self, PAGE_SIZE},
    percpu::{self, CpuSet},
    sched::{
        self, pressure, quiet,
        stolen_time::plant,
        timer::{self, Expiry, TimerKey},
        Group, Place, Sample, Split, Task, WaitQueue, KICKS,
    },
    sync::IrqSpinLock,
    time::{self, skip, Instant},
};

const PING_PONG_ROUNDS: u64 = 1000;
const YIELDERS: usize = 4;
const YIELD_ROUNDS: usize = 50;
const SLEEP: Duration = Duration::from_millis(50);
const SLEEP_LIMIT: Duration = Duration::from_millis(200);
const SHORT_LIVED: usize = 200;
/// Room for page tables and slab pages that new threads leave behind.
const LEAK_SLACK_PAGES: u64 = 64;

/// Collects the results of threads and wakes the thread joining them.
pub(crate) struct Join {
    results: IrqSpinLock<Vec<TestResult>>,
    finished: WaitQueue,
}

impl Join {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            results: IrqSpinLock::new(Vec::new()),
            finished: WaitQueue::new(),
        })
    }

    pub(super) fn spawn(
        self: &Arc<Self>,
        body: impl FnOnce() -> TestResult + Send + 'static,
    ) -> TestResult {
        self.spawn_on(CpuSet::ALL, body).map(drop)
    }

    /// Starts a thread that runs only on `cpus`.
    pub(crate) fn spawn_on(
        self: &Arc<Self>,
        cpus: CpuSet,
        body: impl FnOnce() -> TestResult + Send + 'static,
    ) -> Result<Arc<Task>, &'static str> {
        let join = self.clone();
        sched::spawn_on("ktest", cpus, move || {
            let result = body();
            join.end(result);
        })
        .map_err(|_| "cannot spawn a thread")
    }

    pub(super) fn end(&self, result: TestResult) {
        self.results.lock().push(result);
        self.finished.wake_all();
    }

    pub(crate) fn wait(&self, threads: usize) -> TestResult {
        self.finished.wait_until(|| {
            let results = self.results.lock();
            (results.len() == threads).then(|| results.iter().copied().collect::<TestResult>())
        })
    }
}

/// If no CPU is idle, a new thread goes to the one with the fewest others, and
/// so does one that may not run where it was. It stays with the thread that
/// starts it if no other CPU has less to do. A CPU whose thread gives way comes
/// first, for one new thread, and one with a real-time thread last.
fn starts_at_the_emptiest() -> TestResult {
    const LIMIT: Duration = Duration::from_secs(10);
    const GIVING_WAY: usize = 8;
    let me = percpu::this().id;
    let others: Vec<usize> = percpu::online().iter().filter(|&cpu| cpu != me).collect();
    let &[full, empty, ..] = &others[..] else {
        return Ok(());
    };
    sched::set_affinity(&sched::current(), only(me));
    let (join, over) = (Join::new(), Arc::new(AtomicBool::new(false)));
    let both = CpuSet(1 << full | 1 << empty);
    let threads = AtomicUsize::new(0);
    let start = |cpus: CpuSet, body: fn() -> TestResult| {
        threads.fetch_add(1, Ordering::Relaxed);
        join.spawn_on(cpus, body)
    };
    let go = Arc::new((AtomicBool::new(false), WaitQueue::new()));
    let test = || -> TestResult {
        // Neither CPU lets go of its thread, so all that come wait there, but
        // while `yields` says so.
        let yields = Arc::new(AtomicBool::new(false));
        let turns = Arc::new(AtomicUsize::new(0));
        let has_turns = || {
            let end = turns.load(Ordering::Acquire) + 2;
            comes_within(LIMIT, || turns.load(Ordering::Acquire) >= end)
        };
        let waiting = |cpu: usize| {
            let cpu = percpu::get(cpu).expect("the CPU is up");
            cpu.waiting.load(Ordering::Relaxed)
        };
        let mut spinners = Vec::new();
        for cpu in [full, empty] {
            let begun = Arc::new(AtomicBool::new(false));
            let (begins, ends) = (begun.clone(), over.clone());
            let (yields, turns) = (yields.clone(), turns.clone());
            threads.fetch_add(1, Ordering::Relaxed);
            spinners.push(join.spawn_on(only(cpu), move || {
                begins.store(true, Ordering::Release);
                while !ends.load(Ordering::Acquire) {
                    if cpu == empty && yields.load(Ordering::Acquire) {
                        sched::yield_now();
                        turns.fetch_add(1, Ordering::Release);
                    }
                    spin_loop();
                }
                Ok(())
            })?);
            check(
                comes_within(LIMIT, || begun.load(Ordering::Acquire)),
                "a thread did not begin on an idle CPU",
            )?;
        }
        let parked = {
            let go = go.clone();
            threads.fetch_add(1, Ordering::Relaxed);
            join.spawn_on(only(me), move || {
                go.1.wait_until(|| go.0.load(Ordering::Acquire).then_some(()));
                Ok(())
            })?
        };
        while !(parked.has_begun() && parked.state() == sched::State::Blocked) {
            sched::yield_now();
        }
        let any = CpuSet(both.0 | 1 << me);
        // A thread that gives way, on a CPU that nobody asked to switch.
        set_policy(&spinners[1], Policy::Idle, 0);
        yields.store(true, Ordering::Release);
        check(has_turns(), "a thread that yields does not go on")?;
        yields.store(false, Ordering::Release);
        check(
            start(any, || Ok(()))?.cpu() == empty,
            "a new thread waits although another CPU would run it at once",
        )?;
        check(
            start(any, || Ok(()))?.cpu() != empty,
            "a new thread went to a CPU that is to switch to another one",
        )?;
        // More of them there than threads elsewhere.
        yields.store(true, Ordering::Release);
        let leaves = Arc::new(AtomicUsize::new(0));
        for _ in 0..GIVING_WAY {
            let (leaves, ends) = (leaves.clone(), over.clone());
            threads.fetch_add(1, Ordering::Relaxed);
            let gives_way = join.spawn_on(only(empty), move || {
                while leaves.load(Ordering::Acquire) == 0 && !ends.load(Ordering::Acquire) {
                    sched::yield_now();
                }
                leaves.fetch_add(1, Ordering::Release);
                Ok(())
            })?;
            set_policy(&gives_way, Policy::Idle, 0);
        }
        // That CPU may be about to switch at one look, and stay so if its host
        // stops it, but not each time after it went on.
        let mut goes = false;
        for _ in 0..100 {
            goes = has_turns() && start(any, || Ok(()))?.cpu() == empty;
            if goes {
                break;
            }
            sched::sleep(Duration::from_millis(1));
        }
        leaves.store(1, Ordering::Release);
        check(
            comes_within(LIMIT, || leaves.load(Ordering::Acquire) > GIVING_WAY),
            "threads that give way do not end",
        )?;
        set_policy(&spinners[1], Policy::Other, 0);
        check(has_turns(), "a thread that yields does not go on")?;
        yields.store(false, Ordering::Release);
        check(goes, "a new thread stays away from many that give way")?;
        while waiting(me) > 0 {
            sched::yield_now();
        }
        for _ in 0..2 {
            let task = start(any, || Ok(()))?;
            check(
                task.cpu() == me,
                "a new thread left for a CPU with as much to do",
            )?;
        }
        for _ in 0..20 {
            start(only(full), || Ok(()))?;
            // These wait here for as long as the test runs, however slow it is.
            let ends = over.clone();
            threads.fetch_add(1, Ordering::Relaxed);
            join.spawn_on(only(me), move || {
                while !ends.load(Ordering::Acquire) {
                    sched::yield_now();
                }
                Ok(())
            })?;
        }
        for _ in 0..8 {
            // The CPU of the test, which starts it, is one of them.
            let task = start(any, || Ok(()))?;
            check(
                task.cpu() == empty,
                "a new thread went to the fuller one of two CPUs",
            )?;
        }
        sched::set_affinity(&parked, both);
        go.0.store(true, Ordering::Release);
        go.1.wake_one();
        check(
            parked.cpu() == empty,
            "a thread that has to move went to the fuller one of two CPUs",
        )?;
        for _ in 0..20 {
            start(both, || Ok(()))?;
        }
        check(
            waiting(full).abs_diff(waiting(empty)) <= 2,
            "new threads did not even out what two CPUs have to do",
        )?;
        set_policy(&spinners[1], Policy::Fifo, 10);
        for _ in 0..8 {
            let task = start(both, || Ok(()))?;
            check(
                task.cpu() == full,
                "a new thread waits behind a real-time one",
            )?;
        }
        Ok(())
    };
    let tested = test();
    over.store(true, Ordering::Release);
    go.0.store(true, Ordering::Release);
    go.1.wake_one();
    sched::set_affinity(&sched::current(), CpuSet::ALL);
    let ended = join.wait(threads.load(Ordering::Relaxed));
    tested?;
    ended
}

/// A thread that waited for long counts as one that could use more of a CPU
/// until after its next sleep. What the host took of the time is no wait, so
/// the thread that keeps the CPU goes by the time without it.
fn long_waits_count() -> TestResult {
    let last = percpu::online().iter().last().unwrap_or(0);
    if last == 0 {
        return Ok(());
    }
    plant::areas();
    // A CPU that starts a thread on another may not hear yet what that one had
    // lost before, which then counts as lost while the thread waits. So this is
    // far more than has to count.
    let long = sched::STARVES * 4;
    // The last CPU has lost time by then that the one a thread moves to has not.
    for (stolen, moves) in [
        (long, false),
        (Duration::ZERO, false),
        (Duration::ZERO, true),
    ] {
        let starves = stolen.is_zero();
        let waited = Arc::new(AtomicBool::new(false));
        let (join, waits) = (Join::new(), waited.clone());
        join.spawn_on(only(last), move || {
            while percpu::this().waiting.load(Ordering::Relaxed) == 0 {
                spin_loop();
            }
            if !starves {
                rob(stolen, true);
                return Ok(());
            }
            // The other thread may move after the first of these.
            for _ in 0..2 {
                let end = plant::unstolen() + long.as_nanos() as u64;
                while plant::unstolen() < end {
                    spin_loop();
                }
                waited.store(true, Ordering::Release);
            }
            Ok(())
        })?;
        let waiting = join.spawn_on(only(last), move || {
            let task = sched::current();
            check(
                task.is_starved() == starves,
                "a wait counts with what the host took, or a long one does not",
            )?;
            sched::sleep(Duration::from_millis(1));
            check(
                task.is_starved() == starves,
                "nobody knows any more that a thread waited for long",
            )?;
            sched::sleep(Duration::from_millis(1));
            check(
                !task.is_starved(),
                "a thread that does not wait any more counts as if it did",
            )
        })?;
        if moves {
            while !waits.load(Ordering::Acquire) {
                sched::sleep(Duration::from_millis(1));
            }
            sched::set_affinity(&waiting, only(0));
        }
        join.wait(2)?;
    }
    Ok(())
}

/// Many threads on one CPU that sleep now and then spread over the CPUs that
/// they may run on.
fn threads_that_nap_spread() -> TestResult {
    const COUNT: usize = 100;
    const WORK: Duration = Duration::from_micros(300);
    const REST: Duration = Duration::from_millis(2);
    let me = percpu::this().id;
    let others: Vec<usize> = percpu::online().iter().filter(|&cpu| cpu != me).collect();
    let &[first, second, ..] = &others[..] else {
        return Ok(());
    };
    let (join, over) = (Join::new(), Arc::new(AtomicBool::new(false)));
    let mut tasks = Vec::new();
    let mut failed = Ok(());
    for _ in 0..COUNT {
        let ends = over.clone();
        let spawned = join.spawn_on(only(first), move || {
            while !ends.load(Ordering::Acquire) {
                compute_until(time::now() + WORK);
                sched::sleep(REST);
            }
            Ok(())
        });
        match spawned {
            Ok(task) => tasks.push(task),
            Err(why) => failed = Err(why),
        }
    }
    for task in &tasks {
        sched::set_affinity(task, CpuSet(1 << first | 1 << second));
    }
    let on_first = || tasks.iter().filter(|task| task.cpu() == first).count();
    let end = time::now() + Duration::from_secs(10);
    // A few may come and go, so it has to be about half of them for a while.
    let mut even = 0;
    while even < 10 && time::now() < end {
        sched::sleep(Duration::from_millis(10));
        even = match on_first().abs_diff(COUNT / 2) <= COUNT / 10 {
            true => even + 1,
            false => 0,
        };
    }
    over.store(true, Ordering::Release);
    let ended = join.wait(tasks.len());
    failed?;
    ended?;
    check(
        even >= 10,
        "threads that sleep now and then stay on a full CPU",
    )
}

/// How long a thread that always has work may keep its CPU from another:
/// many slices, as the machine of the test may stand still for a while.
const HOGGED: Duration = Duration::from_secs(1);

/// The number of the thread for which work never ends, and until when, in
/// nanoseconds.
static FLOODED: AtomicU64 = AtomicU64::new(0);
static FLOOD_END: AtomicU64 = AtomicU64::new(0);
/// How often it did a piece of that.
static PIECES: AtomicU64 = AtomicU64::new(0);

/// Whether the calling thread has more to do: if `has_more` says so, and
/// always during its flood.
pub(crate) fn flood(has_more: bool) -> bool {
    let flooded = FLOODED.load(Ordering::Acquire);
    if flooded == 0
        || sched::current().id().as_u64() != flooded
        || time::now().as_nanos() >= FLOOD_END.load(Ordering::Relaxed)
    {
        if !has_more {
            go_on_interrupting();
        }
        return has_more;
    }
    PIECES.fetch_add(1, Ordering::Relaxed);
    true
}

/// Has work never end for `thread`, which is bound to `cpu` and asks
/// [`flood`], beside a thread that never rests, and checks that both get a
/// fair part of the CPU. `begin` has it go to work.
pub(crate) fn shares_cpu_in_flood(thread: &Task, cpu: usize, begin: impl FnOnce()) -> TestResult {
    const BUSY: Duration = Duration::from_millis(200);
    let before = (thread.time().ran, PIECES.load(Ordering::Relaxed));
    let (join, end) = (Join::new(), time::now() + BUSY);
    FLOOD_END.store(end.as_nanos(), Ordering::Relaxed);
    FLOODED.store(thread.id().as_u64(), Ordering::Release);
    begin();
    let computes = join.spawn_on(CpuSet(1 << cpu), move || {
        while time::now() < end {
            sched::reschedule_if_needed();
        }
        Ok(())
    });
    let result = computes.and_then(|task| join.wait(1).map(|()| task.time().ran));
    let worked = thread.time().ran - before.0;
    let pieces = PIECES.load(Ordering::Relaxed) - before.1;
    FLOODED.store(0, Ordering::Relaxed);
    let computed = result?;
    check(pieces > 0, "the thread had nothing to do")?;
    check(
        worked >= computed / 4,
        "a busy program keeps the thread from its CPU",
    )?;
    check(
        computed >= worked / 4,
        "the thread keeps a busy program from its CPU",
    )
}

/// The interrupts of a card whose next frames are there whenever its driver is
/// through with the last.
struct Interrupts {
    /// The number of the thread that receives as well.
    thread: u64,
    end: Instant,
    /// Has the driver serve an interrupt and returns whether the card may raise
    /// another.
    receive: Receive,
}

type Receive = Box<dyn Fn() -> bool + Send + Sync>;

static CARD: IrqSpinLock<Option<Arc<Interrupts>>> = IrqSpinLock::new(None);

/// How long a CPU is busy with the frames of one interrupt.
const FRAMES: Duration = Duration::from_micros(30);

/// The calling thread turned the interrupts of [`CARD`] on, if it receives for it.
fn go_on_interrupting() {
    let card = CARD.lock().clone();
    if let Some(card) = card.filter(|card| card.thread == sched::current().id().as_u64()) {
        timer::arm(time::now(), card);
    }
}

/// Keeps the CPU busy for `time` and lets no other task run.
fn spin_for(time: Duration) {
    let end = time::now() + time;
    while time::now() < end {
        core::hint::spin_loop();
    }
}

impl Expiry for Interrupts {
    fn expire(self: Arc<Self>, _key: TimerKey) {
        let now = time::now();
        spin_for(FRAMES);
        if (self.receive)() && now < self.end {
            timer::arm(time::now(), self);
        }
    }
}

/// Has the card that `thread` serves on `cpu` interrupt again once `receive` has
/// served the last interrupt, and checks that a program gets a part of the CPU.
pub(crate) fn shares_cpu_with_interrupts(
    thread: &Task,
    cpu: usize,
    receive: impl Fn() -> bool + Send + Sync + 'static,
) -> TestResult {
    const LASTS: Duration = Duration::from_millis(300);
    let end = time::now() + LASTS;
    let card = Arc::new(Interrupts {
        thread: thread.id().as_u64(),
        end,
        receive: Box::new(receive),
    });
    *CARD.lock() = Some(card.clone());
    let (join, ran) = (Join::new(), Arc::new(AtomicU64::new(0)));
    let sum = ran.clone();
    let computes = join.spawn_on(CpuSet(1 << cpu), move || {
        timer::arm(time::now(), card);
        let mut last = time::now();
        while last < end {
            sched::reschedule_if_needed();
            let now = time::now();
            let step = now.saturating_duration_since(last);
            // Longer ones have an interrupt in them.
            if step < FRAMES {
                sum.fetch_add(step.as_nanos() as u64, Ordering::Relaxed);
            }
            last = now;
        }
        Ok(())
    });
    let result = computes.and_then(|_| join.wait(1));
    *CARD.lock() = None;
    result?;
    let ran = Duration::from_nanos(ran.load(Ordering::Relaxed));
    check(ran >= LASTS / 10, "a program gets no part of the CPU")
}

/// A task that runs for long without an interrupt starves no other, on its own
/// stack or on that of interrupts.
fn only_interrupts_starve_a_task() -> TestResult {
    let after_long = || {
        spin_for(Duration::from_millis(2));
        irq::time::starve_a_task()
    };
    let mut with_room = true;
    let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
    let alone = after_long();
    irq::with_room(|| with_room = after_long());
    CurrentArch::cpu().restore_interrupts(interrupts_enabled);
    check(!alone, "a task starves another")?;
    check(
        !with_room,
        "a task on the stack of interrupts starves another",
    )
}

/// Work without an end for a thread of the kernel, until another thread of
/// the same CPU ran.
pub(crate) struct Hog {
    join: Arc<Join>,
    end: Once<Instant>,
    ran: Arc<AtomicBool>,
}

impl Hog {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            join: Join::new(),
            end: Once::new(),
            ran: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Does one piece of the work and says whether there is more. The
    /// calling thread stays on its CPU from the first piece to the last.
    pub(crate) fn work(&self) -> bool {
        let end = *self.end.call_once(|| self.start());
        let ran = self.ran.load(Ordering::Acquire);
        if !ran && time::now() < end {
            return true;
        }
        sched::set_affinity(&sched::current(), CpuSet::ALL);
        let result = check(ran, "a thread that always has work kept its CPU");
        self.join.end(result);
        false
    }

    /// Queues the other thread behind the caller, and returns when it must
    /// have run.
    fn start(&self) -> Instant {
        let here = CpuSet(1 << percpu::this().id);
        sched::set_affinity(&sched::current(), here);
        let ran = self.ran.clone();
        let other = self.join.spawn_on(here, move || {
            ran.store(true, Ordering::Release);
            Ok(())
        });
        if let Err(why) = other {
            self.join.end(Err(why));
        }
        time::now() + HOGGED
    }

    /// Waits for the end of the work and of the other thread.
    pub(crate) fn wait(&self) -> TestResult {
        self.join.wait(2)
    }
}

pub(super) const TESTS: &[Test] = &[
    ("ping_pong", ping_pong),
    ("sleep", sleep),
    ("late_look", late_look),
    ("idle_time_is_left_out", idle_time_is_left_out),
    ("busy_time_is_not_left_out", busy_time_is_not_left_out),
    ("yield_order", yield_order),
    ("idle_cpu_hears_of_work", idle_cpu_hears_of_work),
    ("exits_free_stacks", exits_free_stacks),
    ("task_report", task_report),
    ("no_yield_while_blocked", no_yield_while_blocked),
    ("cpu_time_split", cpu_time_split),
    ("moves_between_groups", moves_between_groups),
    ("lifted_quota", lifted_quota),
    ("quota_of_a_moved_task", quota_of_a_moved_task),
    ("quota_of_a_stolen_task", quota_of_a_stolen_task),
    ("many_timers", many_timers),
    ("steps_of_the_wall_clock", steps_of_the_wall_clock),
    ("steps_of_file_times", steps_of_file_times),
    ("pressure_states", pressure_states),
    ("pressure_idle_wakes", pressure_idle_wakes),
    ("io_waits_count", io_waits_count),
    ("disk_wait_time", disk_wait_time),
    ("interrupt_time", interrupt_time),
    ("endless_work", endless_work),
    ("share_of_endless_work", share_of_endless_work),
    ("share_of_short_sleeps", share_of_short_sleeps),
    ("starts_at_the_emptiest", starts_at_the_emptiest),
    ("long_waits_count", long_waits_count),
    ("threads_that_nap_spread", threads_that_nap_spread),
    ("wakes_beside_a_busy_thread", wakes_beside_a_busy_thread),
    ("waits_with_nothing_to_give", waits_with_nothing_to_give),
    (
        "only_interrupts_starve_a_task",
        only_interrupts_starve_a_task,
    ),
    ("waits_for_one_that_slept", waits_for_one_that_slept),
    ("stolen_time", stolen_time),
    ("stolen_idle_time", stolen_idle_time),
    ("stolen_time_from_outside", stolen_time_from_outside),
];

/// A thread that serves lets the others of its CPU run while its work never
/// ends.
fn endless_work() -> TestResult {
    let hog = Hog::new();
    let owner = hog.clone();
    let serve = move || sched::serve(|| owner.work().then_some(()), |()| {});
    sched::spawn("endless-work", serve).map_err(|_| "cannot spawn a thread")?;
    hog.wait()
}

/// A thread that serves work without an end gets its share of a CPU where
/// another one is as busy, and leaves that its own.
fn share_of_endless_work() -> TestResult {
    const BUSY: Duration = Duration::from_millis(200);
    let here = CpuSet(1 << percpu::this().id);
    let (join, end) = (Join::new(), time::now() + BUSY);
    let is_over = move || time::now() >= end;
    let serves = join.spawn_on(here, move || {
        sched::serve(|| (!is_over()).then_some(()), |()| {});
        Ok(())
    })?;
    let computes = join.spawn_on(here, move || {
        while !is_over() {
            sched::reschedule_if_needed();
        }
        Ok(())
    })?;
    join.wait(2)?;
    let [one, other] = [serves, computes].map(|task| task.time().ran);
    check(
        one >= other / 4 && other >= one / 4,
        "one of two busy threads had the CPU",
    )
}

/// Runs on the caller's CPU until `end`, and lets others run there.
fn compute_until(end: Instant) {
    while time::now() < end {
        sched::reschedule_if_needed();
    }
}

/// A thread that sleeps just long enough to take the CPU at once each time
/// that it wakes up gets no more of it than one that never sleeps, neither
/// beside it nor from a group of the same weight.
fn share_of_short_sleeps() -> TestResult {
    let groups = [4, 6].map(|number| Group::new(u64::MAX - number, None));
    let place = |group: &Arc<Group>| Place {
        group: group.clone(),
        weighed: Some(group.clone()),
    };
    let alone = share_with_short_sleeps([None, None]);
    let grouped = share_with_short_sleeps(groups.each_ref().map(|group| Some(place(group))));
    groups.iter().for_each(|group| group.retire());
    alone.and(grouped)
}

fn share_with_short_sleeps(places: [Option<Place>; 2]) -> TestResult {
    const REST: Duration = Duration::from_micros(600);
    /// How long it computes between two sleeps, in turn. It asks for half of
    /// the CPU, for more, and for most of it.
    const WORK: [Duration; 3] = [
        Duration::from_micros(600),
        Duration::from_millis(1),
        Duration::from_millis(3),
    ];
    let here = CpuSet(1 << percpu::this().id);
    let (join, end) = (Join::new(), time::now() + Duration::from_secs(1));
    let sleeps = join.spawn_on(here, move || {
        for work in WORK.into_iter().cycle() {
            if time::now() >= end {
                return Ok(());
            }
            compute_until(time::now() + work);
            sched::sleep(REST);
        }
        Ok(())
    })?;
    let computes = join.spawn_on(here, move || {
        compute_until(end);
        Ok(())
    })?;
    let tasks = [sleeps, computes];
    for (task, place) in tasks.iter().zip(places) {
        sched::set_place(task, place);
    }
    let result = join.wait(2);
    tasks.iter().for_each(|task| sched::set_place(task, None));
    result?;
    let [sleeps, computes] = tasks.map(|task| task.time().ran);
    check(
        sleeps <= computes + computes / 8,
        "one that sleeps often got more than its share",
    )
}

/// A thread that has not computed since it slept keeps the CPU for a while
/// from one that wakes up far behind it.
///
/// It wakes the other one itself, in the middle of its work. A timer for each
/// would tell nothing on a slow machine: one interrupt that comes late wakes
/// both, and then the one behind goes first without anyone to interrupt.
fn waits_for_one_that_slept() -> TestResult {
    /// So that no tick has found it since. It lets the other one run too.
    const REST: Duration = Duration::from_millis(1);
    /// How long it works before it wakes the other one, and in all, which
    /// gets it ahead.
    const BEFORE: Duration = Duration::from_micros(100);
    const WORK: Duration = Duration::from_millis(1);
    /// The rounds that are to count, and those that have to.
    const WANTED: u32 = 100;
    const LEAST: u32 = 20;
    /// After these the test ends. Those in which the machine stood still or a
    /// tick came do not count.
    const MOST: u32 = 1000;
    /// Well below what a thread runs at the least before one that is not far
    /// behind takes its CPU.
    const AT_ONCE: Duration = Duration::from_micros(250);
    let here = CpuSet(1 << percpu::this().id);
    let (join, queue) = (Join::new(), Arc::new(WaitQueue::new()));
    let (asked, over) = (AtomicBool::new(false), AtomicBool::new(false));
    let shared = Arc::new((asked, over, AtomicU32::new(0)));
    let (its, its_queue) = (shared.clone(), queue.clone());
    join.spawn_on(here, move || {
        let (asked, over, runs) = &*its;
        while !over.load(Ordering::Acquire) {
            its_queue.wait_until(|| asked.swap(false, Ordering::AcqRel).then_some(()));
            runs.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    })?;
    join.spawn_on(here, move || {
        let (asked, over, runs) = &*shared;
        let ask = || {
            asked.store(true, Ordering::Release);
            queue.wake_one();
        };
        let me = sched::current();
        let (mut counted, mut interrupted) = (0, 0);
        for _ in 0..MOST {
            sched::sleep(REST);
            let start = time::now();
            compute_until(start + BEFORE);
            let before = runs.load(Ordering::Acquire);
            ask();
            sched::reschedule_if_needed();
            let ran = runs.load(Ordering::Acquire) != before;
            let is_new = time::now().saturating_duration_since(start) < AT_ONCE;
            if is_new && !me.was_found_busy() {
                counted += 1;
                interrupted += u32::from(ran);
            }
            if counted == WANTED {
                break;
            }
            compute_until(start + WORK);
        }
        over.store(true, Ordering::Release);
        ask();
        check(counted >= LEAST, "hardly any round counts")?;
        check(interrupted <= counted / 10, "it was interrupted")
    })?;
    join.wait(2)
}

/// How often a thread wakes up beside one that computes, and how often at the
/// most to see that it goes first.
const ROUNDS: usize = 101;
pub(super) const MANY_ROUNDS: usize = 10_000;

/// What a thread that hardly runs finds each time that it wakes up on the CPU
/// of one that computes and got it back only a moment ago.
#[derive(Clone, Copy)]
pub(super) struct Wakes {
    /// How long the other one goes on, in three of four times. Part of that may
    /// be the host's, so it is only told.
    late: Duration,
    /// How often the thread cut in on the other sooner than [`sched::GUARD`]
    /// after the last time. One that gives nobody anything to do never does,
    /// however slow the machine is.
    again: usize,
    /// How often it was far behind and still held back, though it had just
    /// given others something to do. The rule never does that.
    held_back: usize,
    /// How often it woke up.
    rounds: usize,
}

impl Wakes {
    /// Says what it found if a check of that failed.
    fn tell(self, result: TestResult) -> TestResult {
        if result.is_err() {
            crate::kprintln!(
                "of {} times it cut in {} within {} us of the last and was held back {}, \
                 and the other one went on for {} us",
                self.rounds,
                self.again,
                sched::GUARD.as_micros(),
                self.held_back,
                self.late.as_micros()
            );
        }
        result
    }

    /// Whether the thread cuts in as one that gives others something to do.
    pub(super) fn go_first(self) -> TestResult {
        let often = check(self.again > 0, "it cut in only now and then");
        self.tell(often.and_then(|()| check(self.held_back == 0, "it waited for the busy one")))
    }
}

/// Has a thread wake up again and again beside one that computes. It does
/// `act` before each time, which returns whether others got something to do.
/// If it has not cut in again soon after the last time by then, it goes on
/// until it does, but wakes up `most` times at the most: on a slow machine
/// little happens soon.
///
/// The one that computes wakes it. The timer interrupts of an emulated CPU may
/// all come later than [`sched::GUARD`], and a thread that wakes up by then does
/// not have to cut in.
pub(super) fn wake_beside_a_busy_thread(
    most: usize,
    mut act: impl FnMut() -> Result<bool, &'static str> + Send + 'static,
) -> Result<Wakes, &'static str> {
    const REST: Duration = Duration::from_micros(100);
    let here = CpuSet(1 << percpu::this().id);
    let (join, over) = (Join::new(), Arc::new(AtomicBool::new(false)));
    let (ends, found) = (over.clone(), Arc::new(Once::new()));
    let tells = found.clone();
    // Until when the thread rests, in nanoseconds, or 0.
    let rest = Arc::new((AtomicU64::new(0), WaitQueue::new()));
    let rests = rest.clone();
    let busy = join.spawn_on(here, move || {
        let (until, queue) = &*rests;
        while !ends.load(Ordering::Acquire) {
            let end = until.load(Ordering::Acquire);
            if end != 0 && end <= time::now().as_nanos() {
                until.store(0, Ordering::Release);
                queue.wake_one();
            }
            sched::reschedule_if_needed();
        }
        Ok(())
    })?;
    join.spawn_on(here, move || {
        // The other one gets ahead.
        sched::sleep(Duration::from_millis(20));
        let me = sched::current();
        let (mut again, mut held_back, mut late) = (0, 0, Vec::new());
        let mut wake = || {
            let gave = act()?;
            let (before, last) = (busy.time().ran, me.last_cut_in());
            let held_before = me.times_held_back();
            let (until, queue) = &*rest;
            until.store((time::now() + REST).as_nanos(), Ordering::Release);
            queue.wait_until(|| (until.load(Ordering::Acquire) == 0).then_some(()));
            // By the clock it would count what the host takes from the CPU.
            let ran = Duration::from_nanos(busy.time().ran - before);
            let since = Duration::from_nanos(me.last_cut_in() - last);
            again += usize::from(!since.is_zero() && since < sched::GUARD);
            held_back += usize::from(gave && me.times_held_back() > held_before);
            late.push(ran.saturating_sub(REST));
            Ok(late.len() < ROUNDS || again == 0 && late.len() < most)
        };
        let result = loop {
            match wake() {
                Ok(true) => {}
                Ok(false) => break Ok(()),
                Err(err) => break Err(err),
            }
        };
        over.store(true, Ordering::Release);
        result?;
        late.sort_unstable();
        let rounds = late.len();
        let late = late[rounds * 3 / 4];
        tells.call_once(|| Wakes {
            late,
            again,
            held_back,
            rounds,
        });
        Ok(())
    })?;
    join.wait(2)?;
    found.get().copied().ok_or("nobody told how late it was")
}

/// A thread that wakes another each time has the CPU as soon as it wakes up.
fn wakes_beside_a_busy_thread() -> TestResult {
    let here = CpuSet(1 << percpu::this().id);
    let (join, queue) = (Join::new(), Arc::new(WaitQueue::new()));
    let (asked, over) = (AtomicBool::new(false), AtomicBool::new(false));
    let shared = Arc::new((asked, over));
    let (other, its_queue) = (shared.clone(), queue.clone());
    join.spawn_on(here, move || {
        let (asked, over) = &*other;
        while !over.load(Ordering::Acquire) {
            its_queue.wait_until(|| asked.swap(false, Ordering::AcqRel).then_some(()));
        }
        Ok(())
    })?;
    let ask = {
        let (shared, queue) = (shared.clone(), queue.clone());
        move || {
            shared.0.store(true, Ordering::Release);
            // It wakes nobody if the other one has not come to sleep yet.
            queue.wake_one()
        }
    };
    let asks = ask.clone();
    let wakes = wake_beside_a_busy_thread(MANY_ROUNDS, move || Ok(asks()));
    shared.1.store(true, Ordering::Release);
    ask();
    join.wait(1)?;
    wakes?.go_first()
}

/// A thread that gives nobody anything to do interrupts the one that computes
/// only now and then: once in [`sched::GUARD`] by the clock. How long the other
/// one goes on in between does not count, as a busy host takes part of that.
fn waits_with_nothing_to_give() -> TestResult {
    let wakes = wake_beside_a_busy_thread(ROUNDS, || Ok(false))?;
    wakes.tell(check(
        wakes.again == 0,
        "it interrupted the busy one again too soon",
    ))
}

/// User and system time share what a task ran as its ticks do, add up to it,
/// and never go back.
fn cpu_time_split() -> TestResult {
    // Nanoseconds run, ticks in user mode and in the kernel, and the split.
    let steps = [
        (7, 0, 0, (7, 0)),
        (100, 1, 1, (50, 50)),
        // The ticks say 180 and 20, but 50 were the kernel's before.
        (200, 9, 1, (150, 50)),
        (400, 10, 30, (150, 250)),
        (400, 40, 30, (150, 250)),
        // A sample from before the last one.
        (399, 10, 30, (150, 250)),
        (1000, 40, 60, (400, 600)),
        (u64::MAX, u64::MAX / 2, 0, (u64::MAX - 600, 600)),
    ];
    let mut split = Split::default();
    for (ran, user_ticks, system_ticks, (user, system)) in steps {
        let sample = Sample {
            ran,
            user_ticks,
            system_ticks,
        };
        check(
            split.advance(sample) == Split { user, system },
            "user and system time do not share the time as the ticks do",
        )?;
    }
    Ok(())
}

const MOVED: usize = 6;
const MOVES: u64 = 12_000;
/// The shortest and the longest sleep of a thread that moves others.
const NAP: (Duration, Duration) = (Duration::from_micros(50), Duration::from_millis(1));

/// Gives `task` a policy and a priority.
fn set_policy(task: &Arc<Task>, policy: Policy, priority: u8) {
    let set = sched::set_scheduling(task, |now| {
        Ok(Scheduling {
            policy,
            priority,
            ..now
        })
    });
    set.expect("any change is fine");
}

/// A task that saw its group limited and asks for time once the quota is
/// lifted goes on, instead of waiting for a period that never comes.
fn lifted_quota() -> TestResult {
    let group = Group::new(u64::MAX - 2, None);
    let settings = |quota| Settings {
        shares: Settings::DEFAULT.shares,
        limit: Limit {
            quota,
            period: 100_000,
        },
    };
    // A new limit leaves this CPU no time until it takes a slice.
    group.configure(settings(Some(1000)));
    group.configure(settings(None));
    check(group.has_time_here(), "a lifted quota still stops tasks")
}

/// Runs `test` on a CPU, which it gets the number of, where a task waits that
/// is alone in a limited group. The group has time there. The task may run on
/// any CPU if it `may_go`.
fn with_task_that_waits(
    may_go: bool,
    test: impl FnOnce(usize, &Arc<Group>, &Arc<Task>) -> TestResult,
) -> TestResult {
    let group = Group::new(u64::MAX - 3, None);
    let limit = Limit {
        quota: Some(1_000_000),
        period: 1_000_000,
    };
    let shares = Settings::DEFAULT.shares;
    group.configure(Settings { shares, limit });
    let here = percpu::this().id;
    sched::set_affinity(&sched::current(), CpuSet(1 << here));
    let over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let task = {
        let (group, over) = (group.clone(), over.clone());
        join.spawn_on(CpuSet(1 << here), move || {
            while !over.load(Ordering::Acquire) {
                group.has_time_here();
                sched::yield_now();
            }
            Ok(())
        })?
    };
    let place = Place {
        group: group.clone(),
        weighed: Some(group.clone()),
    };
    sched::set_place(&task, Some(place));
    let start = time::now();
    while !group.has_spare_time(here) && time::now() < start + SLEEP_LIMIT {
        sched::yield_now();
    }
    let result = check(group.has_spare_time(here), "the group got no time").and_then(|()| {
        if may_go {
            sched::set_affinity(&task, CpuSet::ALL);
        }
        test(here, &group, &task)
    });
    sched::set_affinity(&sched::current(), CpuSet::ALL);
    sched::set_place(&task, None);
    over.store(true, Ordering::Release);
    join.wait(1)?;
    group.retire();
    result
}

/// The time that a group has on a CPU goes back when the last of its tasks
/// that waits there comes to be in another group.
fn quota_of_a_moved_task() -> TestResult {
    with_task_that_waits(false, |here, group, task| {
        sched::set_place(task, None);
        check(!group.has_spare_time(here), "the group kept its time")
    })
}

/// It goes back as well when another CPU takes that task.
fn quota_of_a_stolen_task() -> TestResult {
    if percpu::online().iter().count() == 1 {
        return Ok(());
    }
    with_task_that_waits(true, |here, group, task| {
        // This one goes on, so that the other has nowhere to run here.
        let start = time::now();
        while task.cpu() == here && time::now() < start + SLEEP_LIMIT {
            core::hint::spin_loop();
        }
        check(task.cpu() != here, "no CPU took the task")?;
        check(!group.has_spare_time(here), "the group kept its time")
    })
}

/// Threads that run, wait and sleep while others move them between groups
/// and CPUs, and change their policies and what the groups may use. Every
/// group counts right in the end, and has all that ran in it.
fn moves_between_groups() -> TestResult {
    let outer = Group::new(u64::MAX - 1, None);
    let inner = Group::new(u64::MAX, Some(outer.clone()));
    let place = |group: &Arc<Group>, weighed: &Arc<Group>| {
        Some(Place {
            group: group.clone(),
            weighed: Some(weighed.clone()),
        })
    };
    let places = [
        place(&inner, &inner),
        place(&outer, &outer),
        None,
        place(&inner, &outer),
    ];
    let policies = [
        (Policy::Other, 0),
        (Policy::RoundRobin, 10),
        (Policy::Idle, 0),
        (Policy::Fifo, 20),
        (Policy::Batch, 0),
    ];
    let over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let mut tasks = Vec::new();
    // Those that move others go before them, or would wait for them.
    set_policy(&sched::current(), Policy::Fifo, 99);
    for number in 0..MOVED {
        let over = over.clone();
        tasks.push(join.spawn_on(CpuSet::ALL, move || {
            while !over.load(Ordering::Acquire) {
                (0..20_000 * number as u64).for_each(|step| {
                    black_box(step);
                });
                match number % 3 {
                    0 => sched::sleep(Duration::from_micros(200)),
                    _ => sched::yield_now(),
                }
            }
            Ok(())
        })?);
    }
    let ran = || tasks.iter().map(|task| task.time().ran).sum::<u64>();
    let before = ran();
    let movers = Join::new();
    for mover in 0..2 {
        let (tasks, places, outer, inner) =
            (tasks.clone(), places.clone(), outer.clone(), inner.clone());
        movers.spawn(move || {
            set_policy(&sched::current(), Policy::Fifo, 99);
            let mut woke = time::now();
            for step in 0..MOVES {
                let at = (step * (mover + 3)) as usize;
                let task = &tasks[at % MOVED];
                sched::set_place(task, places[at / MOVED % 4].clone());
                let (policy, priority) = policies[at / 7 % policies.len()];
                set_policy(task, policy, priority);
                if step.is_multiple_of(16) {
                    let cpus = match step.is_multiple_of(32) {
                        true => CpuSet::ALL,
                        false => CpuSet(1 << (at % percpu::online().iter().count())),
                    };
                    sched::set_affinity(task, cpus);
                }
                if step.is_multiple_of(64) {
                    let quota = step.is_multiple_of(128).then_some(1000);
                    let limit = Limit {
                        quota,
                        period: 2000,
                    };
                    let shares = 10 + step as u32;
                    outer.configure(Settings { shares, limit });
                    inner.configure(Settings { shares, limit });
                    // The moved threads run while both movers sleep. On one
                    // CPU that takes a sleep longer than what the other
                    // mover does between two of its own.
                    let busy = time::now().saturating_duration_since(woke);
                    sched::sleep((busy * 2).clamp(NAP.0, NAP.1));
                    woke = time::now();
                }
            }
            Ok(())
        })?;
    }
    let moved = movers.wait(2);
    for task in &tasks {
        sched::set_place(task, None);
        set_policy(task, Policy::Other, 0);
        sched::set_affinity(task, CpuSet::ALL);
    }
    set_policy(&sched::current(), Policy::Other, 0);
    let counts = (outer.tasks(), inner.tasks());
    let now = time::now().as_nanos();
    let stalled = percpu::all().any(|cpu| {
        [&outer, &inner]
            .into_iter()
            .any(|group| pressure::read(Some(group), cpu.id, now).tasks != [0; 4])
    });
    let (inside, all) = (outer.time().ran + inner.time().ran, ran() - before);
    over.store(true, Ordering::Release);
    join.wait(MOVED)?;
    moved?;
    inner.retire();
    outer.retire();
    check(
        counts == ((0, 0), (0, 0)),
        "a group counts tasks it has not",
    )?;
    check(!stalled, "the pressure of a group counts tasks it has not")?;
    check(inside > 0, "no thread ran in a group")?;
    check(inside <= all, "the groups have more than the threads ran")
}

fn ping_pong() -> TestResult {
    let join = Join::new();
    let game = Arc::new(PingPong {
        turn: AtomicU64::new(0),
        players: [WaitQueue::new(), WaitQueue::new()],
    });
    for side in 0..2 {
        let game = game.clone();
        join.spawn(move || game.play(side))?;
    }
    join.wait(2)?;
    check(
        game.turn.load(Ordering::Acquire) == 2 * PING_PONG_ROUNDS,
        "ping-pong stopped early",
    )
}

fn sleep() -> TestResult {
    let start = time::now();
    sched::sleep(SLEEP);
    let slept = time::now().saturating_duration_since(start);
    check(
        (SLEEP..=SLEEP_LIMIT).contains(&slept),
        "a 50 ms sleep took less than 50 or more than 200 ms",
    )
}

/// How long the clock and the counter go on while `run` does. The counter is
/// read first and last, so that a CPU which the host stops in between does not
/// seem to skip time.
fn both_times(run: impl FnOnce()) -> [Duration; 2] {
    let (counter, clock) = (time::raw(), time::now());
    run();
    let clock = time::now().saturating_duration_since(clock);
    [clock, time::raw() - counter]
}

/// While a test asks for it, every sleep is as long as ever by the clock, and
/// over long before by the counter. Those of several threads end in turn.
fn idle_time_is_left_out() -> TestResult {
    const LONG: Duration = Duration::from_secs(5);
    const THREADS: usize = 8;
    let join = Join::new();
    let turns = Arc::new(IrqSpinLock::new(Vec::new()));
    let skips = skip::idle_time();
    let [clock, counter] = both_times(|| {
        for at in 0..THREADS {
            let turns = turns.clone();
            let _ = join.spawn(move || {
                let time = LONG * (THREADS - at) as u32;
                let start = time::now();
                sched::sleep(time);
                let slept = time::now().saturating_duration_since(start);
                turns.lock().push(at);
                check(
                    (time..time + LONG / 2).contains(&slept),
                    "a sleep has another length",
                )
            });
        }
        let _ = join.wait(THREADS);
    });
    drop(skips);
    join.wait(THREADS)?;
    check(
        turns.lock().iter().rev().copied().eq(0..THREADS),
        "the sleeps did not end in turn",
    )?;
    check(clock >= LONG * THREADS as u32, "the clock is behind")?;
    check(counter < LONG, "it waited for the sleeps")
}

/// The clock goes on like the counter while one thread has work, whatever others
/// wait for.
fn busy_time_is_not_left_out() -> TestResult {
    const BUSY: Duration = Duration::from_millis(100);
    let join = Join::new();
    let is_over = Arc::new(AtomicBool::new(false));
    let over = is_over.clone();
    let _skips = skip::idle_time();
    join.spawn(move || {
        while !over.load(Ordering::Acquire) {
            sched::reschedule_if_needed();
        }
        Ok(())
    })?;
    // It runs from the first sleep on.
    sched::sleep(Duration::from_millis(1));
    let [clock, counter] = both_times(|| {
        let end = time::raw() + BUSY;
        while time::raw() < end {
            sched::sleep(Duration::from_millis(5));
        }
    });
    is_over.store(true, Ordering::Release);
    join.wait(1)?;
    check(
        clock < counter + Duration::from_millis(1),
        "the clock skipped time that somebody used",
    )
}

/// Hardware that is done while the CPU stands still past the limit is seen to
/// be done.
fn late_look() -> TestResult {
    let limit = Duration::from_millis(2);
    let start = time::now();
    let mut last = start;
    // The host may stop the CPU for longer than the limit before the first
    // look, which is the last one then.
    device::poll(limit, || {
        last = time::now();
        sched::sleep(2 * limit);
        false
    });
    check(
        last.saturating_duration_since(start) > limit,
        "no look after the limit",
    )
}

/// How often a thread switches to another while CPUs are idle.
const SWITCHES: usize = 100;

/// A CPU that switches between threads wakes an idle one if that can take one
/// that waits, be it the last to run or another, and none if it cannot.
fn idle_cpu_hears_of_work() -> TestResult {
    if percpu::online().iter().nth(1).is_none() {
        return Ok(());
    }
    let here = CpuSet(1 << percpu::this().id);
    sched::set_affinity(&sched::current(), here);
    let bound = kicks_for(here, &[here]);
    let bound_of_three = kicks_for(here, &[here, CpuSet::ALL, CpuSet::ALL]);
    sched::set_affinity(&sched::current(), CpuSet::ALL);
    let free = kicks_for(CpuSet::ALL, &[here]);
    // An interrupt may wake a thread at any time, and CPUs that others keep
    // busy are not idle.
    check(
        bound? <= SWITCHES / 10,
        "a CPU was woken for a thread that it may not run",
    )?;
    check(
        bound_of_three? >= SWITCHES / 10,
        "no CPU was woken for a thread that waited behind another",
    )?;
    check(
        free? >= SWITCHES / 10,
        "no CPU was woken for the thread that ran last",
    )
}

/// How many of [`SWITCHES`] from the caller, which may run on `own`, wake an
/// idle CPU, each with new threads for `others` in the queue.
fn kicks_for(own: CpuSet, others: &[CpuSet]) -> Result<usize, &'static str> {
    let mut kicked = 0;
    for _ in 0..SWITCHES {
        // The other CPUs are idle again by then.
        sched::sleep(Duration::from_millis(1));
        let first = Arc::new(Once::new());
        let done = Arc::new(AtomicUsize::new(0));
        let start = Arc::new((AtomicUsize::new(0), AtomicU64::new(0)));
        let kicks = |cpu: usize| KICKS[cpu].load(Ordering::Relaxed);
        let mut queue = Vec::new();
        for &cpus in others {
            let (first, done, start) = (first.clone(), done.clone(), start.clone());
            let queues = quiet(cpus, move || {
                let (cpu, before) = &*start;
                let now = kicks(cpu.load(Ordering::Relaxed));
                first.call_once(|| now != before.load(Ordering::Relaxed));
                done.fetch_add(1, Ordering::Release);
            });
            queue.push(queues.map_err(|_| "cannot make a thread")?);
        }
        let interrupts = CurrentArch::cpu().disable_interrupts();
        let cpu = percpu::this().id;
        start.0.store(cpu, Ordering::Relaxed);
        start.1.store(kicks(cpu), Ordering::Relaxed);
        queue.into_iter().for_each(|queues| queues());
        sched::yield_now();
        CurrentArch::cpu().restore_interrupts(interrupts);
        while done.load(Ordering::Acquire) < others.len() {
            sched::yield_now();
        }
        kicked += usize::from(first.get() == Some(&true));
    }
    check(own.contains(percpu::this().id), "a thread left its CPUs")?;
    Ok(kicked)
}

fn yield_order() -> TestResult {
    let join = Join::new();
    let order = Arc::new(IrqSpinLock::new(Vec::new()));
    // On one CPU, so that each yield has the others to go to.
    let here = CpuSet(1 << percpu::this().id);
    for id in 0..YIELDERS {
        let order = order.clone();
        join.spawn_on(here, move || {
            let mut work = 0u64;
            for round in 0..YIELD_ROUNDS {
                for step in 0..1_000u64 {
                    work = work.wrapping_mul(31).wrapping_add(step ^ round as u64);
                }
                order.lock().push(id);
                sched::yield_now();
            }
            core::hint::black_box(work);
            Ok(())
        })?;
    }
    join.wait(YIELDERS)?;
    let order = order.lock();
    check(
        order.len() == YIELDERS * YIELD_ROUNDS,
        "a yielding thread lost rounds",
    )?;
    // A host that stops this CPU for longer than a slice has the thread that
    // ran fall behind the others' rounds, and go on alone once they are done.
    let last_round = |id| order.iter().rposition(|&other| other == id);
    let together = (0..YIELDERS).filter_map(last_round).min().unwrap_or(0);
    check(
        order[..=together].windows(2).all(|pair| pair[0] != pair[1]),
        "a yield went back to the same thread while others were runnable",
    )
}

struct PingPong {
    turn: AtomicU64,
    players: [WaitQueue; 2],
}

impl PingPong {
    /// Side 0 moves on even turns, side 1 on odd ones; each wakes the other.
    fn play(&self, side: usize) -> TestResult {
        for round in 0..PING_PONG_ROUNDS {
            let mine = round * 2 + side as u64;
            self.players[side]
                .wait_until(|| (self.turn.load(Ordering::Acquire) == mine).then_some(()));
            self.turn.store(mine + 1, Ordering::Release);
            self.players[1 - side].wake_one();
        }
        Ok(())
    }
}

fn exits_free_stacks() -> TestResult {
    let baseline = mm::settled_stats().free_bytes;
    let join = Join::new();
    let ran = Arc::new(AtomicUsize::new(0));
    for _ in 0..SHORT_LIVED {
        let ran = ran.clone();
        join.spawn(move || {
            ran.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })?;
    }
    join.wait(SHORT_LIVED)?;
    drop(join);
    check(
        ran.load(Ordering::Relaxed) == SHORT_LIVED,
        "a short-lived thread did not run",
    )?;
    check(
        mm::settled_stats().free_bytes + LEAK_SLACK_PAGES * PAGE_SIZE as u64 >= baseline,
        "exited threads kept their stacks",
    )
}

/// The report names every CPU and shows a sleeping thread with the call it
/// sleeps in.
fn task_report() -> TestResult {
    static GATE: WaitQueue = WaitQueue::new();
    static OPEN: AtomicBool = AtomicBool::new(false);

    #[inline(never)]
    fn wait_at_the_gate() {
        GATE.wait_until(|| OPEN.load(Ordering::Acquire).then_some(()));
        // Something to come back for: a call in tail position leaves no
        // return address.
        black_box(());
    }

    let join = Join::new();
    let task = join.spawn_on(CpuSet::ALL, || {
        wait_at_the_gate();
        Ok(())
    })?;
    let deadline = time::now() + Duration::from_secs(2);
    while task.state() != sched::State::Blocked && time::now() < deadline {
        sched::sleep(Duration::from_millis(1));
    }
    // It is marked blocked just before it leaves its stack.
    sched::sleep(Duration::from_millis(5));

    let mut report = String::new();
    let written = sched::report::write(&mut report);
    OPEN.store(true, Ordering::Release);
    GATE.wake_all();
    join.wait(1)?;

    check(written.is_ok(), "the report could not be written")?;
    let line = |start: &str| report.lines().find(|line| line.starts_with(start));
    for cpu in percpu::all() {
        check(
            line(&format!("Epitaph cpu {} runs task ", cpu.id)).is_some(),
            "a CPU is missing from the report",
        )?;
    }
    let start = format!("Epitaph task {} \"ktest\" blocked ", task.id().as_u64());
    let shown = line(&start).ok_or("the sleeping thread is missing from the report")?;
    let function = wait_at_the_gate as fn() as usize;
    let calls = shown.split(" in ").nth(1).unwrap_or_default();
    let shows_the_call = calls
        .split(' ')
        .filter_map(|call| usize::from_str_radix(call.trim_start_matches("0x"), 16).ok())
        .any(|call| (function..function + 1024).contains(&call));
    check(shows_the_call, "the call the thread sleeps in is not shown")?;
    check(
        report.ends_with("Epitaph tasks end\n"),
        "the report is not complete",
    )
}

/// A task that looks at what it waits for the second time is marked blocked,
/// and is told not to yield. Before that and once the wait is over it may.
fn no_yield_while_blocked() -> TestResult {
    let looks = |wait: &dyn Fn(&mut dyn FnMut() -> bool)| {
        let mut looks = Vec::new();
        wait(&mut || {
            looks.push(sched::may_give_way());
            looks.len() == 2
        });
        looks.push(sched::may_give_way());
        looks == [true, false, true]
    };
    let queue = WaitQueue::new();
    let soon = || Some(time::now() + Duration::from_secs(10));
    check(
        looks(&|look| queue.wait_until(|| look().then_some(()))),
        "a wait without a deadline",
    )?;
    check(
        looks(&|look| _ = queue.wait_until_deadline(soon(), || look().then_some(()))),
        "a wait with a deadline",
    )?;
    check(
        looks(&|look| _ = sched::sleep_until_woken(soon(), look)),
        "a sleep until woken",
    )
}

/// A program that sets the wall clock ahead by some time has it ahead by
/// exactly that, however long the call takes, and back where it was after the
/// opposite.
fn steps_of_the_wall_clock() -> TestResult {
    const HOUR: i128 = 3_600_000_000_000;
    let before = i128::from(time::params().wall_offset);
    for nanos in [HOUR, 1, 333_333] {
        time::wall::step(nanos).map_err(|_| "the clock was not set ahead")?;
        let ahead = i128::from(time::params().wall_offset) - before;
        time::wall::step(-nanos).map_err(|_| "the clock was not set back")?;
        check(ahead == nanos, "the clock went ahead by something else")?;
        let after = i128::from(time::params().wall_offset);
        check(after == before, "the clock did not come back")?;
    }
    Ok(())
}

/// A step of the times that files get is over when the clock would give another
/// one, and most of them last for long.
fn steps_of_file_times() -> TestResult {
    const STEPS: usize = 20;
    let mut seen = 0;
    for _ in 0..STEPS {
        let (given, step) = time::timestamp_in_step();
        loop {
            let again = time::timestamp();
            if !step.lasts() {
                break;
            }
            // It lasted before too.
            check(again == given, "a file got another time in one step")?;
            seen += 1;
        }
    }
    check(seen > 10 * STEPS, "no step lasts")?;

    for _ in 0..20 {
        let (given, step) = time::timestamp_in_step();
        let (later, own) = time::later_in_step();
        check(
            later > given && !step.lasts(),
            "a step outlasts a later time",
        )?;
        let again = time::timestamp();
        check(
            again == later || !own.lasts(),
            "a later time is not the last",
        )?;
        time::wall::step(1).map_err(|_| "the clock was not set ahead")?;
        let is_over = !own.lasts();
        time::wall::step(-1).map_err(|_| "the clock was not set back")?;
        check(is_over, "a step outlasts a change of the clock")?;
    }
    Ok(())
}

/// Timers beyond those a CPU keeps at hand run in order, and those taken back
/// do not.
fn many_timers() -> TestResult {
    #[derive(Default)]
    struct Log(IrqSpinLock<Vec<TimerKey>>);

    impl Expiry for Log {
        fn expire(self: Arc<Self>, key: TimerKey) {
            self.0.lock().push(key);
        }
    }

    const TIMERS: u64 = 600;
    /// From the first deadline to the last.
    const SPREAD: Duration = Duration::from_micros(TIMERS * 20);
    let join = Join::new();
    join.spawn_on(CpuSet(1), || {
        // The first timer is due `slack` after arming begins. An emulated
        // CPU may take longer than that to arm and cancel them all, and a
        // timer that ran before its cancel is rightly not there: then try
        // again with twice the time.
        let mut slack = Duration::from_millis(20);
        loop {
            let log = Arc::new(Log::default());
            let start = time::now() + slack;
            let armed: Vec<TimerKey> = (0..TIMERS)
                .map(|at| {
                    let delay = Duration::from_micros(at * 7919 % TIMERS * 20);
                    timer::arm(start + delay, log.clone())
                })
                .collect();
            let mut kept = Vec::new();
            let mut missing = false;
            for (at, key) in armed.into_iter().enumerate() {
                match at % 3 {
                    0 => missing |= !timer::cancel(key),
                    _ => kept.push(key),
                }
            }
            if time::now() >= start {
                for &key in &kept {
                    timer::cancel(key);
                }
                check(slack < Duration::from_secs(1), "arming took over a second")?;
                slack *= 2;
                continue;
            }
            check(!missing, "an armed timer was not there")?;
            kept.sort_by_key(|key| key.deadline());
            sched::sleep(slack + SPREAD + Duration::from_millis(28));
            let ran = log.0.lock().clone();
            check(!kept.iter().any(|&key| timer::cancel(key)), "one never ran")?;
            return check(ran == kept, "they ran out of order");
        }
    })?;
    join.wait(1)
}

/// How long one stage of [`pressure_states`] lasts.
const STAGE: Duration = Duration::from_millis(60);

/// Two threads of a group that share one CPU keep it under CPU pressure but
/// never full; a thread that sleeps waiting for I/O, or that is stalled on
/// memory running or asleep, puts it under full pressure of that; and the
/// group counts no task once they are gone. Kernel threads are not
/// preempted, so one spins while the other waits, then the other spins
/// while the first sleeps: five stages in which the group is not idle.
fn pressure_states() -> TestResult {
    // A host that takes the CPU away at the wrong time makes a stage longer.
    const TRIES: usize = 5;
    let mut times = Ok(());
    for _ in 0..TRIES {
        times = pressure_stages()?;
        if times.is_ok() {
            break;
        }
    }
    times
}

/// Goes through the stages of [`pressure_states`] once. What the times say is
/// apart from what no host excuses.
fn pressure_stages() -> Result<TestResult, &'static str> {
    use ::pressure::State;

    let cpu = percpu::online().iter().last().unwrap_or(0);
    let group = Group::new(u64::MAX - 2, None);
    let place = Some(Place {
        group: group.clone(),
        weighed: None,
    });
    let go = Arc::new(AtomicUsize::new(0));
    let join = Join::new();
    let spin = |time: Duration| {
        let end = time::now() + time;
        while time::now() < end {
            black_box(0);
        }
    };
    let mut tasks = Vec::new();
    for number in 0..2 {
        let go = go.clone();
        tasks.push(join.spawn_on(CpuSet(1 << cpu), move || {
            while go.load(Ordering::Acquire) == 0 {
                sched::sleep(Duration::from_millis(1));
            }
            spin(STAGE);
            if number == 0 {
                // The other spins meanwhile.
                sched::sleep(STAGE);
                sched::io_wait(|| sched::sleep(STAGE));
                sched::memory_stall(|| spin(STAGE));
                sched::memory_stall(|| sched::sleep(STAGE));
            }
            Ok(())
        })?);
    }
    for task in &tasks {
        sched::set_place(task, place.clone());
    }
    let read = || pressure::read(Some(&group), cpu, time::now().as_nanos());
    let start = read();
    go.store(1, Ordering::Release);
    join.wait(2)?;
    // They count until they have switched away for good.
    let counts = || {
        let now = time::now().as_nanos();
        percpu::all().any(|cpu| pressure::read(Some(&group), cpu.id, now).tasks != [0; 4])
    };
    let mut waits = 0;
    while counts() && waits < 100 {
        sched::sleep(Duration::from_millis(1));
        waits += 1;
    }
    let gone = !counts();
    let end = read();
    // A reader counts a state up to its own moment, and the CPU may end it
    // at an earlier one that it took before its host stopped it.
    let lasted = |state: State| end.time(state).saturating_sub(start.time(state));
    let stage = STAGE.as_nanos() as u64;
    let about = |state: State, stages: u64| {
        let time = lasted(state);
        time >= stages * stage * 8 / 10 && time <= stages * stage * 13 / 10
    };
    group.retire();
    if !pressure::kept() {
        check(lasted(State::NonIdle) == 0, "pressure is kept with psi=0")?;
        return Ok(Ok(()));
    }
    check(gone, "the pressure of a group counts tasks it has not")?;
    let times = [
        (
            about(State::CpuSome, 1),
            "two threads on one CPU are not under CPU pressure",
        ),
        (
            lasted(State::CpuFull) < stage / 5,
            "a group that runs is under full CPU pressure",
        ),
        (
            about(State::IoFull, 1),
            "a thread that waits for I/O is not under I/O pressure",
        ),
        (
            about(State::MemFull, 2),
            "a stalled thread is not under full memory pressure",
        ),
        (
            about(State::MemSome, 2),
            "a stalled thread is not under memory pressure",
        ),
        (
            about(State::NonIdle, 5),
            "the group is not busy as long as its threads",
        ),
    ];
    Ok(times
        .into_iter()
        .try_for_each(|(is_so, what)| check(is_so, what)))
}

/// Two threads of a group that one timer interrupt wakes on an idle CPU,
/// where the one that woke second runs first: the other is under CPU
/// pressure while it waits.
fn pressure_idle_wakes() -> TestResult {
    use ::pressure::State;

    let cpu = percpu::online().iter().last().unwrap_or(0);
    let group = Group::new(u64::MAX - 3, None);
    let place = Some(Place {
        group: group.clone(),
        weighed: None,
    });
    // When the two wake, on the monotonic clock; zero until it is set.
    let at = Arc::new(AtomicU64::new(0));
    let late = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (at, late) = (at.clone(), late.clone());
        tasks.push(join.spawn_on(CpuSet(1 << cpu), move || {
            let deadline = loop {
                match at.load(Ordering::Acquire) {
                    0 => sched::sleep(Duration::from_millis(1)),
                    at => break time::Instant::from_nanos(at),
                }
            };
            late.fetch_or(time::now() >= deadline, Ordering::Relaxed);
            sched::sleep_until(deadline);
            let end = time::now() + STAGE;
            while time::now() < end {
                black_box(0);
            }
            Ok(())
        })?);
    }
    // Sleepers with one deadline wake in the order of their ids.
    let second = tasks
        .iter()
        .max_by_key(|task| task.id())
        .expect("two tasks");
    set_policy(second, Policy::Fifo, 10);
    for task in &tasks {
        sched::set_place(task, place.clone());
    }
    let read = || pressure::read(Some(&group), cpu, time::now().as_nanos());
    let start = read();
    let deadline = time::now() + Duration::from_millis(100);
    at.store(deadline.as_nanos(), Ordering::Release);
    join.wait(2)?;
    let counts = || {
        let now = time::now().as_nanos();
        percpu::all().any(|cpu| pressure::read(Some(&group), cpu.id, now).tasks != [0; 4])
    };
    let mut waits = 0;
    while counts() && waits < 100 {
        sched::sleep(Duration::from_millis(1));
        waits += 1;
    }
    let some = read().time(State::CpuSome) - start.time(State::CpuSome);
    group.retire();
    check(
        !late.load(Ordering::Relaxed),
        "a thread began to sleep after the deadline",
    )?;
    if !pressure::kept() {
        return Ok(());
    }
    let stage = STAGE.as_nanos() as u64;
    check(
        some >= stage * 8 / 10,
        "a thread that waits behind the one that woke after it is not under CPU pressure",
    )
}

/// A thread asleep waiting for I/O is blocked in Linux's `D` state, and
/// counts among the tasks that `procs_blocked` and the load averages take
/// in, until it wakes.
fn io_waits_count() -> TestResult {
    let asleep = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let task = {
        let asleep = asleep.clone();
        join.spawn_on(CpuSet::ALL, move || {
            sched::io_wait(|| {
                asleep.store(true, Ordering::Release);
                sched::sleep(SLEEP_LIMIT);
            });
            Ok(())
        })?
    };
    while !asleep.load(Ordering::Acquire) {
        sched::sleep(Duration::from_millis(1));
    }
    // Kernel threads are not preempted: it blocks before another CPU
    // sees much of this.
    sched::sleep(Duration::from_millis(10));
    let blocked = matches!(task.state(), sched::State::Blocked) && task.waits_for_io();
    let counted = sched::load::tasks().waiting_for_io;
    join.wait(1)?;
    check(blocked, "a thread asleep waiting for I/O is not in D state")?;
    check(
        !task.waits_for_io(),
        "a thread that woke from I/O still waits for it",
    )?;
    check(
        !pressure::kept() || counted >= 1,
        "a thread asleep waiting for I/O is not counted as blocked",
    )
}

/// The time a CPU has nothing to run while a thread that went to sleep there
/// waits for I/O is its own, and stops with that thread's wait.
fn disk_wait_time() -> TestResult {
    let last = percpu::online().iter().last().unwrap_or(0);
    let cpu = percpu::get(last).ok_or("no such CPU")?;
    let waited = |io: bool| {
        let before = sched::cpu_times(cpu).iowait;
        let join = Join::new();
        join.spawn_on(CpuSet(1 << last), move || {
            match io {
                true => sched::io_wait(|| sched::sleep(SLEEP_LIMIT)),
                false => sched::sleep(SLEEP_LIMIT),
            }
            Ok(())
        })?;
        join.wait(1)?;
        Ok(sched::cpu_times(cpu).iowait - before)
    };
    let half = SLEEP_LIMIT.as_nanos() as u64 / 2;
    check(waited(true)? > half, "a wait for I/O is not the CPU's too")?;
    check(waited(false)? < half, "a sleep counts as a wait for I/O")
}

/// What a kernel timer does counts as deferred work of its interrupt, and
/// not as time of the CPU with a task or without one.
fn interrupt_time() -> TestResult {
    const WORK: Duration = Duration::from_millis(20);
    struct Spin;
    impl Expiry for Spin {
        fn expire(self: Arc<Self>, _: TimerKey) {
            let end = time::now() + WORK;
            while time::now() < end {
                core::hint::spin_loop();
            }
        }
    }
    let join = Join::new();
    // On one CPU, as it asks for that one's times.
    join.spawn_on(CpuSet(1), || {
        let cpu = percpu::this();
        let work = WORK.as_nanos() as u64;
        // The clock counts until a thread gives the CPU away. So what the host
        // took from this one before the first look comes to the rest, which is
        // too much now and then. Work that counts twice is too much each time.
        for _ in 0..5 {
            let (before, start) = (sched::cpu_times(cpu), time::now());
            timer::arm(start + Duration::from_millis(10), Arc::new(Spin));
            sched::sleep(SLEEP);
            sched::sleep(Duration::from_millis(1));
            let after = sched::cpu_times(cpu);
            let passed = time::now().saturating_duration_since(start).as_nanos() as u64;
            let deferred = after.softirq - before.softirq;
            check(
                deferred >= work * 9 / 10,
                "the work of a timer does not count as deferred",
            )?;
            check(
                after.irq - before.irq < work,
                "the work of a timer counts as its handler's",
            )?;
            let rest = after.idle + after.iowait + after.busy().total()
                - (before.idle + before.iowait + before.busy().total());
            if rest <= passed + work / 2 {
                return Ok(());
            }
        }
        Err("the time of an interrupt counts twice")
    })?;
    join.wait(1)
}

/// Computes for `length`.
fn spin(length: Duration) {
    let end = time::now() + length;
    while time::now() < end {
        core::hint::spin_loop();
    }
}

/// The host takes this CPU for `length`, and says so at once if `tells`, or
/// only when it gives it back. Returns the nanoseconds it took.
fn rob(length: Duration, tells: bool) -> u64 {
    let lock = IrqSpinLock::new(());
    let _masked = lock.lock();
    let start = time::now();
    plant::off(tells);
    spin(length);
    let stolen = time::now().saturating_duration_since(start).as_nanos() as u64;
    plant::stolen(stolen);
    plant::off(false);
    stolen
}

/// Time that the host took is not the thread's that ran, nor its group's, nor
/// the CPU's, and is not taken off what the group may use.
fn stolen_time() -> TestResult {
    plant::areas();
    let group = Group::new(u64::MAX - 5, None);
    group.configure(Settings {
        shares: Settings::DEFAULT.shares,
        limit: Limit {
            quota: Some(100_000),
            period: 1_000_000,
        },
    });
    let join = Join::new();
    let within = group.clone();
    join.spawn_on(CpuSet(1), move || {
        let place = Place {
            group: within.clone(),
            weighed: Some(within.clone()),
        };
        sched::set_place(&sched::current(), Some(place));
        let result = robbed_within(&within);
        // However it went: no task is in a group that goes.
        sched::set_place(&sched::current(), None);
        result
    })?;
    let result = join.wait(1);
    group.retire();
    result
}

/// `stolen_time` for the calling thread, which is in `group`.
fn robbed_within(group: &Arc<Group>) -> TestResult {
    const ROBBERIES: usize = 4;
    const ROBBERY: Duration = Duration::from_millis(50);
    const SLACK: u64 = 2_000_000;
    let (task, cpu) = (sched::current(), percpu::this());
    (0..ROBBERIES).for_each(|_| _ = rob(ROBBERY, true));
    sched::yield_now();
    check(
        group.has_time_here(),
        "stolen time is taken off what a group may use",
    )?;
    let nanos = |from: Instant| time::now().saturating_duration_since(from).as_nanos() as u64;
    let charged = || (group.time().ran, sched::cpu_times(cpu).busy().total());
    let (first, told) = (time::now(), sched::stolen(cpu));
    // This charges the thread, so the time before `first` is not in what comes.
    // Nobody else runs here from then on.
    set_policy(&task, Policy::Fifo, 99);
    let (group_ran, cpu_ran) = charged();
    let (before, start) = (task.time().ran, time::now());
    let planted: u64 = (0..ROBBERIES)
        .map(|_| {
            spin(Duration::from_millis(3));
            rob(ROBBERY, true)
        })
        .sum();
    let least = nanos(start);
    let ran = task.time().ran - before;
    // So does this.
    sched::set_place(&task, None);
    let (group_after, cpu_after) = charged();
    let (most, told) = (nanos(first), sched::stolen(cpu) - told);
    check(told >= planted, "the CPU does not count what was stolen")?;
    check(
        ran + told + SLACK >= least,
        "a thread lost time that was not stolen",
    )?;
    let fits = |ran: u64| ran + planted <= most + SLACK;
    check(fits(ran), "stolen time counts as the thread's")?;
    check(
        fits(group_after - group_ran),
        "stolen time counts as the group's",
    )?;
    check(fits(cpu_after - cpu_ran), "stolen time counts as the CPU's")
}

/// Time that the host took while the CPU had nothing to run is not idle time.
fn stolen_idle_time() -> TestResult {
    const STOLEN: Duration = Duration::from_millis(20);
    /// Once the CPU did nothing else, one is enough.
    const TRIES: usize = 20;
    struct Rob;
    impl Expiry for Rob {
        fn expire(self: Arc<Self>, _: TimerKey) {
            plant::stolen(STOLEN.as_nanos() as u64);
        }
    }
    plant::areas();
    let join = Join::new();
    join.spawn_on(CpuSet(1), || {
        let cpu = percpu::this();
        let idle = || {
            let times = sched::cpu_times(cpu);
            times.idle + times.iowait
        };
        // The time that is planted did not pass. If the CPU was charged for a
        // thread less than that ago, the rest counts as a sleep of the host.
        let is_left_out = || {
            let (start, before) = (time::now(), idle());
            timer::arm(start + STOLEN * 2, Arc::new(Rob));
            sched::sleep(STOLEN * 3);
            let idle = idle() - before;
            let passed = time::now().saturating_duration_since(start).as_nanos() as u64;
            idle + STOLEN.as_nanos() as u64 <= passed
        };
        check(
            (0..TRIES).any(|_| is_left_out()),
            "stolen time counts as idle",
        )
    })?;
    join.wait(1)
}

/// Another CPU looks at what a thread spent, and may charge it, while the host
/// has the thread's CPU. The clock of the thread never goes back, and has
/// none of the stolen time in the end, whether or not the host said at once
/// that it took the CPU.
fn stolen_time_from_outside() -> TestResult {
    const ROBBERY: Duration = Duration::from_millis(30);
    let last = percpu::online().iter().last().unwrap_or(0);
    if last == 0 {
        return Ok(());
    }
    let is_planted = plant::areas();
    for (tells, charges) in [(true, true), (false, true), (false, false)] {
        let looks = Arc::new(AtomicBool::new(false));
        let over = Arc::new(AtomicBool::new(false));
        let join = Join::new();
        let (looked, ends) = (looks.clone(), over.clone());
        let task = join.spawn_on(CpuSet(1 << last), move || {
            let task = sched::current();
            while !looked.load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
            let (start, before) = (time::now(), task.time().ran);
            let stolen = rob(ROBBERY, tells);
            // What it was charged too much comes off this.
            spin(ROBBERY * 2);
            let ran = task.time().ran - before;
            let passed = time::now().saturating_duration_since(start).as_nanos() as u64;
            ends.store(true, Ordering::Release);
            check(
                ran + stolen <= passed + stolen / 4,
                "stolen time that another CPU charged stays the thread's",
            )
        })?;
        join.spawn_on(CpuSet(1), move || {
            let mut shown = 0;
            let mut nice = 0;
            looks.store(true, Ordering::Release);
            while !over.load(Ordering::Acquire) {
                let ran = task.time().ran;
                check(ran >= shown, "the clock of a thread went back")?;
                shown = ran;
                if !charges {
                    continue;
                }
                let was_off = plant::is_off(last);
                let charged = task.time_charged().ran;
                // Another weight has the CPU charge the thread.
                nice ^= 1;
                let set = sched::set_scheduling(&task, |now| Ok(Scheduling { nice, ..now }));
                set.expect("any change is fine");
                let more = task.time_charged().ran - charged;
                check(
                    more == 0 || !(is_planted && was_off && plant::is_off(last)),
                    "a CPU that is off its host is charged from outside",
                )?;
            }
            Ok(())
        })?;
        join.wait(2)?;
    }
    Ok(())
}
