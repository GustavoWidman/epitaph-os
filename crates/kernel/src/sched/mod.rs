//! Kernel threads and the per-CPU scheduler.
//!
//! Kernel code is not preempted. The timer sets `need_resched` when a time
//! slice ends, and so does a wakeup of a task that is to run before the one
//! the CPU runs; a task switches when it blocks, yields or exits, and on its
//! way back to user space.
//!
//! Each CPU has its own run queue under its own lock, and pops only its
//! own. A woken task goes back to the CPU it ran on last unless that CPU is
//! busy and another is idle. An idle CPU steals a runnable task from the
//! back of another CPU's queue before it waits for one. A CPU that queues
//! work for another sends it a reschedule IPI if that one halted, or is to
//! switch sooner than its timer comes.
//!
//! A task's stack is in use from the switch to it until the switch away
//! has finished, which `on_cpu` marks; a CPU about to run a task another
//! CPU has just left waits for that to clear. Lock order: a task's
//! `wake_lock`, then one CPU's scheduler lock; no code holds two scheduler
//! locks.

mod attempt;
mod cputime;
mod group;
mod idle;
pub mod load;
pub mod locks;
mod policy;
pub mod pressure;
pub(crate) mod report;
pub(crate) mod stolen_time;
mod task;
pub mod timer;
mod wait;

use alloc::{boxed::Box, sync::Arc};
use core::{
    hint::{black_box, spin_loop},
    ptr,
    sync::atomic::{fence, AtomicU64, Ordering},
    time::Duration,
};

pub use attempt::{attempt, may_wait, patiently};
pub use cputime::{
    context_switches, cpu_times, queue_times, stolen, QueueTimes, Sample, Split, Sum, TICK,
};
pub use group::{set_place, Group, Kept, Place, Throttling};
pub use idle::idle;
pub(crate) use idle::Idle;
#[cfg(feature = "ktest")]
pub(crate) use idle::{find_host_busy, gate, is_host_busy, quiet, unheard, EMPTY_HALTS, KICKS};
pub use policy::{lend, round, set_scheduling, ROUND_MS, USUAL_ROUND_MS};
pub use pressure::{io_wait, memory_stall};
use task::Marks;
pub use task::{State, Switches, Task, TaskId};
pub use wait::WaitQueue;

use ::{
    cgroup::cpu::{RunQueue, LOOKS_AT},
    sched::{sleepers::Sleepers, Policy, Rank, Stolen},
};

use crate::{
    arch::{Arch, Context, Cpu, CurrentArch, Platform, User},
    mm::{
        frame::Purpose,
        paging::MapError,
        stack::{KernelStack, LARGE_STACK_PAGES, TASK_STACK_PAGES},
        tlb,
    },
    percpu::{self, CpuSet, PerCpu, MAX_CPUS},
    perf,
    process::{rest, Thread},
    profile, smp,
    sync::{self, IrqSpinLockGuard},
    time::{self, Instant},
};

/// How long an ordinary task runs before the CPU looks for the one that is
/// furthest behind, which may be the same.
pub const SLICE: Duration = Duration::from_millis(4);
/// The slice of a task that gives way to all others.
const SHORT_SLICE: Duration = Duration::from_millis(1);
/// How long an ordinary task runs at the least before another that wakes up
/// takes its CPU, so that those who wake each other do not spend their time
/// on switches. One that is as far behind as this does not wait if the other
/// computes: it is owed more than that one would have yet. But one that gives
/// nobody anything to do, such as a program that only takes in what comes, has
/// as much done if it gets that in larger pieces, so it waits every time but
/// the first in as long as this.
pub(crate) const GUARD: Duration = Duration::from_micros(500);

/// How many ticks a busy CPU lets pass before it looks for work to take from
/// a busier one.
const BALANCE_TICKS: u32 = 4;

/// An ordinary task that waits for this long at a time, not counting what the
/// host takes, has less of a CPU than it could use, although it may sleep in
/// between. So others take it as they do those that never sleep. It is more
/// than two slices: a CPU with room for what it has to do keeps nobody waiting
/// behind two others that use up theirs.
pub(crate) const STARVES: Duration = Duration::from_millis(10);

/// The CPUs whose current task is their idle task, less those that were sent
/// a task since.
static IDLE: AtomicU64 = AtomicU64::new(0);

/// One CPU's scheduling state, under its lock in the per-CPU block.
pub(crate) struct CpuSched {
    /// The number of the CPU.
    id: usize,
    queue: RunQueue<Group, Task>,
    realtime: policy::Realtime,
    /// By when each has to be up, with the time from which it may be.
    sleepers: Sleepers<Task>,
    timers: timer::Timers,
    /// Groups that got time back which another CPU waits for.
    starving: group::Told,
    /// When this CPU switched to the current task from another.
    began: Instant,
    /// When the current task's slice ends. It matters only while another
    /// task is waiting in the queue.
    slice_end: Option<Instant>,
    idle: Option<Arc<Task>>,
    /// The task this CPU just switched away from, held until the next one
    /// runs on its own stack.
    previous: Option<Arc<Task>>,
    /// A runnable task switched away from because it may no longer run
    /// here, to queue elsewhere once its stack is free.
    leaving: Option<Arc<Task>>,
    /// When this CPU last switched tasks, or last charged the one it runs.
    switched_at: Instant,
    times: cputime::CpuTimes,
    /// Nanoseconds of interrupts that `times` leaves out.
    served: u64,
    /// What the host took that nobody is charged for.
    stolen: Stolen,
    /// The tasks asleep that wait for a disk and went to sleep here.
    disk_waits: u32,
    /// The waits that ended on this CPU: nanoseconds and number.
    waited: u64,
    arrivals: u64,
    /// The switches from one task to another, the idle one included.
    switches: u64,
    /// Events of `perf_event_open` count what every task does here.
    is_counted: bool,
    /// When the next tick is due. It stays as it is from one task to the
    /// next, and goes out when it finds the CPU idle.
    tick: Option<Instant>,
    /// The ticks that hit a task.
    ticks: u32,
    /// When a group of the current task has no time left to run it.
    runs_out: Option<Instant>,
    /// When the timer interrupt will come.
    armed: Instant,
}

impl CpuSched {
    pub(crate) const fn new(id: usize) -> Self {
        Self {
            id,
            queue: RunQueue::new(id as u32),
            realtime: policy::Realtime::new(),
            // SAFETY: a CPU has one scheduler, and no other has its number.
            sleepers: unsafe { Sleepers::new(id) },
            timers: timer::Timers::new(),
            starving: group::Told::new(),
            began: Instant::from_nanos(0),
            slice_end: None,
            idle: None,
            previous: None,
            leaving: None,
            switched_at: Instant::from_nanos(0),
            times: cputime::CpuTimes::ZERO,
            served: 0,
            stolen: Stolen::NONE,
            disk_waits: 0,
            waited: 0,
            arrivals: 0,
            switches: 0,
            is_counted: false,
            tick: None,
            ticks: 0,
            runs_out: None,
            armed: Instant::NEVER,
        }
    }

    /// Lets others see how many ordinary tasks wait on `cpu`, whose state
    /// this is, and where else one of them may run.
    ///
    /// What a CPU sees of that without the lock may be old, but one that goes
    /// idle does not miss a task for good. It puts itself on the list of idle
    /// CPUs, passes the lock of every CPU ([`IrqSpinLock::pass`]) and looks
    /// again before it halts. Who queued a task or changed the CPUs of one
    /// that waits stores this with the lock held, lets go of it, and then
    /// looks at the list. So either it finds the CPU there and wakes it,
    /// or it looked before the CPU was there: then it had the lock when the CPU
    /// passed it, or let go of it earlier, and the CPU sees what it stored.
    #[inline]
    fn show(&self, cpu: &PerCpu) {
        let waiting = self.queue.len() as u32;
        if cpu.waiting.load(Ordering::Relaxed) != waiting {
            cpu.waiting.store(waiting, Ordering::Relaxed);
        }
        let reach = self.queue.reach();
        // Nobody asks for it if none waits.
        if waiting != 0 && cpu.reach.load(Ordering::Relaxed) != reach {
            cpu.reach.store(reach, Ordering::Relaxed);
        }
    }

    /// The CPUs that may take a task which waits here if they are idle.
    #[inline]
    fn reach(&self) -> CpuSet {
        match self.realtime.is_empty() {
            true => CpuSet(self.queue.reach()),
            false => CpuSet::ALL,
        }
    }

    fn is_idle(&self, task: *const Task) -> bool {
        self.idle
            .as_ref()
            .is_some_and(|idle| ptr::eq(Arc::as_ptr(idle), task))
    }

    /// When the timer interrupt has something to do next.
    fn next_deadline(&self) -> Instant {
        let slice = self.slice_end.filter(|_| self.waits());
        let sleeper = self.sleepers.first();
        // Each switch asks, so without a branch for each.
        [
            slice,
            sleeper.map(|due| due.by),
            self.timers.next(),
            self.starving.since(),
            self.tick,
            self.runs_out,
            profile::next_sample(),
        ]
        .map(|deadline| deadline.unwrap_or(Instant::NEVER))
        .into_iter()
        .fold(Instant::NEVER, Instant::min)
    }

    /// Makes sure that the timer interrupt of this CPU, whose state this
    /// is, comes by the next deadline. One that comes earlier stays armed:
    /// it finds nothing due and arms the next, which is cheaper than
    /// setting the timer at each switch.
    fn arm(&mut self) -> Timer {
        let next = self.next_deadline();
        let comes_late = self.armed > next;
        if comes_late {
            self.armed = next;
        }
        Timer(comes_late.then_some(next))
    }
}

/// When the timer of the calling CPU is to come, which it sets once it has let
/// go of its scheduler's lock and before it takes interrupts again. An
/// interrupt handler might set it to come earlier, and this would undo that.
/// Another CPU that reads `armed` meanwhile can rely on it, as nothing keeps
/// this one from setting the timer.
///
/// To set it makes a virtual CPU leave the guest, and a busy host may run
/// something else before it comes back. Everyone would wait who wants the lock.
#[must_use]
struct Timer(Option<Instant>);

impl Timer {
    #[inline]
    fn set(self) {
        if let Some(at) = self.0 {
            CurrentArch::arm_timer(at);
        }
    }
}

/// Lets go of the scheduler of the calling CPU, whose timer comes by its next
/// deadline.
fn let_go(mut sched: IrqSpinLockGuard<CpuSched>) {
    let timer = sched.arm();
    sched.release_then(|| timer.set());
}

/// Makes the thread running this the CPU's idle task. `idle` continues it.
pub fn init_cpu() {
    let cpu = percpu::this();
    let idle = Arc::new(Task::bootstrap("idle", cpu.id));
    timer::init_cpu(cpu);
    {
        let mut sched = cpu.sched.lock();
        sched.idle = Some(idle.clone());
        sched.switched_at = time::now();
    }
    cpu.current
        .store(Arc::into_raw(idle).cast_mut(), Ordering::Release);
    IDLE.fetch_or(1 << cpu.id, Ordering::AcqRel);
}

/// The task running on this CPU.
#[inline(always)]
pub fn current() -> Arc<Task> {
    let task = percpu::this().current.load(Ordering::Acquire);
    unsafe {
        Arc::increment_strong_count(task);
        Arc::from_raw(task)
    }
}

/// Runs `f` on the task running on this CPU, which is the caller, for less than
/// a reference to it costs.
///
/// `f` may block and go on elsewhere, and still has the right task: it runs on
/// that task's own stack, so whenever any of it runs, the task does, and what
/// runs is not freed. One that ends in `f` never comes back to it. The borrow
/// cannot get out of `f` to where that does not hold: `f` has to take one of
/// any lifetime, so neither what it returns nor what it leaves elsewhere can
/// have it in it. Who needs the task for longer takes [`current`].
#[inline(always)]
pub(crate) fn with_current<R>(f: impl FnOnce(&Task) -> R) -> R {
    let task = percpu::this().current.load(Ordering::Acquire);
    // SAFETY: the scheduler keeps the running task, and one that is blocked
    // in `f` comes back here.
    f(unsafe { &*task })
}

/// Whether the caller, which serves no interrupt, finds `bytes` of its stack
/// free. An interrupt takes few of them: for the registers that it saves, and for
/// the way to its own stack.
pub fn has_room(bytes: usize) -> bool {
    let here = 0u8;
    let here = core::ptr::from_ref(&here).addr();
    with_current(|task| task.stack_below(here)) >= bytes
}

/// Zeroes what the caller, which serves no interrupt, has free of its stack,
/// for one whose calls had secrets: parts of them stay in the frames of those,
/// and among the registers that an interrupt saved there. It leaves out the
/// last 3 KiB of the stack, and may leave out a word in each KiB, where the
/// compiler aligns the frame.
#[inline(never)]
pub fn wipe_stack() {
    const STEP: usize = 1024;
    let mut free = [0u8; STEP];
    ::random::wipe(&mut free);
    // It may look from above `free`, and an interrupt needs some too.
    if has_room(3 * STEP) {
        wipe_stack();
    }
    // A jump instead of the call would take the same bytes over and over.
    black_box(&free);
}

/// Starts a kernel thread running `body`, then `exit`.
pub fn spawn(
    name: &'static str,
    body: impl FnOnce() + Send + 'static,
) -> Result<Arc<Task>, MapError> {
    spawn_task(name, CpuSet::ALL, TASK_STACK_PAGES, body)
}

/// [`spawn`] on a stack of `LARGE_STACK_PAGES`.
pub fn spawn_large(
    name: &'static str,
    body: impl FnOnce() + Send + 'static,
) -> Result<Arc<Task>, MapError> {
    spawn_task(name, CpuSet::ALL, LARGE_STACK_PAGES, body)
}

/// Starts a kernel thread that runs only on `cpus`.
pub fn spawn_on(
    name: &'static str,
    cpus: CpuSet,
    body: impl FnOnce() + Send + 'static,
) -> Result<Arc<Task>, MapError> {
    spawn_task(name, cpus, TASK_STACK_PAGES, body)
}

/// What a task does for the rest of its life once its body has run: enter
/// user mode, or end. The body could do so itself, but nothing would free
/// what it holds then.
pub type Next = fn() -> !;

/// What a task does first.
type Body = Box<dyn FnOnce() -> Next + Send>;

/// A stack for a task with a user side.
pub fn user_stack() -> Result<KernelStack, MapError> {
    KernelStack::new(TASK_STACK_PAGES, Purpose::Contents)
}

/// Makes a task with a user side, which starts once it is passed to
/// `wake`. `body` runs in the kernel on the new task, on `stack`. Of `cpus`,
/// it gets those that the calling task may ask for, until [`grant`] says
/// otherwise. The `thread` is several KiB, which the caller is to have built in
/// a function that has returned.
pub fn new_user_task(
    name: &'static str,
    stack: KernelStack,
    thread: Box<Thread>,
    cpus: CpuSet,
    body: impl FnOnce() -> Next + Send + 'static,
) -> Arc<Task> {
    let mut task = bare_task(name, stack, Box::new(body));
    let new = Arc::get_mut(&mut task).expect("nobody else has the task");
    new.set_user(thread);
    let parent = current();
    task.inherit(&parent);
    task.store_cpus(cpus, parent.granted());
    task
}

fn spawn_task(
    name: &'static str,
    cpus: CpuSet,
    stack_pages: usize,
    body: impl FnOnce() + Send + 'static,
) -> Result<Arc<Task>, MapError> {
    let stack = KernelStack::new(stack_pages, Purpose::Kernel)?;
    let task = new_kernel_task(name, stack, cpus, body);
    report::remember(&task);
    wake(&task);
    Ok(task)
}

fn new_kernel_task(
    name: &'static str,
    stack: KernelStack,
    cpus: CpuSet,
    body: impl FnOnce() + Send + 'static,
) -> Arc<Task> {
    let body = Box::new(move || {
        body();
        exit as Next
    });
    let task = bare_task(name, stack, body);
    task.store_cpus(cpus, CpuSet::ALL);
    task
}

/// A task without a user side. It is never inlined: the compiler may build the
/// task on the stack and move it to where it stays, and the room for that,
/// several KiB, is taken only for as long as this runs.
#[inline(never)]
fn bare_task(name: &'static str, stack: KernelStack, body: Body) -> Arc<Task> {
    Arc::new(Task::new(
        name,
        percpu::this().id,
        stack,
        kernel_thread_entry,
        Box::into_raw(Box::new(body)) as usize,
    ))
}

extern "C" fn kernel_thread_entry(body: usize) -> ! {
    finish_switch();
    with_current(Task::begin);
    CurrentArch::cpu().enable_interrupts();
    let body = unsafe { Box::from_raw(body as *mut Body) };
    let next = body();
    next()
}

/// Ends the current kernel thread.
pub fn exit() -> ! {
    {
        let task = current();
        report::forget(&task);
        task.set_state(State::Dead);
    }
    schedule();
    unreachable!("a dead task was switched back in")
}

/// Whether the current task may give the CPU away and count on getting it back.
/// Not so between the mark that it blocks and its sleep: who made true what it
/// waits for may have looked for waiters before the mark, and wakes nobody.
pub(crate) fn may_give_way() -> bool {
    with_current(Task::state) != State::Blocked
}

/// Lets the other runnable tasks on this CPU go first that had no more than a
/// slice more than this one. Not for a task that [marked](may_give_way) itself
/// blocked.
pub fn yield_now() {
    debug_assert!(may_give_way(), "a task yields that is marked blocked");
    match with_current(Task::rank).is_realtime() {
        false => switch(true),
        true => policy::end_turn(),
    }
}

/// Yields if the time slice has run out. The caller may hold what others
/// wait for: a task whose control groups have no time left goes on once it is
/// its turn again, and stops in [`stop_if_starved`] later.
pub fn reschedule_if_needed() {
    let cpu = percpu::this();
    if cpu.need_resched.load(Ordering::Relaxed) {
        cpu.need_resched.store(false, Ordering::SeqCst);
        schedule();
    }
}

/// Stops the current task while the limits of its control groups leave it no
/// time, unless it is to end or `is_over` says that it has nothing left to
/// do. Who changes that has to wake it. The caller holds nothing that others
/// wait for, as this may take many periods of the group. It is on its way
/// back to user mode, or a thread that never goes there, between two pieces
/// of work.
pub fn stop_if_starved(is_over: impl Fn() -> bool) {
    let cpu = percpu::this();
    if cpu.starved.load(Ordering::Relaxed) {
        cpu.starved.store(false, Ordering::Relaxed);
        group::stop_while_starved(is_over);
    }
}

/// Whether the current task has to call [`before_user_mode`] first.
#[inline]
pub fn is_wanted_back() -> bool {
    let cpu = percpu::this();
    cpu.need_resched.load(Ordering::Relaxed) || cpu.starved.load(Ordering::Relaxed)
}

/// Gives others their turn, and stops while the task has no time to run. The
/// caller, on its way back to user mode, then looks again whether it may go. A
/// thread that is to rest with all others needs no time for that.
pub fn before_user_mode() {
    stop_if_starved(|| current().user().is_some_and(rest::is_due));
    reschedule_if_needed();
}

/// Does what a thread of the kernel is there for: waits for a piece of work
/// with `next` and does it with `work`, until `next` has no more to come.
/// Under load a piece is there at every look, for which nothing sleeps. So
/// others get the CPU here once the time slice is over, and a piece should
/// be short next to one.
pub fn serve<T>(mut next: impl FnMut() -> Option<T>, mut work: impl FnMut(T)) {
    loop {
        reschedule_if_needed();
        let Some(piece) = next() else {
            return;
        };
        work(piece);
    }
}

/// Makes a blocked task runnable. A task that is not blocked is left
/// alone, so a wakeup can arrive after the task stopped waiting; every
/// waiter re-checks what it waits for.
pub fn wake(task: &Arc<Task>) {
    rouse(task);
}

/// Wakes `task`, or if it runs on another CPU interrupts it, so that it
/// soon passes the way back to user mode. Nothing else may come up on that
/// CPU for as long as the task has it to itself.
pub fn interrupt(task: &Arc<Task>) {
    if rouse(task) {
        return;
    }
    let cpu = percpu::get(task.cpu()).expect("task belongs to a CPU that is not up");
    if ptr::eq(cpu, percpu::this()) {
        return;
    }
    // A task that is switched to after this lock is let go sees what the
    // caller changed.
    let running = {
        let _sched = cpu.sched.lock();
        ptr::eq(cpu.current.load(Ordering::Relaxed), Arc::as_ptr(task))
    };
    if running {
        smp::kick(cpu);
    }
}

/// Notes that the caller gave others something to do: it woke a task, or sent
/// a packet with something in it. What an interrupt does is no task's.
#[inline]
pub(crate) fn note_given() {
    if !crate::irq::on_stack() {
        with_current(Task::gives);
    }
}

/// Does what [`wake`] says; reports whether the task was blocked.
fn rouse(task: &Arc<Task>) -> bool {
    let roused = {
        let _kicks = smp::hold_kicks();
        rouse_locked(task)
    };
    if roused {
        note_given();
    }
    pressure::tell();
    roused
}

fn rouse_locked(task: &Arc<Task>) -> bool {
    let _waking = task.wake_lock.lock();
    // Orders the waker's change to what the task waits for before this
    // read of its state; `prepare_to_block` has the matching barrier.
    fence(Ordering::SeqCst);
    if task.state() != State::Blocked {
        return false;
    }
    let home = task.cpu();
    {
        let cpu = percpu::get(home).expect("task belongs to a CPU that is not up");
        let mut sched = cpu.sched.lock();
        let current = cpu.current.load(Ordering::Relaxed);
        if ptr::eq(current, Arc::as_ptr(task)) {
            // It has not switched away yet, and will not now.
            task.set_state(State::Running);
            return true;
        }
        let waited = task.waits_for_io();
        if waited || pressure::counts_asleep(task) {
            let now = time::now();
            if waited {
                // SAFETY: the current task stays the CPU's until it switches,
                // for which it needs the lock of this.
                sched.disk_answered(unsafe { &*current });
            }
            pressure::dequeued(home, task, now);
        }
    }
    let target = percpu::get(choose_cpu(task, home)).expect("chose a CPU that is not up");
    enqueue(target, task.clone());
    true
}

/// Where a woken task runs: the CPU it ran on last if that one is idle or
/// no other is, else an idle CPU, looking from this CPU on so that wakers
/// spread their tasks. If none is idle, one that is new or may not run where it
/// was goes to the [emptiest](emptiest).
fn choose_cpu(task: &Task, home: usize) -> usize {
    let allowed = task.affinity().intersect(percpu::online());
    let idle = CpuSet(IDLE.load(Ordering::Acquire)).intersect(allowed);
    if idle.contains(home) {
        return home;
    }
    let me = percpu::this().id;
    if let Some(cpu) = idle.first_from(me) {
        return cpu;
    }
    let is_ordinary = task.rank() == Rank::ORDINARY;
    if is_ordinary && !(task.has_begun() && allowed.contains(home)) {
        return emptiest(allowed).unwrap_or(me);
    }
    if !is_ordinary || policy::any_unusual() {
        return policy::lowest(allowed, home).map_or(me, |(cpu, _)| cpu);
    }
    home
}

/// The CPU of `allowed` with the fewest ordinary tasks to run, one with a
/// real-time task only if all have one, and first of all one whose task gives
/// way to any that comes, until one has. Of several it is the first from this CPU
/// on, so that those which start tasks at the same time do not all choose the
/// same one. What runs on this CPU, and most often is what starts the task,
/// does not count: it may soon wait for the task, and two that talk to each other
/// take less time on one CPU. So the task leaves only for a CPU with less to do.
///
/// This reads what each CPU shows of itself, without its lock, so it may be a
/// little old. Each write there costs the next look a cache miss, which is why
/// a task that wakes where it was does without.
#[cold]
fn emptiest(allowed: CpuSet) -> Option<usize> {
    let me = percpu::this().id;
    let cpus = allowed.iter().filter_map(percpu::get);
    let cpus = cpus.min_by_key(|cpu| {
        let rank = cpu.rank();
        let runs = u32::from(rank == Rank::ORDINARY && cpu.id != me);
        let away = (cpu.id + MAX_CPUS - me) % MAX_CPUS;
        let tasks = cpu.waiting.load(Ordering::Relaxed) + runs;
        // It is asked to switch by the first that comes, and may take a while.
        let gives_way = rank == Rank::IDLE && !cpu.need_resched.load(Ordering::Relaxed);
        (rank.is_realtime(), !gives_way, tasks, away)
    });
    cpus.map(|cpu| cpu.id)
}

/// How many tasks wait in `cpu`'s queues.
fn waiting(cpu: &PerCpu) -> usize {
    let sched = cpu.sched.lock();
    sched.queue.len() + sched.realtime.len()
}

/// Puts a runnable task in `cpu`'s queue, and tells that CPU if it has to
/// know: it is idle, or is to switch to the task sooner than its timer comes.
fn enqueue(cpu: &PerCpu, task: Arc<Task>) {
    let mut sched = cpu.sched.lock();
    let moment = sched.moment();
    let now = moment.now;
    task.set_cpu(cpu.id);
    task.set_state(State::Runnable);
    task.queued.wait(moment);
    let was_empty = !sched.waits();
    let (rank, running) = (task.rank(), cpu.rank());
    match (running == Rank::NOTHING, was_empty) {
        (true, true) => pressure::queued_on_idle(&task),
        (idle, _) => {
            if idle && pressure::kept() {
                // The task that woke this CPU need not be the one it runs first.
                if let Some(woke) = sched.find_waiting(pressure::uncounted) {
                    pressure::queued(cpu.id, woke, now);
                }
            }
            pressure::queued(cpu.id, &task, now);
        }
    }
    let allowed = task.affinity();
    let tell = if running == Rank::NOTHING {
        // The next task that wakes up goes to another one.
        idle::claim(cpu);
        sched.add(task);
        was_empty
    } else if rank == Rank::ORDINARY && running == Rank::ORDINARY {
        let ends = sched.slice_end.filter(|_| !was_empty);
        let switches = sched.meet_equal(cpu, task, moment);
        switches || sched.slice_end != ends && sched.slice_end < Some(sched.armed)
    } else {
        sched.add(task);
        rank != running && sched.meet(cpu, rank, running) || was_empty
    };
    sched.show(cpu);
    if ptr::eq(cpu, percpu::this()) {
        cpu.idle.tell();
        let_go(sched);
    } else {
        drop(sched);
        if tell {
            smp::kick(cpu);
        }
    }
    if running != Rank::NOTHING {
        // One may have run out of work since `cpu` was chosen.
        kick_idle_cpu(allowed);
    }
}

impl CpuSched {
    /// Queues the ordinary `task` on `cpu`, whose state this is and which runs
    /// another one. If `task` is further behind, it goes first: at once if
    /// that is by much, the other computes and [`Task::may_cut_in`] says so,
    /// else when the other has run for a while. Threads that only pass messages
    /// on would switch for each of them. Reports whether `task` goes first at
    /// once. The caller took the `moment` under the lock.
    fn meet_equal(&mut self, cpu: &PerCpu, task: Arc<Task>, moment: stolen_time::Moment) -> bool {
        // SAFETY: the current task stays the CPU's until it switches, for
        // which it needs the lock of this.
        let current = unsafe { &*cpu.current.load(Ordering::Relaxed) };
        let waits = task.scheduling().policy == Policy::Batch;
        self.charge(current, moment);
        let lag = self.add_next_to(current, &task);
        if lag < 0 || waits {
            return false;
        }
        let due = self.began + GUARD;
        let is_far_behind =
            Duration::from_nanos(lag as u64) >= GUARD && current.busy.load(Ordering::Relaxed);
        let cuts_in = due > moment.now && is_far_behind && task.may_cut_in(moment.now, GUARD);
        if cuts_in {
            task.cut_in.store(moment.now.as_nanos(), Ordering::Relaxed);
        }
        if cuts_in || due <= moment.now {
            cpu.ask_to_switch();
            return true;
        }
        #[cfg(feature = "ktest")]
        if is_far_behind {
            task.held_back.fetch_add(1, Ordering::Relaxed);
        }
        if self.slice_end.is_none_or(|end| due < end) {
            self.slice_end = Some(due);
        }
        false
    }
}

/// Marks the current task blocked; the next `schedule` switches away
/// unless a `wake` comes first. The full barrier orders the mark before
/// the task's next look at what it waits for, against a waker that changes
/// that and then reads the mark.
fn prepare_to_block(task: &Task) {
    task.set_state_fenced(State::Blocked);
}

/// Undoes `prepare_to_block` when the task found its condition after all.
fn cancel_block(task: &Task) {
    let _waking = task.wake_lock.lock();
    if task.state() == State::Blocked {
        task.set_state(State::Running);
    }
}

/// When a sleeper wakes. Of those that have to by the same time the oldest
/// task is first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Due {
    /// It has to be up by then.
    by: Instant,
    task: TaskId,
    /// It may be up from then on.
    from: Instant,
}

/// Has `task`, the caller, woken at `deadline`, or up to `slack` later along
/// with something else that is due then. Takes no memory.
fn fall_asleep(task: &Arc<Task>, deadline: Instant, slack: Duration) {
    // What it looks at before it sleeps may have it sleep as well. It looks
    // again after that, so that the other sleep is over.
    get_up(task);
    let due = Due {
        by: deadline + slack,
        task: task.id(),
        from: deadline,
    };
    let mut sched = percpu::this().sched.lock();
    sched.sleepers.push(task.clone(), due);
    let_go(sched);
}

/// Takes `task`, the caller, out of the sleepers of the CPU where it fell
/// asleep, unless that has woken it.
fn get_up(task: &Task) {
    if let Some(cpu) = task.sleeps.heap() {
        let cpu = percpu::get(cpu).expect("a sleeper's CPU is up");
        let left = cpu.sched.lock().sleepers.remove(task);
        drop(left);
    }
}

/// Blocks the current task until `deadline` on the monotonic clock.
pub fn sleep_until(deadline: Instant) {
    let task = current();
    while time::now() < deadline {
        prepare_to_block(&task);
        fall_asleep(&task, deadline, Duration::ZERO);
        schedule();
        get_up(&task);
    }
}

pub fn sleep(duration: Duration) {
    sleep_until(time::now() + duration);
}

/// Blocks the current task until `woken` holds, or `deadline` passes, and
/// reports whether `woken` held. A waker changes what `woken` reads, then
/// calls `wake` on the task; `woken` is checked again after the task is
/// marked blocked, so that wakeup is never lost.
pub fn sleep_until_woken(deadline: Option<Instant>, woken: impl FnMut() -> bool) -> bool {
    sleep_within(deadline, Duration::ZERO, woken)
}

/// [`sleep_until_woken`] for a sleep that may end up to `slack` later than
/// `deadline`, to spare an interrupt of its own.
pub fn sleep_within(
    deadline: Option<Instant>,
    slack: Duration,
    woken: impl FnMut() -> bool,
) -> bool {
    with_current(|task| sleep_as(task, deadline, slack, woken))
}

/// [`sleep_within`] for `task`, which is the caller.
fn sleep_as(
    task: &Task,
    deadline: Option<Instant>,
    slack: Duration,
    mut woken: impl FnMut() -> bool,
) -> bool {
    loop {
        if woken() {
            return true;
        }
        if deadline.is_some_and(|deadline| time::now() >= deadline) {
            return false;
        }
        #[cfg(feature = "ktest")]
        pause::come_to(pause::Point::Looked);
        prepare_to_block(task);
        #[cfg(feature = "ktest")]
        pause::come_to(pause::Point::Marked);
        if let Some(deadline) = deadline {
            fall_asleep(&current(), deadline, slack);
        }
        if woken() {
            cancel_block(task);
            get_up(task);
            return true;
        }
        schedule();
        get_up(task);
    }
}

/// Has something happen between the two looks of [`sleep_until_woken`], for a
/// test.
#[cfg(feature = "ktest")]
pub(crate) mod pause {
    use alloc::{boxed::Box, sync::Arc};
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::{current, Task};
    use crate::sync::IrqSpinLock;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Point {
        /// The task has found nothing and is not marked blocked.
        Looked,
        /// It is marked blocked and has not looked again.
        Marked,
    }

    type Event = Box<dyn FnOnce() + Send>;

    /// The address of the task to meet, or 0.
    static TASK: AtomicUsize = AtomicUsize::new(0);
    static EVENT: IrqSpinLock<Option<(Point, Event)>> = IrqSpinLock::new(None);

    /// Has `task` run `event` the next time that it comes to `point`.
    pub fn at(task: &Arc<Task>, point: Point, event: impl FnOnce() + Send + 'static) {
        *EVENT.lock() = Some((point, Box::new(event)));
        TASK.store(Arc::as_ptr(task).addr(), Ordering::SeqCst);
    }

    /// Drops an event whose point the task never came to.
    pub fn forget() {
        TASK.store(0, Ordering::SeqCst);
        let event = EVENT.lock().take();
        drop(event);
    }

    pub(super) fn come_to(point: Point) {
        if TASK.load(Ordering::Relaxed) != Arc::as_ptr(&current()).addr() {
            return;
        }
        let event = EVENT.lock().take_if(|(at, _)| *at == point);
        if let Some((_, event)) = event {
            TASK.store(0, Ordering::SeqCst);
            event();
        }
    }
}

/// The timer interrupt: sees to groups that got time back, runs due timers,
/// wakes due sleepers, ends the slice, ticks, rearms. `user` says whether it
/// came in user mode.
pub(crate) fn on_timer_interrupt(user: bool) {
    let cpu = percpu::this();
    let now = time::now();
    timer::run_due(now);
    loop {
        let due = {
            let mut sched = cpu.sched.lock();
            sched.sleepers.pop_if(|due| due.from <= now)
        };
        match due {
            Some(task) => wake(&task),
            None => break,
        }
    }
    let mut sched = cpu.sched.lock();
    // SAFETY: the current task stays this CPU's until it switches.
    let current = unsafe { &*cpu.current.load(Ordering::Relaxed) };
    let moment = sched.moment();
    let now = moment.now;
    let ticked = sched.tick(current, moment, user);
    if current.is_placed() {
        sched.charge(current, moment);
        sched.ration(cpu, current, now);
    }
    // A slice that ends while nothing waits ends once something does.
    if sched.slice_end.is_some_and(|end| end <= now) && sched.waits() {
        sched.slice_end = None;
        cpu.need_resched.store(true, Ordering::Relaxed);
    }
    sched.armed = Instant::NEVER;
    let balances = ticked && sched.ticks.is_multiple_of(BALANCE_TICKS);
    let_go(sched);
    if balances {
        balance(cpu);
    }
    if let (true, Some(thread)) = (ticked, current.user()) {
        thread.process().check_cpu_timers(current, thread);
    }
}

/// The reschedule IPI: serves TLB shootdowns and what this CPU left until it
/// holds no lock, rearms the timer for a queue that may have filled, and moves
/// the current task on if it may no longer run here.
pub(crate) fn on_kick() {
    percpu::this().idle.tell();
    tlb::poll();
    crate::mm::drain_if_asked();
    crate::mm::swap::deliver();
    crate::log::deliver();
    crate::console::port::deliver();
    rearm();
}

/// Looks again at what the calling CPU is to do about its current task, and
/// when.
pub(crate) fn rearm() {
    let cpu = percpu::this();
    let sched = cpu.sched.lock();
    let current = cpu.current.load(Ordering::Relaxed);
    profile::follow(sched.is_idle(current));
    if !sched.is_idle(current) && !unsafe { (*current).affinity() }.contains(cpu.id) {
        cpu.need_resched.store(true, Ordering::Relaxed);
    }
    let_go(sched);
    // The task this CPU runs may have got a lower rank.
    policy::pull(cpu);
}

/// Has every CPU set its timer anew, as the clock got faster than when
/// they did.
pub fn rearm_timers() {
    for cpu in percpu::online().iter().filter_map(percpu::get) {
        let mut sched = cpu.sched.lock();
        sched.armed = Instant::NEVER;
        if ptr::eq(cpu, percpu::this()) {
            let_go(sched);
        } else {
            drop(sched);
            smp::kick(cpu);
        }
    }
}

/// When a CPU has something to do next, if no task waits on any of them.
#[cfg(feature = "ktest")]
pub(crate) fn next_of_all() -> Option<Instant> {
    let mut cpus = percpu::online().iter().filter_map(percpu::get);
    let next = cpus.try_fold(Instant::NEVER, |next, cpu| {
        let sched = cpu.sched.lock();
        // The timer is not armed for a moment while a CPU sets it, and its
        // interrupt takes what is due before it runs that.
        let own = sched.next_deadline().min(sched.armed);
        (!sched.waits()).then(|| next.min(own))
    });
    next.filter(|&next| next != Instant::NEVER)
}

/// Has `task` run on those of `cpus` that its control group has, also when
/// that comes to have others. Reports whether it has one that is up; if not,
/// nothing changes.
pub fn set_affinity(task: &Task, cpus: CpuSet) -> bool {
    let _kicks = smp::hold_kicks();
    // Who wakes the task sees the new CPUs or is done, with the task in a
    // queue.
    let _waking = task.wake_lock.lock();
    let granted = task.granted();
    let some = cpus.intersect(granted).intersect(percpu::online());
    if some.is_empty() {
        return false;
    }
    if change_cpus(task, cpus, granted) {
        relocate(task);
    }
    true
}

/// Has `task` run only on `cpus`, which its control group has and which hold
/// a CPU that is up: on those it asked for, if there are any. Only one caller
/// at a time does this for a task.
pub fn grant(task: &Task, cpus: CpuSet) {
    if task.granted() == cpus {
        return;
    }
    let _kicks = smp::hold_kicks();
    let _waking = task.wake_lock.lock();
    if change_cpus(task, task.wish(), cpus) {
        relocate(task);
    }
}

/// Stores the CPUs of `task`, whose `wake_lock` the caller has, and reports
/// whether they are others than before. That is under the lock of the queue
/// that `task` may wait in, so that the queue always knows where it may go.
fn change_cpus(task: &Task, wish: CpuSet, granted: CpuSet) -> bool {
    loop {
        let cpu = percpu::get(task.cpu()).expect("task belongs to a CPU that is not up");
        let mut sched = cpu.sched.lock();
        // Another CPU may have taken it.
        if task.cpu() != cpu.id {
            continue;
        }
        let changes = task.store_cpus(wish, granted);
        if changes {
            sched.queue.rebind(task);
            sched.show(cpu);
        }
        return changes;
    }
}

/// Has every switch from or to `task` go through [`perf::switch`], or no more.
/// Returns the CPU that the task runs on: a switch there began before that, and
/// the next one is told of.
pub(crate) fn follow_task(task: &Task, follows: bool) -> Option<usize> {
    loop {
        let cpu = percpu::get(task.cpu()).expect("task belongs to a CPU that is not up");
        let _sched = cpu.sched.lock();
        // Another CPU may have taken it.
        if task.cpu() != cpu.id {
            continue;
        }
        task.set_mark(Marks::COUNTED, follows);
        let runs = ptr::eq(cpu.current.load(Ordering::Relaxed), task);
        return runs.then_some(cpu.id);
    }
}

/// [`follow_task`] for every switch on the CPU `cpu`, which is up.
pub(crate) fn follow_cpu(cpu: usize, follows: bool) {
    let cpu = percpu::get(cpu).expect("a CPU that is up");
    cpu.sched.lock().is_counted = follows;
}

/// Has `task`, whose affinity changed under its `wake_lock`, leave a CPU that
/// it may not run on. If it runs there, that is at its next switch, which the
/// CPU is told to make before it goes back to user mode. A queued one may be
/// stolen by a CPU it was not allowed on.
fn relocate(task: &Task) {
    let cpus = task.affinity();
    let cpu = percpu::get(task.cpu()).expect("task belongs to a CPU that is not up");
    // A CPU that switches from the task looks at its CPUs once it let go of its
    // lock. If it missed the new ones, the task waits there by now.
    cpu.sched.pass();
    if task.state() == State::Runnable {
        // An idle CPU it may run on takes it from the queue.
        kick_idle_cpu(cpus);
    }
    if cpus.contains(cpu.id) {
        return;
    }
    if ptr::eq(cpu, percpu::this()) {
        cpu.need_resched.store(true, Ordering::Relaxed);
    } else {
        smp::kick(cpu);
    }
}

/// Switches to the task that is furthest behind, or the idle task. What
/// happens to the current task follows its state: a running one goes to the
/// queue (and keeps the CPU if none is further behind), a blocked one waits
/// for `wake`, a dead one is reaped. A running task that may no longer run
/// here goes to a CPU it may run on.
fn schedule() {
    switch(false);
}

/// Does what [`schedule`] says. The current task `yields` if it would rather
/// have others run.
fn switch(yields: bool) {
    let interrupts = CurrentArch::cpu().disable_interrupts();
    sync::check_spinlocks();
    smp::check_kicks();
    let cpu = percpu::this();
    cpu.doorbells.release();
    let mut sched = cpu.sched.lock();
    cpu.need_resched.store(false, Ordering::Relaxed);

    let prev = cpu.current.load(Ordering::Relaxed);
    let prev_state = unsafe { (*prev).state() };
    let prev_idle = sched.is_idle(prev);
    let stays = prev_idle || unsafe { (*prev).affinity() }.contains(cpu.id);
    if prev_state == State::Running && stays && !sched.waits() {
        // A slice that is over stays so for the next task that comes.
        if !prev_idle && sched.slice_end.is_none() {
            sched.slice_end = Some(time::now());
        }
        drop(sched);
        CurrentArch::cpu().restore_interrupts(interrupts);
        return;
    }
    debug_assert!(prev_state != State::Runnable);
    debug_assert!(prev_state == State::Running || !prev_idle);

    // The CPU's reference to the current task moves to the queue (if it
    // stays runnable) and to `previous`.
    let prev = unsafe { Arc::from_raw(prev) };
    let moment = sched.moment();
    let now = moment.now;
    sched.charge(&prev, moment);
    if prev_state == State::Running && !prev_idle {
        prev.set_state(State::Runnable);
        if stays {
            if yields {
                sched.give_turn(&prev);
            }
            sched.requeue(prev.clone());
        } else {
            sched.leave(&prev).tell(&mut sched, now);
            sched.leaving = Some(prev.clone());
        }
    } else if !prev_idle {
        sched.leave(&prev).tell(&mut sched, now);
        prev.ends_run();
        if prev_state == State::Blocked && prev.waits_for_io() {
            sched.wait_for_disk();
        }
    }
    let next = match sched.realtime.is_empty() {
        true => sched.queue.pop(now.as_nanos()),
        false => sched.pick(now),
    };
    let next = match next {
        Some(next) => next,
        None => sched.idle.clone().expect("scheduler not initialized"),
    };
    next.set_state(State::Running);
    let next_idle = sched.is_idle(Arc::as_ptr(&next));
    if !next_idle && !next.affinity().contains(cpu.id) {
        // Stolen or queued before its affinity changed: it moves on at
        // its next switch.
        cpu.need_resched.store(true, Ordering::Relaxed);
    }
    sched.runs_out = None;
    cpu.starved.store(false, Ordering::Relaxed);
    if next.is_placed() {
        sched.ration(cpu, &next, now);
    }
    let (was, rank) = (cpu.rank(), next.rank());
    if rank != was {
        cpu.set_rank(was, rank);
    }
    let spreads = was.is_realtime() || !sched.realtime.is_empty();
    sched.slice_end = match rank == Rank::ORDINARY && !spreads {
        true => Some(now + SLICE),
        false => sched.unusual_slice(&next, now),
    };
    if !next_idle && sched.tick.is_none() {
        sched.tick = Some(now + TICK);
    }
    cpu.kernel_stack_top
        .store(next.kernel_stack_top(), Ordering::Relaxed);
    CurrentArch::set_kernel_stack(&cpu.arch, next.kernel_stack_top());
    #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
    crate::kcov::follow(cpu, &next);
    profile::follow(next_idle);
    let timer = sched.arm();
    sched.show(cpu);
    let reach = sched.reach();

    let goes_on = Arc::ptr_eq(&prev, &next);
    if !goes_on {
        let left = match prev_state {
            State::Running if stays => pressure::Left::Queued,
            State::Running => pressure::Left::Moved,
            State::Dead => pressure::Left::Died,
            _ => pressure::Left::Slept,
        };
        let (from, to) = (
            (!prev_idle).then_some(&*prev),
            (!next_idle).then_some(&*next),
        );
        pressure::switched(cpu.id, from, left, to, now);
        if prev_state == State::Running && !prev_idle {
            // Runnable still: it waits from now, here or on another CPU.
            prev.queued.wait(moment);
        }
        if !next_idle {
            sched.arrive(&next, moment);
        }
        sched.switches += 1;
    }
    // Under the lock, as whoever changes one of them then looks what runs.
    let is_counted =
        sched.is_counted || prev.has_mark(Marks::COUNTED) || next.has_mark(Marks::COUNTED);
    let save = prev.saved_sp();
    let next = Arc::into_raw(next);
    cpu.current.store(next.cast_mut(), Ordering::Relaxed);
    if goes_on {
        // It is still the one furthest behind.
        drop(sched);
        timer.set();
        drop(prev);
        CurrentArch::cpu().restore_interrupts(interrupts);
        return;
    }
    sched.began = now;
    prev.count_switch(prev_state != State::Running);
    sched.previous = Some(prev.clone());
    drop(sched);
    timer.set();
    if !reach.is_empty() {
        // Threads that no idle CPU may take wake none. `set_affinity` counts on
        // the look at the idle ones after the lock.
        kick_idle_cpu(reach);
    }
    if spreads {
        policy::spread(cpu);
    }

    let next = unsafe { &*next };
    // The CPU that ran `next` last may still be switching off its stack.
    while next.on_cpu.load(Ordering::Acquire) {
        tlb::poll();
        spin_loop();
    }
    next.on_cpu.store(true, Ordering::Relaxed);
    if is_counted {
        perf::switch(cpu, &prev, next);
    }
    switch_user_state(&prev, next);
    // Nothing may stay on a stack that a dead task never comes back to.
    drop(prev);

    unsafe { CurrentArch::switch(save, *next.saved_sp()) };

    finish_switch();
    CurrentArch::cpu().restore_interrupts(interrupts);
}

/// Wakes an idle CPU of `cpus`, which then steals from a queue that has
/// work waiting.
fn kick_idle_cpu(cpus: CpuSet) {
    let me = percpu::this().id;
    let idle = IDLE.load(Ordering::Acquire) & cpus.0 & !(1 << me);
    if idle != 0 {
        if let Some(cpu) = percpu::get(idle.trailing_zeros() as usize) {
            #[cfg(feature = "ktest")]
            idle::KICKS[me].fetch_add(1, Ordering::Relaxed);
            idle::claim(cpu);
            smp::kick(cpu);
        }
    }
}

/// How often each CPU still had the registers of the thread that it switched
/// to.
#[cfg(feature = "ktest")]
pub(crate) static KEPT: [AtomicU64; percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; percpu::MAX_CPUS];

/// Parks the user registers of `prev` and loads those of `next`, and
/// makes the CPU translate `next`'s user addresses. A kernel thread keeps
/// whatever address space the CPU has. The kernel leaves FPU, SIMD and TLS
/// registers as it finds them, so they can change before the stack does, and
/// a thread that comes back after kernel threads alone finds its own there.
/// Whatever else writes one of them has to call `Held::forget`.
fn switch_user_state(prev: &Task, next: &Task) {
    let cpu = percpu::this();
    if let Some(thread) = prev.user() {
        // SAFETY: only this function touches the context of a thread, and its
        // memory is of no other until the thread is gone.
        unsafe { CurrentArch::update_user_context(thread.context()) };
        thread.parked.leave(cpu.id);
        if thread.trace().disarm() {
            // It puts its breakpoints back on its way to user mode.
            thread.notify();
        }
    }
    if let Some(thread) = next.user() {
        // No task gets the number of another. The one that ran `next` last
        // wrote where that was before it cleared `on_cpu`.
        let has_registers = cpu
            .registers
            .take(cpu.id, next.id().as_u64(), &thread.parked);
        if has_registers {
            #[cfg(debug_assertions)]
            assert!(
                // SAFETY: as above.
                CurrentArch::has_user_context(unsafe { &*thread.context() }),
                "a thread would go on with registers that are not its own"
            );
            #[cfg(feature = "ktest")]
            KEPT[cpu.id].fetch_add(1, Ordering::Relaxed);
        } else {
            // SAFETY: as above.
            unsafe { CurrentArch::restore_user_context(thread.context()) };
        }
        thread.activate_address_space();
        if thread.rseq.switched_in(cpu.id as u32) {
            thread.notify();
        }
    }
}

/// Runs on the new task's stack right after a switch, with interrupts
/// masked: frees the previous task's stack for other CPUs, or for good if
/// it died, and queues a task that had to leave this CPU.
fn finish_switch() {
    let (previous, leaving) = {
        let mut sched = percpu::this().sched.lock();
        (sched.previous.take(), sched.leaving.take())
    };
    if let Some(task) = previous {
        // Once `on_cpu` is clear, another CPU may run the task until it dies
        // there, on the stack that it frees by itself.
        let dead = task.state() == State::Dead;
        task.on_cpu.store(false, Ordering::Release);
        if dead {
            task.release_stack();
        }
    }
    if let Some(task) = leaving {
        let _kicks = smp::hold_kicks();
        let _waking = task.wake_lock.lock();
        let home = task.cpu();
        let target = percpu::get(choose_cpu(&task, home)).expect("chose a CPU that is not up");
        enqueue(target, task.clone());
    }
    pressure::tell();
}

/// The other CPUs that are up. Each CPU begins with the one after it, so that
/// those that look at the same time do not meet.
fn others(cpu: &PerCpu) -> impl Iterator<Item = &'static PerCpu> {
    let online = percpu::online();
    let next = cpu.id + 1;
    let ids = (next..next + MAX_CPUS - 1).map(|id| id % MAX_CPUS);
    ids.filter(move |&id| online.contains(id))
        .filter_map(percpu::get)
}

/// Takes a runnable task that may run on `cpu` from the back of another
/// CPU's queue. A task stays that waits for an idle CPU on the watch, which
/// is about to run it. One that halted takes longer to wake up than this CPU
/// does to run the task.
///
/// Many may wait there that may not run here. The lock is let go of after a few
/// of them each time, so that the CPU it is of does not wait for long.
fn steal(cpu: &PerCpu) -> Option<Arc<Task>> {
    let fits = |task: &Task| task.affinity().contains(cpu.id);
    for other in others(cpu) {
        let own = u32::from(other.idle.watches());
        let waiting = other.waiting.load(Ordering::Relaxed);
        // As many as go over all once, from wherever the last look ended.
        for _ in 0..=waiting.div_ceil(LOOKS_AT as u32) {
            let reach = CpuSet(other.reach.load(Ordering::Relaxed));
            if other.waiting.load(Ordering::Relaxed) <= own || !reach.contains(cpu.id) {
                break;
            }
            let mut sched = other.sched.lock();
            let Some(task) = sched.queue.steal(fits) else {
                sched.show(other);
                continue;
            };
            pressure::dequeued(other.id, &task, time::now());
            let starving = sched.give_back(&task);
            task.set_cpu(cpu.id);
            sched.show(other);
            drop(sched);
            starving.tell_here();
            return Some(task);
        }
    }
    None
}

/// Takes a task from the CPU that has the most to do, when that leaves this
/// one, `cpu`, with less than it, or else from the next. Only tasks that
/// keep a CPU busy count and move: one that wakes for a moment is nothing to
/// spread. Runs every few ticks, so that tasks that never sleep spread over the CPUs and the
/// weights of groups hold among those that compete on different ones.
///
/// A CPU whose lock is taken is left out until the next time. A hypervisor
/// may have stopped it with the lock held, and this one, whose interrupts are
/// masked, would stand still for as long.
///
/// A CPU that runs a real-time task has nothing to give to others: it takes
/// none, and any that waits there is better off here.
fn balance(cpu: &PerCpu) {
    if cpu.rank().is_realtime() {
        return;
    }
    let load = |cpu: &PerCpu, sched: &mut CpuSched| match sched.queue.load() {
        1.. if cpu.rank().is_realtime() => u64::MAX,
        load => load,
    };
    let own = cpu.sched.lock().queue.load();
    let mut loads = [0; MAX_CPUS];
    for other in others(cpu) {
        if let Some(mut sched) = other.sched.try_lock() {
            loads[other.id] = load(other, &mut sched);
        }
    }
    loop {
        let busiest = (0..MAX_CPUS).max_by_key(|&id| loads[id]).unwrap_or(0);
        let Some(other) = percpu::get(busiest).filter(|_| loads[busiest] > own) else {
            return;
        };
        let (taken, starving) = {
            let Some(mut sched) = other.sched.try_lock() else {
                loads[busiest] = 0;
                continue;
            };
            let room = load(other, &mut sched).saturating_sub(own);
            let fits = |task: &Task| task.affinity().contains(cpu.id);
            let taken = sched.queue.take_lighter(room, fits);
            sched.show(other);
            let starving = taken.as_ref().map(|task| {
                pressure::dequeued(other.id, task, time::now());
                let starving = sched.give_back(task);
                task.set_cpu(cpu.id);
                starving
            });
            (taken, starving.unwrap_or_default())
        };
        starving.tell_here();
        if let Some(task) = taken {
            let mut sched = cpu.sched.lock();
            pressure::queued(cpu.id, &task, time::now());
            sched.add(task);
            sched.show(cpu);
            let_go(sched);
            return;
        }
        loads[busiest] = 0;
    }
}
