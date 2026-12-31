use alloc::{boxed::Box, collections::VecDeque, sync::Arc};
use core::{
    array,
    cell::UnsafeCell,
    mem,
    sync::atomic::{
        fence, AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
    },
    time::Duration,
};

use ::{
    cgroup::cpu::Standing,
    cred::Cred,
    order::store_first,
    sched::{
        sleepers::{self, Sleeper},
        waiters::{Link, Waiter},
        Rank, Scheduling,
    },
    sorted::Turn,
    vfs::OpenFile,
};

use super::{
    cputime::{Counter, Queued, Shared},
    group::Place,
    pressure::Stalls,
    Due,
};
use crate::{
    arch::{Context, CurrentArch, TrapFrame},
    mm::stack::{self, KernelStack},
    percpu::{self, CpuSet},
    process::{Thread, COMM_LEN},
    profile::TaskWork,
    sync::IrqSpinLock,
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(u64);

impl TaskId {
    fn allocate() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Where a task is. A task makes itself `Blocked`; a waker makes it
/// `Runnable` again under its `wake_lock`, and a CPU's scheduler moves it
/// between `Runnable` and `Running` under that CPU's lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    /// Current on its CPU and in no run queue.
    Running,
    /// In its CPU's run queue, or being moved to another CPU's.
    Runnable,
    /// Waiting for `wake`. A task sets this on itself before it switches
    /// away, so a blocked task may still be current for a moment.
    Blocked,
    /// Exited. The stack is freed once the CPU has switched off it.
    Dead,
}

/// How often a task, or several, left a CPU to wait for something, and how
/// often to make room for another.
#[derive(Clone, Copy, Debug, Default)]
pub struct Switches {
    pub voluntary: u64,
    pub involuntary: u64,
}

/// What the CPUs a task may run on are worked out from. The scheduler has no
/// use for it, and it is as large as the longest cache line: a wakeup by
/// another CPU takes longer or less long by which fields of a [`Task`] share a
/// line, and this moves none of them within theirs.
struct Asked {
    /// The CPUs that somebody asked for, whether the task gets them or not.
    wish: AtomicU64,
    /// The CPUs of the task's control group; all for the root.
    granted: AtomicU64,
    _rest: [u64; 14],
}

const _: () = assert!(size_of::<Asked>() == 128);

impl Asked {
    fn new(wish: CpuSet) -> Asked {
        Asked {
            wish: AtomicU64::new(wish.0),
            granted: AtomicU64::new(CpuSet::ALL.0),
            _rest: [0; 14],
        }
    }
}

/// One schedulable thread: a kernel thread, or the kernel side of a user
/// thread. The top of every kernel stack is kept for the `TrapFrame` an
/// entry from user space saves there.
pub struct Task {
    id: TaskId,
    name: &'static str,
    /// The CPU whose run queue holds the task, or that runs it or ran it
    /// last.
    cpu: AtomicUsize,
    /// The CPUs the task may run on: those of `granted` that are in `wish`
    /// too, or all of `granted` if none is. It is worked out when one of the
    /// two changes, so that the scheduler reads this alone. The three change
    /// under the `wake_lock`.
    affinity: AtomicU64,
    asked: Asked,
    /// A [`Scheduling`]. It changes under the `wake_lock`.
    scheduling: AtomicU32,
    /// The [`Rank`] that gives the task, or the one it is lent if that is
    /// higher. It changes under the lock of the CPU the task is on.
    rank: AtomicU8,
    /// The [`Rank`] of the best real-time task that waits for a futex the
    /// task has, or [`Rank::NOTHING`]. It changes under the `wake_lock`.
    lent: AtomicU8,
    /// Where it is among the ordinary tasks of its control group.
    pub(super) standing: Standing,
    /// The nanoseconds the task has left before another of its real-time
    /// priority runs, which only `SCHED_RR` uses up.
    pub(super) turn: AtomicI64,
    /// Set while a CPU runs on the task's stack, from the switch to it
    /// until the switch away from it has finished; another CPU waits for
    /// it to clear before it switches to the task.
    pub(super) on_cpu: AtomicBool,
    /// Serializes wakeups of the task, so one waker decides where it goes.
    pub(super) wake_lock: IrqSpinLock<()>,
    state: AtomicU8,
    /// Set once the task has run. Until somebody wakes a new one, its state
    /// is [`State::Blocked`].
    has_begun: AtomicBool,
    /// The stack pointer `switch` saved; meaningful only while switched out.
    saved_sp: UnsafeCell<usize>,
    kernel_stack_top: usize,
    kernel_stack: IrqSpinLock<Option<KernelStack>>,
    /// Set when something the task watches for readiness announced a
    /// change; see `poll::block`.
    woken: AtomicBool,
    /// Set while the task sleeps in `poll::block` and will look at what it
    /// waits for again once it wakes.
    dozes: AtomicBool,
    /// Set while a call of the task's must not wait; see `sched::attempt`.
    pub(super) impatient: AtomicBool,
    /// The control group that requests to disks of a task without a user side
    /// count for, or 0; see `process::count_io_for`.
    pub io_group: AtomicU64,
    /// In how many scopes the task is where nobody pays for what it has the
    /// kernel allocate; see `cgroup::memory::ForAll`.
    for_all: AtomicU32,
    pub(super) time: Counter,
    /// Set for a kernel thread whose time in `/proc/stat` is that of deferred
    /// work.
    pub(super) deferred: AtomicBool,
    pub(super) shared: Shared,
    /// How often the task left its CPU because it had to wait, and because
    /// it was another's turn. Only the CPU that runs the task counts.
    waits: AtomicU64,
    turns: AtomicU64,
    /// Its waits in run queues.
    pub(super) queued: Queued,
    /// A tick found the task running since it last blocked. Changes under
    /// the lock of the CPU the task is on.
    pub(super) busy: AtomicBool,
    /// One of [`Starved`]. Changes under the lock of the CPU the task is on.
    pub(super) starved: AtomicU8,
    /// Whether it gave others something to do since it last woke up. Only the
    /// task itself writes it.
    gives: AtomicBool,
    /// Whether it did before it last went to sleep. Changes under the lock of
    /// the CPU the task is on, as does the next.
    gave: AtomicBool,
    /// When it last took a CPU that another was not done with.
    pub(super) cut_in: AtomicU64,
    /// How often it woke up far behind the one that runs, but had cut in too
    /// soon before to do it again.
    #[cfg(feature = "ktest")]
    pub(super) held_back: AtomicU64,
    /// Its place among those that wait for a lock; see `sched::locks`.
    link: Link<Task>,
    /// Its place in the queue that it waits in for a CPU.
    queue_place: sorted::Place<Task, Turn>,
    /// Its place among those that sleep until a time.
    pub(super) sleeps: sleepers::Place<Task, Due>,
    /// The control group the task is in, if not the root.
    place: IrqSpinLock<Option<Place>>,
    /// What a switch from or to the task has to see to. Each bit is one of
    /// [`Marks`], and changes under the lock of the CPU the task is on.
    marks: AtomicU8,
    /// What the task counts as in the pressure of its groups.
    pub(super) stalls: Stalls,
    pub(crate) work: TaskWork,
    /// Files that the task still has to close, while it closes one that kept
    /// them.
    closing: IrqSpinLock<Option<VecDeque<Arc<OpenFile>>>>,
    /// Whose rights it is about, if it is a kernel thread that does something
    /// for somebody.
    acts_for: IrqSpinLock<Option<Arc<Cred>>>,
    #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
    pub(crate) traced: crate::kcov::Traced,
    user: Option<Thread>,
}

// SAFETY: `saved_sp` is written by the CPU that switches away from the
// task, before it clears `on_cpu`, and read by the CPU that switches to it,
// after it has seen `on_cpu` clear.
unsafe impl Sync for Task {}

impl Waiter for Task {
    fn link(&self) -> &Link<Task> {
        &self.link
    }
}

// SAFETY: the place is the task's own.
unsafe impl Sleeper for Task {
    type Key = Due;

    fn place(&self) -> &sleepers::Place<Task, Due> {
        &self.sleeps
    }
}

// SAFETY: the place is the task's own.
unsafe impl sorted::Member for Task {
    type Key = Turn;

    fn place(&self) -> &sorted::Place<Task, Turn> {
        &self.queue_place
    }
}

impl cgroup::cpu::Task for Task {
    fn standing(&self) -> &Standing {
        &self.standing
    }

    fn shares(&self) -> u32 {
        cgroup::cpu::shares(self.nice())
    }

    fn is_busy(&self) -> bool {
        self.counts_as_busy()
    }

    fn gives_way(&self) -> bool {
        self.rank() == Rank::IDLE
    }

    #[inline]
    fn cpus(&self) -> u64 {
        self.affinity().0
    }
}

/// The bits of `Task::marks`.
pub(super) struct Marks;

impl Marks {
    /// There is a `place`, so that a task without one takes no lock to find
    /// out.
    pub const PLACED: u8 = 1 << 0;
    /// Events of `perf_event_open` count what the task does.
    pub const COUNTED: u8 = 1 << 1;
}

/// Whether a task had to [wait for long](super::STARVES) for a CPU: since it
/// last woke up, or before it last went to sleep. That holds until the next time
/// that it sleeps, as a balancer sees only tasks that wait, and a wait is over
/// when its length is known.
pub(super) struct Starved;

impl Starved {
    pub const NO: u8 = 0;
    pub const BEFORE: u8 = 1;
    pub const NOW: u8 = 2;
}

impl Task {
    pub(super) fn new(
        name: &'static str,
        cpu: usize,
        stack: KernelStack,
        entry: extern "C" fn(usize) -> !,
        arg: usize,
    ) -> Self {
        let top = stack.top();
        let below_frame = (top - size_of::<TrapFrame>()) & !15;
        let saved_sp = unsafe { CurrentArch::initial_frame(below_frame, entry, arg) };
        Self {
            id: TaskId::allocate(),
            name,
            cpu: AtomicUsize::new(cpu),
            affinity: AtomicU64::new(CpuSet::ALL.0),
            asked: Asked::new(CpuSet::ALL),
            scheduling: AtomicU32::new(Scheduling::DEFAULT.to_bits()),
            rank: AtomicU8::new(Rank::ORDINARY.to_bits()),
            lent: AtomicU8::new(Rank::NOTHING.to_bits()),
            standing: Standing::new(),
            turn: AtomicI64::new(super::round().as_nanos() as i64),
            on_cpu: AtomicBool::new(false),
            wake_lock: IrqSpinLock::new(()),
            state: AtomicU8::new(State::Blocked as u8),
            has_begun: AtomicBool::new(false),
            saved_sp: UnsafeCell::new(saved_sp),
            kernel_stack_top: top,
            kernel_stack: IrqSpinLock::new(Some(stack)),
            woken: AtomicBool::new(false),
            dozes: AtomicBool::new(false),
            impatient: AtomicBool::new(false),
            io_group: AtomicU64::new(0),
            for_all: AtomicU32::new(0),
            time: Counter::new(),
            deferred: AtomicBool::new(false),
            shared: Shared::default(),
            waits: AtomicU64::new(0),
            turns: AtomicU64::new(0),
            queued: Queued::new(),
            busy: AtomicBool::new(false),
            starved: AtomicU8::new(Starved::NO),
            gives: AtomicBool::new(false),
            gave: AtomicBool::new(false),
            cut_in: AtomicU64::new(0),
            #[cfg(feature = "ktest")]
            held_back: AtomicU64::new(0),
            link: Link::new(),
            queue_place: sorted::Place::new(),
            sleeps: sleepers::Place::new(),
            place: IrqSpinLock::new(None),
            marks: AtomicU8::new(0),
            stalls: Stalls::new(),
            work: TaskWork::new(),
            closing: IrqSpinLock::new(None),
            acts_for: IrqSpinLock::new(None),
            #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
            traced: crate::kcov::Traced::new(),
            user: None,
        }
    }

    /// Gives a new task its user side.
    #[inline(never)]
    pub(super) fn set_user(&mut self, thread: Box<Thread>) {
        self.user = Some(*thread);
    }

    /// The thread that booted `cpu`, which keeps its boot stack.
    pub(super) fn bootstrap(name: &'static str, cpu: usize) -> Self {
        Self {
            id: TaskId::allocate(),
            name,
            cpu: AtomicUsize::new(cpu),
            affinity: AtomicU64::new(1 << cpu),
            asked: Asked::new(CpuSet(1 << cpu)),
            scheduling: AtomicU32::new(Scheduling::DEFAULT.to_bits()),
            rank: AtomicU8::new(Rank::NOTHING.to_bits()),
            lent: AtomicU8::new(Rank::NOTHING.to_bits()),
            standing: Standing::new(),
            turn: AtomicI64::new(super::round().as_nanos() as i64),
            on_cpu: AtomicBool::new(true),
            wake_lock: IrqSpinLock::new(()),
            state: AtomicU8::new(State::Running as u8),
            has_begun: AtomicBool::new(true),
            saved_sp: UnsafeCell::new(0),
            kernel_stack_top: 0,
            kernel_stack: IrqSpinLock::new(None),
            woken: AtomicBool::new(false),
            dozes: AtomicBool::new(false),
            impatient: AtomicBool::new(false),
            io_group: AtomicU64::new(0),
            for_all: AtomicU32::new(0),
            time: Counter::new(),
            deferred: AtomicBool::new(false),
            shared: Shared::default(),
            waits: AtomicU64::new(0),
            turns: AtomicU64::new(0),
            queued: Queued::new(),
            busy: AtomicBool::new(false),
            starved: AtomicU8::new(Starved::NO),
            gives: AtomicBool::new(false),
            gave: AtomicBool::new(false),
            cut_in: AtomicU64::new(0),
            #[cfg(feature = "ktest")]
            held_back: AtomicU64::new(0),
            link: Link::new(),
            queue_place: sorted::Place::new(),
            sleeps: sleepers::Place::new(),
            place: IrqSpinLock::new(None),
            marks: AtomicU8::new(0),
            stalls: Stalls::new(),
            work: TaskWork::new(),
            closing: IrqSpinLock::new(None),
            acts_for: IrqSpinLock::new(None),
            #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
            traced: crate::kcov::Traced::new(),
            user: None,
        }
    }

    /// Notes that the task, which is the caller, gave others something to do.
    #[inline]
    pub(super) fn gives(&self) {
        self.gives.store(true, Ordering::Relaxed);
    }

    /// Ends what the task, which is the caller, did since it woke up.
    #[inline]
    pub(super) fn ends_run(&self) {
        self.busy.store(false, Ordering::Relaxed);
        match self.starved.load(Ordering::Relaxed) {
            Starved::NO => {}
            Starved::NOW => self.starved.store(Starved::BEFORE, Ordering::Relaxed),
            _ => self.starved.store(Starved::NO, Ordering::Relaxed),
        }
        let gives = self.gives.load(Ordering::Relaxed);
        self.gave.store(gives, Ordering::Relaxed);
        self.gives.store(false, Ordering::Relaxed);
    }

    /// Whether the task, which wakes up, may take the CPU `now` from one that
    /// has just got it: if others had something to do from it the last time,
    /// or else no more than once in `rest`.
    pub(super) fn may_cut_in(&self, now: Instant, rest: Duration) -> bool {
        let last = self.cut_in.load(Ordering::Relaxed);
        self.gave.load(Ordering::Relaxed)
            || now.as_nanos().saturating_sub(last) >= rest.as_nanos() as u64
    }

    /// When the task last took a CPU that another was not done with, in
    /// nanoseconds.
    #[cfg(feature = "ktest")]
    pub(crate) fn last_cut_in(&self) -> u64 {
        self.cut_in.load(Ordering::Relaxed)
    }

    /// How often the task woke up far behind the one that ran, but was held
    /// back as it had cut in only a moment before.
    #[cfg(feature = "ktest")]
    pub(crate) fn times_held_back(&self) -> u64 {
        self.held_back.load(Ordering::Relaxed)
    }

    /// Whether the task keeps a CPU busy, or would if it got more of one.
    pub(super) fn counts_as_busy(&self) -> bool {
        self.busy.load(Ordering::Relaxed) || self.starved.load(Ordering::Relaxed) != Starved::NO
    }

    #[cfg(feature = "ktest")]
    pub(crate) fn is_starved(&self) -> bool {
        self.starved.load(Ordering::Relaxed) != Starved::NO
    }

    /// Whether a tick found the task running since it last blocked.
    #[cfg(feature = "ktest")]
    pub(crate) fn was_found_busy(&self) -> bool {
        self.busy.load(Ordering::Relaxed)
    }

    /// Enters a scope of [`Task::works_for_all`], or leaves one. Only the task
    /// itself does.
    pub(crate) fn work_for_all(&self, enters: bool) {
        let scopes = self.for_all.load(Ordering::Relaxed);
        let scopes = if enters { scopes + 1 } else { scopes - 1 };
        self.for_all.store(scopes, Ordering::Relaxed);
    }

    #[inline(always)]
    pub(crate) fn works_for_all(&self) -> bool {
        self.for_all.load(Ordering::Relaxed) != 0
    }

    pub fn id(&self) -> TaskId {
        self.id
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The thread's name, or the start of the kernel thread's, padded with
    /// zeros.
    pub(crate) fn comm(&self) -> [u8; COMM_LEN] {
        if let Some(thread) = &self.user {
            return thread.padded_comm();
        }
        let name = self.name.as_bytes();
        array::from_fn(|at| name.get(at).copied().unwrap_or(0))
    }

    /// The CPU whose run queue holds the task, or that runs it or ran it
    /// last.
    pub fn cpu(&self) -> usize {
        self.cpu.load(Ordering::Acquire)
    }

    pub(super) fn set_cpu(&self, cpu: usize) {
        let before = self.cpu.load(Ordering::Relaxed);
        if before != cpu {
            self.queued.moves(before, cpu);
        }
        self.cpu.store(cpu, Ordering::Release);
    }

    /// The CPUs the task may run on.
    pub fn affinity(&self) -> CpuSet {
        CpuSet(self.affinity.load(Ordering::Acquire))
    }

    /// The CPUs that somebody asked for, which a task that it makes asks for
    /// too.
    pub fn wish(&self) -> CpuSet {
        CpuSet(self.asked.wish.load(Ordering::Relaxed))
    }

    /// The CPUs that the task may ask for.
    pub fn granted(&self) -> CpuSet {
        CpuSet(self.asked.granted.load(Ordering::Relaxed))
    }

    /// Has the task run on the CPUs of `granted` that are in `wish`. Reports
    /// whether that changes [`Task::affinity`].
    ///
    /// A CPU that takes the task from another notes that in [`Task::cpu`],
    /// then looks at the affinity when it switches to it. So either it sees
    /// the new one, or a look at `cpu` after this finds that CPU.
    pub(super) fn store_cpus(&self, wish: CpuSet, granted: CpuSet) -> bool {
        self.asked.wish.store(wish.0, Ordering::Relaxed);
        self.asked.granted.store(granted.0, Ordering::Relaxed);
        let both = wish.intersect(granted);
        let affinity = match both.intersect(percpu::online()).is_empty() {
            true => granted,
            false => both,
        };
        let changes = affinity != self.affinity();
        store_first(&self.affinity, affinity.0);
        changes
    }

    /// The rank that goes with the task's policy and priority; that of an
    /// idle task is [`Rank::NOTHING`].
    #[inline]
    pub fn rank(&self) -> Rank {
        Rank::from_bits(self.rank.load(Ordering::Relaxed))
    }

    pub fn scheduling(&self) -> Scheduling {
        Scheduling::from_bits(self.scheduling.load(Ordering::Relaxed))
    }

    /// The rank that the waiters for its futexes lend the task.
    pub(super) fn lent(&self) -> Rank {
        Rank::from_bits(self.lent.load(Ordering::Relaxed))
    }

    pub(super) fn store_scheduling(&self, scheduling: Scheduling, lent: Rank) {
        self.scheduling
            .store(scheduling.to_bits(), Ordering::Relaxed);
        self.lent.store(lent.to_bits(), Ordering::Relaxed);
        self.rank
            .store(scheduling.rank().max(lent).to_bits(), Ordering::Relaxed);
    }

    /// How much the task gives way to others, -20 to 19.
    pub fn nice(&self) -> i32 {
        Scheduling::nice_of(self.scheduling.load(Ordering::Relaxed))
    }

    /// Makes the task, which `parent` makes, one that starts as `parent`
    /// says.
    pub(super) fn inherit(&self, parent: &Task) {
        self.store_scheduling(parent.scheduling().forked(), Rank::NOTHING);
        self.standing.follow(&parent.standing);
    }

    pub fn state(&self) -> State {
        match self.state.load(Ordering::Acquire) {
            0 => State::Running,
            1 => State::Runnable,
            2 => State::Blocked,
            _ => State::Dead,
        }
    }

    /// Whether the task has run at all. One that has not waits for nothing,
    /// whatever its state is.
    pub fn has_begun(&self) -> bool {
        self.has_begun.load(Ordering::Acquire)
    }

    /// The task itself says so, before it does anything else.
    pub(super) fn begin(&self) {
        self.has_begun.store(true, Ordering::Release);
    }

    pub(super) fn set_state(&self, state: State) {
        self.state.store(state as u8, Ordering::Release);
    }

    /// Closes `files` for the calling task, outside every lock. One may keep
    /// others that go with it, and so on: a socket the files in flight to
    /// it, a filesystem the file that its disk is in. Those are closed after
    /// it, as the stack would not hold a long line of them.
    pub(crate) fn close_all(&self, files: VecDeque<Arc<OpenFile>>) {
        if files.is_empty() {
            return;
        }
        match &mut *self.closing.lock() {
            Some(waiting) => return waiting.extend(files),
            none => *none = Some(files),
        }
        loop {
            let next = {
                let mut waiting = self.closing.lock();
                let next = waiting.as_mut().and_then(VecDeque::pop_front);
                if next.is_none() {
                    *waiting = None;
                }
                next
            };
            match next {
                Some(file) => drop(file),
                None => return,
            }
        }
    }

    /// Sets the state before the loads that come after it.
    pub(super) fn set_state_fenced(&self, state: State) {
        store_first(&self.state, state as u8);
    }

    /// Counts a switch away from the task, which `waits` or not.
    pub(super) fn count_switch(&self, waits: bool) {
        let counter = match waits {
            true => &self.waits,
            false => &self.turns,
        };
        counter.store(counter.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }

    pub(super) fn start_switches_from(&self, switches: Switches) {
        let Switches {
            voluntary,
            involuntary,
        } = switches;
        self.waits.store(voluntary, Ordering::Relaxed);
        self.turns.store(involuntary, Ordering::Relaxed);
    }

    /// Whether the task waits for something and no CPU is on its stack.
    pub fn sleeps(&self) -> bool {
        !self.on_cpu.load(Ordering::Acquire) && self.state() == State::Blocked
    }

    pub fn switches(&self) -> Switches {
        Switches {
            voluntary: self.waits.load(Ordering::Relaxed),
            involuntary: self.turns.load(Ordering::Relaxed),
        }
    }

    /// What its kernel stack has left so far, if the kernel has debug
    /// assertions.
    pub fn stack_left(&self) -> Option<usize> {
        stack::left_of(self.kernel_stack.lock().as_ref()?)
    }

    /// How far `address`, which is on its kernel stack, is from the end of that.
    pub(super) fn stack_below(&self, address: usize) -> usize {
        let stack = self.kernel_stack.lock();
        // Only the first task of a CPU has none that it knows of.
        stack.as_ref().map_or(0, |stack| stack.below(address))
    }

    pub fn kernel_stack_top(&self) -> usize {
        self.kernel_stack_top
    }

    /// The user side of the task; `None` for a kernel thread.
    pub fn user(&self) -> Option<&Thread> {
        self.user.as_ref()
    }

    /// Has a kernel thread, which is the caller, act for somebody from here on,
    /// or for the kernel.
    pub fn act_for(&self, cred: Option<Arc<Cred>>) {
        let before = mem::replace(&mut *self.acts_for.lock(), cred);
        // The last one frees memory, which nobody does with the lock.
        drop(before);
    }

    /// Whom a kernel thread acts for; `None` for the kernel.
    pub fn acts_for(&self) -> Option<Arc<Cred>> {
        self.acts_for.lock().clone()
    }

    /// Where an entry from user space saves the user registers.
    pub fn trap_frame(&self) -> *mut TrapFrame {
        (self.kernel_stack_top - size_of::<TrapFrame>()) as *mut TrapFrame
    }

    pub(super) fn saved_sp(&self) -> *mut usize {
        self.saved_sp.get()
    }

    pub fn set_woken(&self) {
        self.woken.store(true, Ordering::Release);
    }

    pub fn is_woken(&self) -> bool {
        self.woken.load(Ordering::Acquire)
    }

    pub fn take_woken(&self) -> bool {
        self.woken.swap(false, Ordering::AcqRel)
    }

    /// Marks the task as one that sleeps until a wake and then looks again
    /// at what it waits for, or as one that left that sleep.
    pub fn set_dozing(&self, dozes: bool) {
        self.dozes.store(dozes, Ordering::Relaxed);
        // Pairs with the fence in `set_woken_to_share`: either the task sees
        // the wake that comes, or the waker sees that the task left its sleep.
        fence(Ordering::SeqCst);
    }

    /// Marks the task woken, and returns whether it was asleep in
    /// `poll::block` with no other wake since it fell asleep, so that it
    /// goes on to see to this one.
    pub fn set_woken_to_share(&self) -> bool {
        let was_woken = self.woken.swap(true, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        !was_woken && self.dozes.load(Ordering::Relaxed)
    }

    /// Runs `f` on where the task is, `None` in the root. The caller has the
    /// lock of the CPU the task is on, its `wake_lock`, or is the task.
    #[inline]
    pub(super) fn in_place<R>(&self, f: impl FnOnce(Option<&Place>) -> R) -> R {
        if self.is_placed() {
            f(self.place.lock().as_ref())
        } else {
            f(None)
        }
    }

    pub(super) fn is_placed(&self) -> bool {
        self.has_mark(Marks::PLACED)
    }

    #[inline]
    pub(super) fn has_mark(&self, mark: u8) -> bool {
        self.marks.load(Ordering::Relaxed) & mark != 0
    }

    pub(super) fn set_mark(&self, mark: u8, is_set: bool) {
        match is_set {
            true => self.marks.fetch_or(mark, Ordering::Relaxed),
            false => self.marks.fetch_and(!mark, Ordering::Relaxed),
        };
    }

    pub(super) fn change_place(&self, place: Option<Place>) {
        self.set_mark(Marks::PLACED, place.is_some());
        *self.place.lock() = place;
    }

    pub(super) fn release_stack(&self) {
        drop(self.kernel_stack.lock().take());
    }
}
