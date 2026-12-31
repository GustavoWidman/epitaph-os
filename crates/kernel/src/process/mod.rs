//! Processes and the user side of tasks.
//!
//! A [`Process`] is a thread group: one pid, its place in the process tree,
//! its ids, credentials, personality and signal handlers, the signals sent
//! to the whole group, and where it is in its life. A [`Thread`] is the user
//! side of one task: the process it belongs to, the per-thread signal state,
//! saved FPU and TLS registers, and the parts `clone` chooses between
//! sharing and copying: the address space ([`Mm`]), the descriptor table and
//! the filesystem context.
//!
//! A system call reaches all of it from [`sched::current`]: the task's
//! `user()` is the calling thread, and its `process()` the caller's
//! process.

pub mod alarm;
pub mod arrive;
pub mod branches;
pub mod bypass;
pub mod carriers;
mod clone;
mod compare;
pub mod coredump;
pub mod cputime;
mod cred;
pub(crate) mod exec;
mod exec_gain;
mod exit;
pub(crate) mod group;
pub(crate) mod init;
pub(crate) mod leave;
mod limits;
pub(crate) mod membership;
pub mod pid;
pub mod rest;
pub mod rseq;
pub mod seccomp;
pub mod signal;
pub mod slack;
mod speculation;
pub mod survey;
pub(crate) mod table;
pub mod timers;
pub mod trace;
pub mod translation;
mod usage;
mod wait;
pub mod way;
pub mod work;
pub mod workers;

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    cell::UnsafeCell,
    fmt,
    ops::{Bound, Range},
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering},
};

use ::cred::{Cred, UserNs};
use abi::{Errno, KernelSigaction, Personality, Pod, Rlimit, SigaltStack, Signal};
use spin::Once;
use vfs::{
    FdTable, ForCall, FsContext, OpenFile, PollEvents, PollHead, Serial, WatchPlace, Watcher,
};
use ::{paged::Row, sched::Parked};

use self::alarm::Alarm;
pub use self::clone::{clone, forks, CloneArgs};
pub use self::compare::Shared;
use self::coredump::Dumpable;
use self::cputime::Account;
pub use self::cred::{
    acting_as, capable, change_cred, confine, cred, in_name_of, require, user_ns, with_cred,
};
pub use self::exec::{execve, set_translator, shares_fs, translator, Named};
use self::exec_gain::ExecGain;
pub use self::exit::{exit_group, exit_thread};
pub use self::group::Group;
pub use self::init::start_init;
use self::limits::Limits;
pub use self::limits::{
    file_size_room, limits_file_size, may_lock_more, Counted, MOST_THREADS, MOST_THREADS_RANGE,
    PIPE_PAGES, QUEUE_BYTES, RLIMIT_COUNT, RLIMIT_CPU, RLIMIT_MEMLOCK, RLIMIT_MSGQUEUE,
    RLIMIT_NICE, RLIMIT_NOFILE, RLIMIT_RTPRIO, RLIM_INFINITY, TEXT_BYTES,
};
pub(crate) use self::limits::{may_grow_stack, stack_limit};
pub use self::membership::Membership;
use self::seccomp::Seccomp;
use self::signal::Pending;
pub use self::signal::{Like, Restart, Rested, Resume};
use self::slack::TimerSlack;
use self::timers::Timers;
use self::trace::{access::Exception, Trace};
pub use self::usage::{
    count_disk_read, count_disk_write, count_io_for, count_read, count_write, events_of, faults,
    io_group, Events, Usage,
};
use self::usage::{FaultCounter, IoCounter};
pub use self::wait::{wait, Event, Selector, WaitOptions, Waited};
use self::way::Unread;
use crate::{
    aio,
    arch::{TrapFrame, UserContext},
    cgroup::memory::{self, Choice, Preference},
    fs::fuse,
    futex,
    ipc::sem::{self, Undo},
    kexec::memory::make_room,
    mm::{
        asked,
        tlb::{self, Also, Root, Scope},
        user::{
            self, Access, AddressSpace, Advice, Fault, Faulted, Missing, Outcome, Remains, Resident,
        },
        VirtAddr, PAGE_SIZE,
    },
    namespace::{Identity, Namespaces, NetNs, PidNs},
    perf,
    poll::Head,
    profile::{self, Work},
    sched::{self, with_current, Split, Task, WaitQueue},
    sync::{IrqSpinLock, Own, Show, SignedLock, SpinLock, SplitLock, SplitLockGuard},
    terminal::job::{self, Controlling},
    time::{self, Instant},
    uring,
};

/// A process or thread id, as the initial pid namespace has it. Thread ids
/// and process ids share one space; a process's id is the id of its first
/// thread.
pub use pids::Pid;

/// The highest signal number, and the size of a signal set in bits.
pub const NSIG: usize = 64;

/// `TASK_COMM_LEN`: a thread name and its NUL.
pub const COMM_LEN: usize = 16;

/// The name in `comm`, without its NUL.
fn comm_text(comm: &[u8; COMM_LEN]) -> Vec<u8> {
    let len = comm.iter().position(|&byte| byte == 0).unwrap_or(COMM_LEN);
    comm[..len].to_vec()
}

/// Every process that has not been reaped.
static PROCESSES: IrqSpinLock<group::Table> = IrqSpinLock::new(group::Table::new());

pub fn find(pid: Pid) -> Option<Arc<Process>> {
    PROCESSES.lock().get(pid)
}

/// The process the caller knows as `number`.
pub fn find_here(number: Pid) -> Option<Arc<Process>> {
    find(named(number)?)
}

/// The thread of the caller's process that it knows as `number`.
pub fn sibling(number: Pid) -> Option<Arc<Task>> {
    current().process().thread(named(number)?)
}

/// The id of what the caller knows as `number`.
pub fn named(number: Pid) -> Option<Pid> {
    current().process().pid_ns().id(number)
}

/// The umask of the caller, which a thread of the kernel has none of.
pub fn umask() -> u32 {
    let task = sched::current();
    let fs = task.user().and_then(|thread| thread.live_fs());
    fs.map_or(0, |fs| fs.umask())
}

/// The number the caller knows `pid` by; 0 for what it cannot name. A
/// kernel thread knows the id itself.
pub fn shown(pid: Pid) -> Pid {
    let task = sched::current();
    let process = task.user().map(Thread::process);
    process.map_or(pid, |process| process.pid_ns().shown(pid))
}

/// The first process past `pid` that has not been reaped, in pid order,
/// for a report on a kernel that may hang.
pub(crate) fn next_after(pid: Pid) -> Result<Option<Arc<Process>>, Held> {
    let processes = PROCESSES.lock_patiently().ok_or(Held)?;
    let after = (Bound::Excluded(pid), Bound::Unbounded);
    let next = processes.range(after).next();
    Ok(next)
}

/// The same for who has to come to every process.
fn following(pid: Pid) -> Option<Arc<Process>> {
    let after = (Bound::Excluded(pid), Bound::Unbounded);
    PROCESSES.lock().range(after).next()
}

/// A lock stayed taken for longer than any is meant to.
#[derive(Debug)]
pub(crate) struct Held;

/// The process `id`, or the one that has a living thread `id`.
pub fn find_any(id: Pid) -> Option<Arc<Process>> {
    find(id).or_else(|| Some(find_thread(id)?.user()?.process().clone()))
}

/// The living thread `tid`, with its process and its end.
pub fn find_thread_end(tid: Pid) -> Option<(Arc<Process>, Arc<ThreadEnd>)> {
    let task = find_thread(tid)?;
    let process = task.user()?.process();
    // It may have ended since, or have another id.
    let end = process.with_threads(|_| {
        let same = |_: &&Thread| table::is(tid, &task);
        task.user().filter(same).map(Thread::end)
    });
    Some((process.clone(), end?))
}

/// What the number `serial` is of: a process, or one thread of it.
pub fn find_serial(serial: u64) -> Option<(Arc<Process>, Option<Arc<ThreadEnd>>)> {
    let mut found = None;
    for_each(|process| {
        if found.is_some() {
            return;
        }
        if process.serial.load(Ordering::Relaxed) == serial {
            found = Some((process.clone(), None));
            return;
        }
        let end = process.with_threads(|threads| {
            let mut ends = threads
                .iter()
                .filter_map(|task| task.user()?.end.lock().clone());
            ends.find(|end| end.serial == serial)
        });
        found = end.map(|end| (process.clone(), Some(end)));
    });
    found.filter(|_| serial != 0)
}

/// The living thread `tid`. While a thread that runs a new program waits for
/// the others of its process to end, the id of the process names it as soon as
/// the first one is gone, though it keeps its own until all are.
pub fn find_thread(tid: Pid) -> Option<Arc<Task>> {
    table::find(tid)
}

/// The thread that stands for the parent of `process`: the one that forked
/// it, or the first living one of the parent if that has ended.
fn parent_thread(process: &Process) -> Option<Arc<Task>> {
    let parent = process.parent()?;
    let mother = process.mother.lock().upgrade();
    let living = |task: &Arc<Task>| {
        parent.with_threads(|threads| threads.iter().any(|thread| Arc::ptr_eq(thread, task)))
    };
    mother
        .filter(living)
        .or_else(|| parent.with_threads(|threads| threads.first().cloned()))
}

/// Calls `f` on every process that has not been reaped, in pid order,
/// under the table's lock. `f` must not create or reap a process.
pub fn for_each(mut f: impl FnMut(&Arc<Process>)) {
    for process in PROCESSES.lock().all() {
        f(&process);
    }
}

/// Every address space, for as long as anything has it: those of living
/// threads, and also that of a child of `fork` before it runs and those
/// that jobs of the I/O workers hold for the threads they act for. Those
/// that went leave the list when the next comes. Nothing allocates under
/// its lock.
static SPACES: IrqSpinLock<Spaces> = IrqSpinLock::new(Spaces {
    came: 0,
    known: Vec::new(),
});

struct Spaces {
    /// How many there ever were.
    came: u64,
    /// Each with how many came before it, in that order.
    known: Vec<(u64, Weak<Mm>)>,
}

/// Puts `mm` in [`SPACES`].
fn register(mm: &Arc<Mm>) {
    let mut room = Vec::new();
    loop {
        let mut held = SPACES.lock();
        let Spaces {
            came,
            known: spaces,
        } = &mut *held;
        spaces.retain(|(_, known)| known.strong_count() > 0);
        if spaces.len() == spaces.capacity() && room.capacity() > spaces.len() {
            // The old list, empty, goes once the lock is let go.
            room.append(spaces);
            core::mem::swap(spaces, &mut room);
        }
        if spaces.len() < spaces.capacity() {
            spaces.push((*came, Arc::downgrade(mm)));
            *came += 1;
            return;
        }
        let wanted = (spaces.len() + 1).max(16) * 2;
        drop(held);
        room = Vec::with_capacity(wanted);
    }
}

/// The first address space that is still there of those that came after the
/// first `before`, with how many came before it.
pub fn space_from(before: u64) -> Option<(u64, Arc<Mm>)> {
    let held = SPACES.lock();
    let first = held.known.partition_point(|&(place, _)| place < before);
    held.known[first..]
        .iter()
        .find_map(|(place, mm)| Some((*place, mm.upgrade()?)))
}

/// Every address space that [`SPACES`] knows but for the first `before` that
/// came, some of which may be gone, and how many had come. Weak, so that what
/// walks them keeps none alive past the moment it looks at it: an address
/// space that a thread let go of by `exec` or `exit` goes, with its pages and
/// its slots in swap, when that thread lets go of it, and not when a walk
/// that happened to run ends.
fn spaces_after(before: u64) -> (Vec<Weak<Mm>>, u64) {
    let mut spaces: Vec<Weak<Mm>> = Vec::new();
    loop {
        let count = |held: &Spaces| {
            let old = held.known.partition_point(|&(place, _)| place < before);
            held.known.len() - old
        };
        let wanted = count(&SPACES.lock());
        spaces.reserve(wanted);
        let held = SPACES.lock();
        let wanted = count(&held);
        if wanted <= spaces.capacity() {
            // Within the room reserved above: nothing allocates.
            let new = &held.known[held.known.len() - wanted..];
            spaces.extend(new.iter().map(|(_, mm)| mm.clone()));
            return (spaces, held.came);
        }
    }
}

/// Calls `f` once on every address space that is still there when its
/// turn comes, with no lock held, keeping only that one alive meanwhile.
/// A child that `fork` made of one before its turn came has a turn too.
pub fn for_each_mm(mut f: impl FnMut(&Arc<Mm>)) {
    let mut seen = 0;
    loop {
        let (spaces, came) = spaces_after(seen);
        if came == seen {
            return;
        }
        spaces
            .iter()
            .filter_map(Weak::upgrade)
            .for_each(|mm| f(&mm));
        seen = came;
    }
}

/// Calls `f` on the filesystem context of every living thread, under the
/// process table's lock.
pub fn for_each_fs(mut f: impl FnMut(&FsContext)) {
    // A thread that ends meanwhile leaves the last reference here, and what
    // that keeps mounted may have to write to a disk as it goes.
    let mut ended = Vec::new();
    for_each(|process| {
        process.with_threads(|threads| {
            for thread in threads.iter().filter_map(|task| task.user()) {
                if let Some(fs) = thread.live_fs() {
                    f(&fs);
                    ended.extend(Arc::into_inner(fs));
                }
            }
        })
    });
}

/// Whether the calling thread is the only one of its process.
pub fn is_alone() -> bool {
    current().process().with_threads(|threads| threads.len()) == 1
}

/// How many threads of processes exist, zombies included.
pub fn threads() -> u64 {
    limits::THREADS.total()
}

/// How many processes exist, zombies included.
pub fn count() -> usize {
    PROCESSES.lock().all().count()
}

/// Forgets a reaped process: its pid no longer names anything, and its
/// user has one thread less.
pub(crate) fn release(process: &Process) {
    let reaped = process.reaped.load(Ordering::Relaxed);
    assert!(!reaped, "process {} was reaped twice", process.pid);
    {
        let mut processes = PROCESSES.lock();
        process.give_up_numbers();
        processes.remove(process);
    }
    process.leave_group();
    // Signals sent to the whole process stay charged until it is reaped.
    let pending = process.pending.lock().close();
    drop(pending);
    drop(process.counted.lock().take());
    process.reaped.store(true, Ordering::Release);
    process.ended.notify(PollEvents::HUP);
}

/// The next number that tells what pidfds name apart.
static NEXT_SERIAL: AtomicU64 = AtomicU64::new(1);

fn next_serial() -> u64 {
    NEXT_SERIAL.fetch_add(1, Ordering::Relaxed)
}

/// How a process ended, as `wait4` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    Exited(u8),
    /// Killed by a signal; `core` when its default action dumps core,
    /// which only sets the bit, since no core file is written.
    Killed {
        signal: Signal,
        core: bool,
    },
}

impl ExitStatus {
    /// The opposite of [`ExitStatus::wait_status`]. `None` for a word that is
    /// no end.
    pub fn arrived(status: u32) -> Option<ExitStatus> {
        let signal = Signal(status & 0x7f);
        let ended = match signal.0 {
            0 => ExitStatus::Exited((status >> 8) as u8),
            _ => ExitStatus::Killed {
                signal,
                core: status & 0x80 != 0,
            },
        };
        (ended.wait_status() == status && signal.0 <= NSIG as u32).then_some(ended)
    }

    /// The status word of `wait4`.
    pub fn wait_status(self) -> u32 {
        match self {
            ExitStatus::Exited(code) => u32::from(code) << 8,
            ExitStatus::Killed { signal, core } => signal.0 | if core { 0x80 } else { 0 },
        }
    }
}

/// The exit code a shell shows: the code, or 128 plus the signal.
impl fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExitStatus::Exited(code) => write!(f, "{code}"),
            ExitStatus::Killed { signal, .. } => write!(f, "{}", 128 + signal.0),
        }
    }
}

/// Where a process is in its life. Every thread acts on it on its way back
/// to user mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Life {
    Running,
    /// Stopped by this signal: its threads sleep until `SIGCONT` or
    /// `SIGKILL`.
    Stopped(Signal),
    /// Its threads are on their way out, or wait for a tracer to collect
    /// them, and the process ends with this status: `exit_group`, or a fatal
    /// signal.
    Exiting(ExitStatus),
    /// Every thread has exited; the parent has not reaped it yet.
    Zombie(ExitStatus),
}

/// A stop or continue the parent has not collected with `wait4` yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    Stopped(Signal),
    Continued,
}

struct State {
    life: Life,
    notice: Option<Notice>,
    /// It ended with a parent that reaps no zombies, so no wait finds it.
    alone: bool,
    /// How often signals stopped the process, and the last one that did.
    stops: u64,
    last_stop: Signal,
    /// How many threads have yet to stand still for the stop. Only then does
    /// the parent hear of it.
    to_stop: usize,
    /// The process whose thread traces this one's first thread, which
    /// stands for the process.
    tracer: Option<Weak<Process>>,
    /// The threads that have ended, but for the first, and that their
    /// tracer has yet to collect. The process is no zombie before that.
    lingering: Row<Pid>,
    /// Every thread has ended.
    over: bool,
    /// `SIGKILL` came while it was ending already.
    hurried: bool,
    /// Whether the program started with address randomization.
    randomized: bool,
    /// The thread that began a core dump. Its flag outlives the dump.
    dump_writer: Option<Pid>,
    /// The process dumps core.
    dump: Option<Box<coredump::Dump>>,
}

impl State {
    /// So many of the threads that were to stop stand still. The signal of the
    /// stop if they were the last, for the parent, whose waits find it.
    fn come_to_stop(&mut self, threads: usize) -> Option<Signal> {
        self.to_stop -= threads;
        match self.life {
            Life::Stopped(signal) if self.to_stop == 0 => {
                self.notice = Some(Notice::Stopped(signal));
                Some(signal)
            }
            _ => None,
        }
    }
}

/// Whether the process is neither stopped nor on its way out.
#[derive(Default)]
struct Runs(AtomicBool);

impl Show for State {
    type Sign = Runs;

    #[inline(always)]
    fn show(&self, sign: &Runs) {
        let runs = matches!(self.life, Life::Running);
        sign.0.store(runs, Ordering::Release);
    }
}

struct Family {
    /// Init's parent is no process.
    parent: Weak<Process>,
    /// What the parent hears when the process ends: the low byte of the
    /// `clone` flags, usually `SIGCHLD`.
    exit_signal: Option<Signal>,
    /// How many programs the parent had run when it chose that.
    parent_execs: u64,
    /// Living children and zombies nobody has reaped. Whoever takes a zombie
    /// out reaps it, which makes it one alone.
    children: Row<Arc<Process>>,
    /// The threads that a thread of this process traces, with those that
    /// have ended and that it has yet to collect.
    tracees: Row<Arc<Task>>,
    /// The process has ended and takes no more children.
    closed: bool,
}

impl Family {
    /// Takes `child` out of the children; reports whether it was there.
    fn remove(&mut self, child: &Arc<Process>) -> bool {
        let place = self.children.iter().position(|one| Arc::ptr_eq(one, child));
        place.and_then(|at| self.children.remove(at)).is_some()
    }
}

/// A thread group.
pub struct Process {
    pid: Pid,
    /// The start of the first thread, kept through exec and until reap.
    pub started: Instant,
    /// The parent receives neither a zombie nor a signal when this process exits.
    autoreap: bool,
    /// Its numbers in the pid namespaces that can name it. A timer or
    /// signal may let go of the last reference after reap. The namespaces
    /// return quota, and credentials may also release Landlock's inodes.
    identity: work::DropInTask<Identity>,
    /// The process holds its numbers and those of its group and session.
    /// Written under the lock of `group`.
    holds_numbers: AtomicBool,
    /// Signals without a handler do nothing to the first process of a pid
    /// namespace, but for a kill or stop from outside.
    spared: AtomicBool,
    family: IrqSpinLock<Family>,
    /// What `getppid` says.
    own_ppid: AtomicI32,
    /// The thread of the parent that forked the process. Nobody in
    /// particular once that has ended, or the process has another parent.
    mother: IrqSpinLock<Weak<Task>>,
    group: IrqSpinLock<Group>,
    /// The first thread's credentials.
    cred: work::DropInTask<cred::Slot>,
    /// Where its personality is in [`Personality::ALL`]. Every call of every
    /// thread looks at it.
    personality: AtomicU8,
    /// Whether its image makes calls of Epitaph's own too.
    is_native: AtomicBool,
    /// Whether it came to the closed gate of [`vfs::gate`] in the middle of a
    /// call, so that the next one of its kind waits before it begins.
    comes_to_gate: AtomicBool,
    rlimits: Limits,
    /// Shared with other processes only through `CLONE_SIGHAND` without
    /// `CLONE_THREAD`.
    signal_handlers: IrqSpinLock<Arc<SignalHandlers>>,
    threads: IrqSpinLock<Row<Arc<Task>>>,
    /// Kernel threads that work for those: workers and the pollers of rings.
    helpers: IrqSpinLock<Row<Arc<Task>>>,
    membership: Membership,
    /// The last thread in its user's count, from its end until the parent
    /// reaps the process.
    counted: IrqSpinLock<Option<Counted>>,
    /// What its first thread was called, once that has gone.
    last_comm: IrqSpinLock<[u8; COMM_LEN]>,
    /// What [`Mm::guard`] said of its memory, once that has gone.
    last_guard: work::DropInTask<IrqSpinLock<Option<UserNs>>>,
    /// The first thread's audit identity, still visible until reap.
    last_login: SpinLock<cred::Login>,
    state: SignedLock<State>,
    /// Signals sent to the process rather than to one of its threads.
    pending: SignedLock<Pending>,
    /// How often a `SIGCONT` came, which undoes a stop signal that a thread
    /// has taken and not acted on yet. Changes under the lock of `state`.
    continues: AtomicU64,
    /// `wait4` callers sleep here; children wake it when they stop,
    /// continue or end.
    child_events: WaitQueue,
    /// The same for whoever waits without a thread.
    child_head: Head,
    /// The threads of a stopped process sleep here.
    resumed: WaitQueue,
    /// `execve` waits here for the other threads to go.
    pub(crate) thread_exited: WaitQueue,
    /// Announces `IN` whenever a signal is queued for the process or one
    /// of its threads; signalfd readers and pollers watch it.
    signal_head: Arc<Head>,
    /// How many are about to tell a parent or tracer of an end that a wait
    /// can already see: that of the process or of a thread of it. Goes up
    /// under the lock that shows the end.
    tellers: AtomicU32,
    /// The parent has taken the zombie.
    reaped: AtomicBool,
    /// Announces `IN` when the process becomes a zombie and `HUP` when it
    /// is reaped; pidfd pollers watch it.
    ended: Head,
    /// Tells the process from every other that has its pid before or after
    /// it. 0 until someone asks.
    serial: AtomicU64,
    /// What `prctl` sets.
    pub controls: Controls,
    /// How many programs it has run since it was made. After the first, who
    /// made it may move it to another process group no more.
    execs: AtomicU64,
    /// Whether it ends before others when memory runs out.
    pub oom: Preference,
    alarm: Alarm,
    timers: Timers,
    account: Account,
    /// The terminal that controls the process.
    pub controlling: IrqSpinLock<Controlling>,
    workers: Once<workers::Workers>,
    /// The threads that take submissions out of its rings.
    pub pollers: uring::Pollers,
}

/// What a process starts with.
struct Birth {
    autoreap: bool,
    parent: Weak<Process>,
    mother: Weak<Task>,
    exit_signal: Option<Signal>,
    parent_execs: u64,
    group: Group,
    cred: Arc<Cred>,
    personality: Personality,
    is_native: bool,
    rlimits: [Rlimit; RLIMIT_COUNT],
    signal_handlers: Arc<SignalHandlers>,
}

/// The process attributes `prctl` sets and reads.
#[derive(Default)]
pub struct Controls {
    /// The signal the process gets when its parent ends, or 0.
    pub death_signal: AtomicU32,
    /// Whether the orphans below the process come to it rather than to init.
    pub subreaper: AtomicBool,
    /// What it dumped core for.
    pub dumped: coredump::Told,
    /// Whom the process lets trace it, `PR_SET_PTRACER`.
    pub exception: IrqSpinLock<Option<Exception>>,
}

/// The parts of [`Thread::persona`] that do something.
pub mod persona {
    /// The bits that name an execution domain, a number and not flags.
    const DOMAIN: u32 = 0xff;
    /// The domain of 32-bit programs: `uname` tells their machine.
    const LINUX32: u32 = 8;
    /// `uname` tells a release that starts with 2.6.
    pub const UNAME26: u32 = 0x0002_0000;
    /// `execve` puts every part of a program at the same addresses each
    /// time.
    pub const ADDR_NO_RANDOMIZE: u32 = 0x0004_0000;
    /// Calls that wait do not write back what is left of their timeout.
    pub const STICKY_TIMEOUTS: u32 = 0x0400_0000;
    /// What a program that gains privileges does not take over from who
    /// started it: whatever moves its memory. The others are
    /// `MMAP_PAGE_ZERO`, `ADDR_COMPAT_LAYOUT` and `READ_IMPLIES_EXEC`.
    pub const UNTRUSTED: u32 = ADDR_NO_RANDOMIZE | 0x0010_0000 | 0x0020_0000 | 0x0040_0000;

    /// Whether `persona` is of the domain of 32-bit programs.
    pub fn is_linux32(persona: u32) -> bool {
        persona & DOMAIN == LINUX32
    }
}

impl Process {
    /// The process `identity` names, that nothing finds until
    /// [`Process::publish`].
    // Apart, so that `clone` goes on without the process on its stack.
    #[inline(never)]
    fn new(identity: Identity, birth: Birth) -> Arc<Process> {
        let Birth {
            autoreap,
            parent,
            mother,
            exit_signal,
            parent_execs,
            group,
            cred,
            personality,
            is_native,
            rlimits,
            signal_handlers,
        } = birth;
        let shown = |parent: Arc<Process>| parent.identity.shown(identity.ns());
        Arc::new(Process {
            autoreap,
            pid: identity.pid(),
            started: time::now(),
            own_ppid: AtomicI32::new(parent.upgrade().map_or(0, shown)),
            holds_numbers: AtomicBool::new(false),
            spared: AtomicBool::new(identity.own() == pids::REAPER),
            identity: identity.into(),
            family: IrqSpinLock::new(Family {
                parent,
                exit_signal,
                parent_execs,
                children: Row::new(),
                tracees: Row::new(),
                closed: false,
            }),
            mother: IrqSpinLock::new(mother),
            group: IrqSpinLock::new(group),
            cred: cred::Slot::new(cred).into(),
            personality: AtomicU8::new(personality as u8),
            is_native: AtomicBool::new(is_native),
            comes_to_gate: AtomicBool::new(false),
            rlimits: Limits::new(rlimits),
            signal_handlers: IrqSpinLock::new(signal_handlers),
            threads: IrqSpinLock::new(Row::new()),
            helpers: IrqSpinLock::new(Row::new()),
            membership: Membership::new(),
            counted: IrqSpinLock::new(None),
            last_comm: IrqSpinLock::new([0; COMM_LEN]),
            last_guard: IrqSpinLock::new(None).into(),
            last_login: SpinLock::new(cred::Login::UNSET),
            state: SignedLock::new(State {
                life: Life::Running,
                notice: None,
                alone: false,
                stops: 0,
                to_stop: 0,
                last_stop: Signal::SIGSTOP,
                tracer: None,
                lingering: Row::new(),
                over: false,
                hurried: false,
                randomized: false,
                dump_writer: None,
                dump: None,
            }),
            pending: SignedLock::new(Pending::default()),
            continues: AtomicU64::new(0),
            child_events: WaitQueue::new(),
            child_head: Head::new(),
            resumed: WaitQueue::new(),
            thread_exited: WaitQueue::new(),
            signal_head: Arc::new(Head::new()),
            tellers: AtomicU32::new(0),
            reaped: AtomicBool::new(false),
            ended: Head::new(),
            serial: AtomicU64::new(0),
            controls: Controls::default(),
            execs: AtomicU64::new(0),
            oom: Preference::default(),
            alarm: Alarm::default(),
            timers: Timers::default(),
            account: Account::new(rlimits[RLIMIT_CPU]),
            controlling: IrqSpinLock::new(Controlling::default()),
            workers: Once::new(),
            pollers: uring::Pollers::new(),
        })
    }

    /// Enters the process in the table that finds it by its pid.
    pub(crate) fn publish(self: &Arc<Self>) {
        PROCESSES.lock().insert(self);
    }

    /// [`Process::publish`] for one that `maker` made, which
    /// [`signal::Making`] keeps signals for up to here. It comes in the group
    /// and the session that its maker is in by then.
    fn publish_made_by(self: &Arc<Self>, maker: &Thread) {
        job::inherit(maker.process(), self, || {
            let mut processes = PROCESSES.lock();
            let group = maker.process().group();
            #[cfg(feature = "ktest")]
            group::pause::seen();
            if self.group() != group {
                self.set_group(group);
            }
            processes.insert(self);
            maker.process().pending.lock().published(maker.tid());
        });
    }

    pub fn pid(&self) -> Pid {
        self.pid
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The pid namespace the process is in.
    #[inline]
    pub fn pid_ns(&self) -> &PidNs {
        self.identity.ns()
    }

    /// Whether the process is the first of its pid namespace and has not
    /// lost what that spares it.
    pub fn spared(&self) -> bool {
        self.spared.load(Ordering::Relaxed)
    }

    /// Keeps the numbers the process has, and those of its group and
    /// session, in use until [`Process::give_up_numbers`].
    fn hold_numbers(&self) {
        let ns = self.pid_ns();
        if ns.is_initial() {
            return;
        }
        let group = self.group.lock();
        for pid in [self.pid, group.pgid, group.sid] {
            ns.hold(pid);
        }
        self.holds_numbers.store(true, Ordering::Relaxed);
    }

    fn give_up_numbers(&self) {
        let group = {
            let group = self.group.lock();
            if !self.holds_numbers.swap(false, Ordering::Relaxed) {
                return;
            }
            *group
        };
        for pid in [self.pid, group.pgid, group.sid] {
            self.pid_ns().let_go(pid);
        }
    }

    /// Has the process look again at what its children, or the rest of its
    /// pid namespace, do.
    pub fn look_after_children(&self) {
        self.child_events.wake_all();
    }

    pub fn parent(&self) -> Option<Arc<Process>> {
        self.family.lock().parent.upgrade()
    }

    /// Puts the process in the care of `parent`, which knows of it.
    fn set_parent(&self, family: &mut Family, parent: &Arc<Process>) {
        family.parent = Arc::downgrade(parent);
        let shown = parent.identity.shown(self.pid_ns());
        self.own_ppid.store(shown, Ordering::Relaxed);
    }

    /// Has `signal` sent to the process once its parent ends, or none for 0.
    /// With the lock under which it gets a new parent: either the end of the
    /// old one finds the signal, or `getppid` names the new one from here on.
    pub fn set_death_signal(&self, signal: u32) {
        let _family = self.family.lock();
        self.controls.death_signal.store(signal, Ordering::Relaxed);
    }

    /// The number of the parent as the process itself sees it.
    #[inline]
    pub fn own_ppid(&self) -> Pid {
        self.own_ppid.load(Ordering::Relaxed)
    }

    /// The number of the parent in `ns`: 0 for init, and for a parent
    /// outside.
    pub fn ppid(&self, ns: &PidNs) -> Pid {
        self.parent().map_or(0, |parent| parent.identity.shown(ns))
    }

    /// Whether `child` is one of this process's children.
    pub fn is_parent_of(&self, child: &Process) -> bool {
        self.family
            .lock()
            .children
            .iter()
            .any(|candidate| core::ptr::eq(&**candidate, child))
    }

    /// The ABI the process's image speaks, which `execve` sets.
    #[inline]
    pub fn personality(&self) -> Personality {
        Personality::ALL[usize::from(self.personality.load(Ordering::Relaxed))]
    }

    /// Whether the process's image may make the calls of [`abi::native`].
    pub fn is_native(&self) -> bool {
        self.is_native.load(Ordering::Relaxed)
    }

    pub fn signal_handlers(&self) -> Arc<SignalHandlers> {
        self.signal_handlers.lock().clone()
    }

    /// Announces that a child stopped, continued or ended.
    pub fn child_head(&self) -> &Head {
        &self.child_head
    }

    /// A child stopped, continued or ended.
    fn tell_of_child(&self) {
        self.child_events.wake_all();
        self.child_head.notify(PollEvents::IN);
    }

    /// The caller shows an end and has yet to send the signal for it. It must
    /// not sleep before [`Process::has_told`], for which waits spin.
    fn will_tell(&self) {
        self.tellers.fetch_add(1, Ordering::Relaxed);
    }

    fn has_told(&self) {
        self.tellers.fetch_sub(1, Ordering::Release);
    }

    /// Whether the signal for an end that the caller has seen is yet to be
    /// sent.
    fn is_untold(&self) -> bool {
        self.tellers.load(Ordering::Acquire) != 0
    }

    pub fn signal_head(&self) -> &Arc<Head> {
        &self.signal_head
    }

    #[inline]
    pub fn life(&self) -> Life {
        self.state.lock().life
    }

    /// The signal that stopped the process, if it is stopped, and how often
    /// that has happened.
    fn group_stop(&self) -> (Option<Signal>, u64) {
        let state = self.state.lock();
        let stopped = matches!(state.life, Life::Stopped(_)).then_some(state.last_stop);
        (stopped, state.stops)
    }

    /// Whether the process is stopped, and `task`, one of its threads, stands
    /// still for that.
    pub(crate) fn has_stopped(&self, task: &Task) -> bool {
        let comes = |thread: &Thread| thread.owes_stop.load(Ordering::Relaxed);
        matches!(self.life(), Life::Stopped(_)) && !task.user().is_some_and(comes)
    }

    /// Whether `thread`, one of the process's, must not run in user mode for
    /// now or any more. One with a tracer that heard of the last stop runs
    /// all the same.
    fn detains(&self, thread: &Thread) -> bool {
        if self.state.sign().0.load(Ordering::Acquire) {
            return false;
        }
        let state = self.state.lock();
        match state.life {
            Life::Running => false,
            Life::Stopped(_) => !thread.trace.knows_stop(state.stops),
            Life::Exiting(_) | Life::Zombie(_) => true,
        }
    }

    /// Whether the tracer of a thread that ended has yet to collect it.
    fn has_lingering_threads(&self) -> bool {
        !self.state.lock().lingering.is_empty()
    }

    /// Whether it runs a program of its own rather than that of who made it.
    pub fn did_exec(&self) -> bool {
        self.execs.load(Ordering::Relaxed) != 0
    }

    /// Whether the parent hears of the end with the usual `SIGCHLD`.
    fn has_usual_signal(&self) -> bool {
        self.family.lock().exit_signal == Some(Signal::SIGCHLD)
    }

    /// The process whose thread traces this one's first thread.
    fn tracer(&self) -> Option<Arc<Process>> {
        self.state.lock().tracer.as_ref()?.upgrade()
    }

    /// It passed the closed gate in the middle of a call.
    pub fn comes_to_gate(&self) {
        self.comes_to_gate.store(true, Ordering::Relaxed);
    }

    pub fn came_to_gate(&self) -> bool {
        self.comes_to_gate.load(Ordering::Relaxed)
    }

    /// How the process as a whole ends, once that is settled.
    fn final_status(&self) -> Option<ExitStatus> {
        match self.life() {
            Life::Exiting(status) | Life::Zombie(status) => Some(status),
            Life::Running | Life::Stopped(_) => None,
        }
    }

    /// The flags of one task in field 9 of its stat file. Exec makes the
    /// caller the leader, so every other thread is still as clone left it.
    pub fn task_flags(&self, tid: Pid) -> u32 {
        const PF_FORKNOEXEC: u32 = 0x40;
        const PF_DUMPCORE: u32 = 0x200;
        const PF_RANDOMIZE: u32 = 0x0040_0000;

        let state = self.state.lock();
        let mut flags = 0;
        if tid != self.pid() || !self.did_exec() {
            flags |= PF_FORKNOEXEC;
        }
        if state.dump_writer == Some(tid) {
            flags |= PF_DUMPCORE;
        }
        if state.randomized {
            flags |= PF_RANDOMIZE;
        }
        flags
    }

    /// Whether its core dump is being written.
    pub fn dumps_core(&self) -> bool {
        self.state.lock().dump.is_some()
    }

    /// Whether its core dump is being written, and no `SIGKILL` came to cut
    /// that short.
    pub fn keeps_dumping_core(&self) -> bool {
        let state = self.state.lock();
        state.dump.as_ref().is_some_and(|dump| dump.goes_on())
    }

    /// Whether the parent has reaped the process, so that its pid no
    /// longer names it.
    pub fn reaped(&self) -> bool {
        self.reaped.load(Ordering::Acquire)
    }

    /// A number no other process or thread of this boot shares.
    pub fn serial(&self) -> u64 {
        let set = self.serial.load(Ordering::Relaxed);
        if set != 0 {
            return set;
        }
        let new = next_serial();
        self.serial
            .compare_exchange(0, new, Ordering::Relaxed, Ordering::Relaxed)
            .map_or_else(|set| set, |_| new)
    }

    /// Runs `f` on the tasks of the living threads.
    pub fn with_threads<R>(&self, f: impl FnOnce(&Row<Arc<Task>>) -> R) -> R {
        f(&self.threads.lock())
    }

    /// The tasks of the living threads. It asks for the memory without their
    /// lock, for which interrupts are off.
    pub fn tasks(&self) -> Result<Vec<Arc<Task>>, Errno> {
        let mut all = Vec::new();
        loop {
            make_room(&mut all, self.with_threads(|threads| threads.len()))?;
            let is_whole = self.with_threads(|threads| {
                let has_room = threads.len() <= all.capacity();
                if has_room {
                    all.extend(threads.iter().cloned());
                }
                has_room
            });
            if is_whole {
                return Ok(all);
            }
        }
    }

    /// How many programs it has run since it was made.
    pub fn execs(&self) -> u64 {
        self.execs.load(Ordering::Acquire)
    }

    /// Counts one more.
    pub fn runs_another(&self) {
        self.execs.fetch_add(1, Ordering::Release);
    }

    /// Whether it still has its number, which it loses once somebody has waited
    /// for it, also if it is held after that.
    pub fn is_there(&self) -> bool {
        find(self.pid).is_some_and(|own| core::ptr::eq(&*own, self))
    }

    /// The memory, as long as a thread has it.
    pub fn memory(&self) -> Option<Arc<Mm>> {
        self.with_threads(|threads| {
            let mut users = threads.iter().filter_map(|task| task.user());
            users.find_map(Thread::live_mm)
        })
    }

    /// The network namespace of the first thread, unless that has ended. It
    /// may end meanwhile, and leave the last of its other namespaces here,
    /// whose mounts take more than the lock of the threads allows.
    pub fn net(&self) -> Option<NetNs> {
        let first = |threads: &Row<Arc<Task>>| threads.first()?.user()?.live_namespaces();
        let namespaces = self.with_threads(first)?;
        Some(namespaces.net.clone())
    }

    /// What the process is called: its first thread, or that one's last name
    /// once it has ended.
    pub fn comm(&self) -> Vec<u8> {
        let first = self.thread(self.pid);
        let living = first.and_then(|task| Some(task.user()?.comm()));
        living.unwrap_or_else(|| comm_text(&self.last_comm.lock()))
    }

    /// The children that `task`, a thread of the process, forked or that
    /// count as its own, by their numbers in `ns`.
    pub fn children_of(&self, task: &Arc<Task>, ns: &PidNs) -> Result<Vec<Pid>, Errno> {
        let children = {
            let family = self.family.lock();
            asked::list(family.children.len(), family.children.iter().cloned())?
        };
        let own = |child: &&Arc<Process>| {
            parent_thread(child).is_some_and(|parent| Arc::ptr_eq(&parent, task))
        };
        let numbers = children.iter().filter(own);
        asked::list(
            children.len(),
            numbers.map(|child| child.identity.shown(ns)),
        )
    }

    /// The user registers of `task`, a thread of the process that sleeps in
    /// the kernel or is the caller; `None` for another that runs.
    pub fn frame_of_sleeping(&self, task: &Arc<Task>) -> Option<TrapFrame> {
        if let Some(frame) = task.user()?.trace.shown_frame() {
            return Some(frame);
        }
        if Arc::ptr_eq(&sched::current(), task) {
            // SAFETY: the caller's own frame stays until it leaves the kernel.
            return Some(unsafe { task.trap_frame().read_volatile() });
        }
        self.with_threads(|threads| {
            // Only a thread in the list is sure to keep its stack.
            if !threads.iter().any(|thread| Arc::ptr_eq(thread, task)) {
                return None;
            }
            let asleep = || task.sleeps().then(|| task.switches().voluntary);
            let before = asleep()?;
            // SAFETY: the frame stays on the stack. If the thread wakes
            // meanwhile, what was read is thrown away.
            let frame = unsafe { task.trap_frame().read_volatile() };
            (asleep() == Some(before)).then_some(frame)
        })
    }

    /// The living thread `tid` of the process.
    pub fn thread(&self, tid: Pid) -> Option<Arc<Task>> {
        let is_own = |thread: &Thread| core::ptr::eq(&**thread.process(), self);
        find_thread(tid).filter(|task| task.user().is_some_and(is_own))
    }

    /// [`Process::with_threads`] for a report on a kernel that may hang.
    pub(crate) fn with_threads_patiently<R>(
        &self,
        f: impl FnOnce(&Row<Arc<Task>>) -> R,
    ) -> Result<R, Held> {
        Ok(f(&*self.threads.lock_patiently().ok_or(Held)?))
    }
}

/// What becomes ready is the end of the process.
impl PollHead for Process {
    fn watch(&self, place: Pin<&WatchPlace>, watcher: Arc<dyn Watcher>, events: PollEvents) {
        self.ended.watch(place, watcher, events);
    }

    fn unwatch(&self, place: Pin<&WatchPlace>) {
        self.ended.unwatch(place);
    }
}

/// A user address space and the lock every access goes through. Tasks
/// that share it (`CLONE_VM`) share the `Arc`.
pub struct Mm {
    root: Arc<Root>,
    /// A number that no other address space has or had.
    serial: Serial,
    /// The address space, and what the faults of each CPU that shared it
    /// brought and took, which [`Mm::alone`] counts in it.
    space: SplitLock<AddressSpace, Faulted>,
    /// Faults brought many pages that [`Mm::alone`] has not counted.
    has_grown: AtomicBool,
    /// How many threads run in it.
    threads: AtomicU32,
    /// The barriers its threads said they would ask for, as the commands of
    /// `membarrier` that say so.
    barriers: AtomicU32,
    /// The user namespace its program was started in, which guards it once
    /// it may not be dumped.
    owner: work::DropInTask<UserNs>,
    /// Whether it is dumped, who gets to see it and what of it a core dump
    /// has.
    pub core: coredump::Choice,
    /// Whether its program gave up that memory gains execution.
    pub exec_gain: ExecGain,
    /// The AIO contexts whose rings are mapped in it.
    pub aio: aio::Contexts,
}

/// Where a thread was when it came to a page that is not there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultFrom {
    User,
    /// It may hold locks, and has begun something.
    Kernel,
}

impl Mm {
    pub fn new(space: AddressSpace, owner: UserNs) -> Arc<Mm> {
        let mm = Arc::new(Mm {
            root: space.root().clone(),
            serial: Serial::given(),
            space: SplitLock::new(space),
            has_grown: AtomicBool::new(false),
            threads: AtomicU32::new(0),
            barriers: AtomicU32::new(0),
            owner: owner.into(),
            core: coredump::Choice::default(),
            exec_gain: ExecGain::default(),
            aio: aio::Contexts::new(),
        });
        register(&mm);
        mm
    }

    /// What a child of `fork` starts with.
    pub fn fork(&self) -> Result<Arc<Mm>, abi::Errno> {
        // Who changes the entries of every address space, as writeback does,
        // knows of the child by the time that it gets to this one.
        let owner = self.owner.clone();
        let child = self.with(|space| space.fork().map(|space| Mm::new(space, owner)))?;
        child.core.inherit(&self.core);
        child.exec_gain.inherit(&self.exec_gain);
        let barriers = self.barriers.load(Ordering::Relaxed);
        child.barriers.store(barriers, Ordering::Relaxed);
        Ok(child)
    }

    pub fn serial(&self) -> u64 {
        self.serial.get()
    }

    /// The user namespace whose `CAP_SYS_PTRACE` it takes to look into it,
    /// or `None` if others of the user of its processes may.
    fn guard(&self) -> Option<UserNs> {
        let is_open = self.core.dumpable() == Dumpable::ToUser;
        (!is_open).then(|| self.owner.clone())
    }

    pub fn barriers(&self) -> &AtomicU32 {
        &self.barriers
    }

    /// Orders the memory accesses of every thread that shares this address
    /// space around the call, and has the CPU of each do what `also` says.
    pub fn barrier(&self, also: Also) {
        tlb::barrier(Scope::User(&self.root), also);
    }

    /// Runs `f` on the address space. `f` must not block. What `f` took out
    /// of it is free by the time this returns.
    pub fn with<R>(&self, f: impl FnOnce(&mut AddressSpace) -> R) -> R {
        let mut space = self.alone();
        let result = f(&mut space);
        let remains = space.take_remains();
        drop(space);
        if let Some(remains) = remains {
            self.free(remains, || {});
        }
        result
    }

    /// [`Mm::with`] for a caller that holds nothing, when `f` may take a lot
    /// out: other threads have their turns while that is freed.
    pub fn with_turns<R>(&self, f: impl FnOnce(&mut AddressSpace) -> R) -> R {
        let (result, remains) = {
            let mut space = self.alone();
            (f(&mut space), space.take_remains())
        };
        if let Some(remains) = remains {
            self.free(remains, sched::reschedule_if_needed);
        }
        result
    }

    /// Frees `remains` with a call of `between` after each table.
    fn free(&self, mut remains: Remains, between: impl Fn()) {
        /// How many tables go before their pages are counted.
        const TABLES: usize = 64;
        let mut is_more = true;
        while is_more {
            let mut gone = Resident::default();
            is_more = (0..TABLES).all(|_| {
                let is_freed = remains.free_one(&self.root, &mut gone);
                between();
                is_freed
            });
            self.alone().went(gone);
        }
    }

    /// Runs `f` on the address space like [`Mm::with`], and when a fault in
    /// it found a file page missing from memory, reads the page with the
    /// lock dropped and runs `f` again. `f` must not block, and must be
    /// safe to run again from the start. A page that cannot be read leaves
    /// `f`'s result as it was. Pages that a program may need after those
    /// that `f` mapped are read ahead, and `f` does not wait for them.
    pub fn with_faults<R>(&self, mut f: impl FnMut(&mut AddressSpace) -> R) -> R {
        let (result, _) = self.with_reads(FaultFrom::Kernel, || {
            let mut space = self.alone();
            let result = f(&mut space);
            let (missing, remains) = (space.take_missing(), space.take_remains());
            drop(space);
            if let Some(remains) = remains {
                self.free(remains, || {});
            }
            (result, missing)
        });
        result
    }

    /// Runs `copy` on each page's part of the `len` bytes at `start`, with
    /// the address and the range of the bytes, until it fails. Returns how
    /// many bytes that went well for.
    pub fn by_page(
        &self,
        start: u64,
        len: usize,
        mut copy: impl FnMut(&mut AddressSpace, u64, Range<usize>) -> Result<(), abi::Errno>,
    ) -> usize {
        let mut done = 0;
        self.with_faults(|space| {
            while done < len {
                let at = start.wrapping_add(done as u64);
                let in_page = PAGE_SIZE - at as usize % PAGE_SIZE;
                let part = in_page.min(len - done);
                if copy(space, at, done..done + part).is_err() {
                    return;
                }
                done += part;
            }
        });
        done
    }

    /// The address space with nobody else in it.
    #[inline]
    fn alone(&self) -> SplitLockGuard<'_, AddressSpace, Faulted> {
        let mut space = self.space.lock();
        space.notes().for_each(|faulted| space.settle(faulted));
        space
    }

    /// Runs `f`, which says what page it misses, until it misses none or
    /// that cannot be read, with none of the locks that `f` takes held while
    /// it is. Also says whether a page was read, or why the one it misses
    /// is not there.
    fn with_reads<R>(
        &self,
        from: FaultFrom,
        mut f: impl FnMut() -> (R, Option<Missing>),
    ) -> (R, Result<bool, Unread>) {
        let mut has_read = false;
        loop {
            let (result, missing) = f();
            let read = |missing: &Missing| {
                way::read_page(from, || {
                    profile::measure(Work::PAGE_READ, || sched::patiently(|| missing.resolve()))
                })
            };
            match missing {
                Some(next) if next.is_next() => {
                    // Nobody waits for it.
                    if !next.file().is_some_and(vfs::gate::is_before) {
                        let _ = read(&next);
                    }
                    return (result, Ok(has_read));
                }
                Some(missing) => {
                    if vfs::gate::is_closed() && from == FaultFrom::User {
                        if let Some(path) = missing.file() {
                            fuse::gate::wait_for_page(path);
                        }
                    }
                    if let Err(why) = read(&missing) {
                        return (result, Err(why));
                    }
                    has_read |= !missing.is_write();
                    memory::fault_read();
                }
                None => return (result, Ok(has_read)),
            }
        }
    }

    /// Resolves the fault of `thread`, the caller, at `address`, and counts
    /// it. One that comes `from` user mode may rest here.
    pub fn fault(
        &self,
        thread: &Thread,
        address: VirtAddr,
        access: Access,
        from: FaultFrom,
    ) -> Result<(), Fault> {
        let (resolved, read) = self.with_reads(from, || self.resolve(address, access));
        let has_read = match read {
            Ok(has_read) => has_read,
            Err(Unread::Fault(why)) => return Err(why),
            // The thread comes back for the page.
            Err(Unread::GaveWay) => return Ok(()),
        };
        resolved?;
        thread.faults.count(has_read);
        perf::fault(thread, address.as_u64(), has_read, from);
        Ok(())
    }

    /// Runs `f`, which changes nothing, on the address space, with others at
    /// the same time if threads share it. `f` must not block.
    pub fn look<R>(&self, f: impl FnOnce(&AddressSpace) -> R) -> R {
        match self.space.share() {
            Some(space) => f(&space),
            None => f(&self.alone()),
        }
    }

    /// Resolves a fault as far as it goes without sleeping, with others at
    /// the same time if threads share the address space.
    fn resolve(&self, address: VirtAddr, access: Access) -> (Result<(), Fault>, Option<Missing>) {
        if let Some(space) = self.space.share() {
            let mut outcome = Outcome::default();
            let resolved = space.resolve(address, access, true, &mut outcome);
            if space.note().add(&outcome) && !self.has_grown.load(Ordering::Relaxed) {
                self.has_grown.store(true, Ordering::Relaxed);
            }
            // What nothing maps may be for a stack to grow to.
            if resolved != Err(Fault::Unmapped) {
                return (resolved.map(|_| ()), outcome.missing);
            }
        }
        let mut space = self.alone();
        let resolved = space.handle_fault(address, access);
        (resolved, space.take_missing())
    }

    /// Whether a thread runs in it. After the last one its mappings go.
    pub fn has_threads(&self) -> bool {
        self.threads.load(Ordering::Acquire) != 0
    }

    /// Takes `advice` for `range` as [`AddressSpace::advise`] does, in steps
    /// if it is about pages, with others at the same time if it can. The
    /// caller holds nothing.
    pub fn advise(&self, range: Range<u64>, advice: Advice) -> Result<(), abi::Errno> {
        if matches!(advice, Advice::Keep { .. }) {
            return self.with(|space| space.advise(range, advice));
        }
        let mut at = range.start;
        let mut hole = false;
        while at < range.end {
            let step = self.advise_step(at..range.end, advice)?;
            let step = step.ok_or(abi::Errno::ENOMEM)?;
            hole |= step.start > at;
            at = step.end;
            sched::reschedule_if_needed();
        }
        match hole {
            true => Err(abi::Errno::ENOMEM),
            false => Ok(()),
        }
    }

    /// Takes `advice` for the first part of `range`, as long as one hold of
    /// the lock is to be, and returns that part: `None` if nothing is mapped
    /// there.
    fn advise_step(
        &self,
        range: Range<u64>,
        advice: Advice,
    ) -> Result<Option<Range<u64>>, abi::Errno> {
        // The most pages there ever were is known once those that came are
        // counted, which has to be before some go.
        let has_grown =
            self.has_grown.load(Ordering::Relaxed) && self.has_grown.swap(false, Ordering::Relaxed);
        let shared = (!has_grown && advice.is_shared())
            .then(|| self.space.share())
            .flatten();
        if let Some(space) = shared {
            let Some(step) = space.first_step(range) else {
                return Ok(None);
            };
            let mut outcome = Outcome::default();
            let advised = space.advise_beside(step.clone(), advice, &mut outcome);
            space.note().add(&outcome);
            return advised.map(|()| Some(step));
        }
        let mut space = self.alone();
        let Some(step) = space.first_step(range) else {
            return Ok(None);
        };
        let advised = space.advise(step.clone(), advice);
        let pushed = space.take_pushed();
        drop(space);
        if !pushed.is_empty() {
            crate::mm::swap::write(pushed, &Choice::all());
        }
        advised.map(|()| Some(step))
    }

    fn activate(&self) {
        self.root.activate();
    }

    /// Whether its tables are those of `root`, which stay for as long as this
    /// does.
    #[cfg(feature = "kvm")]
    pub fn has_root(&self, root: &Arc<Root>) -> bool {
        Arc::ptr_eq(&self.root, root)
    }
}

/// The address space that a thread runs in. The last thread to let go of it
/// frees its memory, even while someone else has it for a moment, such as who
/// takes a truncated file's pages out of every address space. So whoever
/// waited for the process, or needs the memory that its end was to free,
/// finds it free.
struct ThreadMm {
    mm: Arc<Mm>,
    /// Its number, kept here because every futex call needs that and nothing
    /// else of it.
    serial: u64,
}

impl ThreadMm {
    fn new(mm: Arc<Mm>) -> ThreadMm {
        mm.threads.fetch_add(1, Ordering::Relaxed);
        let serial = mm.serial();
        ThreadMm { mm, serial }
    }
}

impl core::ops::Deref for ThreadMm {
    type Target = Arc<Mm>;

    fn deref(&self) -> &Arc<Mm> {
        &self.mm
    }
}

impl Drop for ThreadMm {
    fn drop(&mut self) {
        if self.mm.threads.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.with_turns(AddressSpace::clear);
        }
    }
}

/// Counts what CPUs noted while they shared the address space before it
/// goes, which its drop checks against the pages its tables map. Its
/// threads count that as they leave it, but the last to let go of it may be
/// none of them: an io_uring worker that still fills the memory of a program
/// that ran another, a caller of `process_vm_readv`, reclaim.
impl Drop for Mm {
    fn drop(&mut self) {
        drop(self.alone());
    }
}

/// What each signal does, shared per `CLONE_SIGHAND`.
pub struct SignalHandlers {
    /// Processes that came of each other by `fork` have one table until one
    /// of them changes it, as few do.
    actions: IrqSpinLock<Arc<Actions>>,
}

/// The action of each signal.
#[derive(Clone)]
struct Actions([KernelSigaction; NSIG]);

impl Actions {
    /// Those of a program that has changed none.
    fn initial() -> Arc<Actions> {
        static INITIAL: Once<Arc<Actions>> = Once::new();
        INITIAL
            .call_once(|| Arc::new(Actions([KernelSigaction::zeroed(); NSIG])))
            .clone()
    }
}

impl SignalHandlers {
    pub fn new() -> Arc<SignalHandlers> {
        Arc::new(SignalHandlers {
            actions: IrqSpinLock::new(Actions::initial()),
        })
    }

    /// An unshared copy, for `clone` without `CLONE_SIGHAND`.
    fn copy(&self) -> Arc<SignalHandlers> {
        let actions = self.actions.lock().clone();
        Arc::new(SignalHandlers {
            actions: IrqSpinLock::new(actions),
        })
    }

    /// The action of `signal`.
    pub fn action(&self, signal: Signal) -> KernelSigaction {
        self.actions.lock().0[signal.0 as usize - 1]
    }

    /// The signals that have a handler.
    pub fn caught(&self) -> u64 {
        self.whose(|handler| !matches!(handler, signal::SIG_DFL | signal::SIG_IGN))
    }

    /// The signals that are ignored, whatever comes of the default.
    pub fn ignored(&self) -> u64 {
        self.whose(|handler| handler == signal::SIG_IGN)
    }

    /// The signals whose handler `is` so.
    fn whose(&self, is: impl Fn(u64) -> bool) -> u64 {
        let actions = self.actions.lock();
        (actions.0.iter().enumerate())
            .filter(|(_, action)| is(action.sa_handler))
            .fold(0, |set, (index, _)| set | 1 << index)
    }

    pub fn set_action(&self, signal: Signal, action: KernelSigaction) {
        Arc::make_mut(&mut self.actions.lock()).0[signal.0 as usize - 1] = action;
    }

    /// What `execve` and `CLONE_CLEAR_SIGHAND` do: caught signals go back to
    /// their default action, ignored ones stay ignored.
    fn reset_caught(&self) {
        let is_ignored = |action: &KernelSigaction| action.sa_handler == signal::SIG_IGN;
        let mut actions = self.actions.lock();
        if !actions.0.iter().any(is_ignored) {
            *actions = Actions::initial();
            return;
        }
        for action in &mut Arc::make_mut(&mut actions).0 {
            if !is_ignored(action) {
                *action = KernelSigaction::zeroed();
            }
        }
    }
}

/// The signal state of one thread.
pub struct ThreadSignals {
    /// Blocked signals, bit `n - 1` for signal `n`.
    pub mask: u64,
    pub altstack: SigaltStack,
    /// Signals sent to this thread.
    pending: Pending,
    /// The mask to restore once a handler is set up or the call returns:
    /// `rt_sigsuspend` and `ppoll` replace the mask for their wait only.
    pub saved_mask: Option<u64>,
    /// The blocked signals that `rt_sigtimedwait` waits for, which are not
    /// in `mask` meanwhile. One is kept as a blocked signal is, whatever its
    /// action.
    pub awaited: u64,
}

impl ThreadSignals {
    fn new(mask: u64, altstack: SigaltStack) -> ThreadSignals {
        ThreadSignals {
            mask,
            altstack,
            pending: Pending::default(),
            saved_mask: None,
            awaited: 0,
        }
    }
}

/// The signals sent to a thread, and those that it blocks.
#[derive(Default)]
pub struct Signs {
    pending: AtomicU64,
    mask: AtomicU64,
}

impl Show for ThreadSignals {
    type Sign = Signs;

    #[inline(always)]
    fn show(&self, sign: &Signs) {
        sign.pending.store(self.pending.set(), Ordering::Release);
        sign.mask.store(self.mask, Ordering::Release);
    }
}

/// The parts of a thread `clone` shares or copies, and `execve` and `exit`
/// replace. `None` once the thread has exited.
#[derive(Default)]
struct Resources {
    mm: Option<ThreadMm>,
    files: Option<Arc<FdTable>>,
    fs: Option<Arc<FsContext>>,
    /// The semaphore operations to take back, once there may be some.
    undo: Option<Arc<Undo>>,
    namespaces: Option<Arc<Namespaces>>,
}

impl Resources {
    fn new(
        mm: Option<Arc<Mm>>,
        files: Arc<FdTable>,
        fs: Arc<FsContext>,
        namespaces: Arc<Namespaces>,
    ) -> Resources {
        Resources {
            mm: mm.map(ThreadMm::new),
            files: Some(files),
            fs: Some(fs),
            undo: None,
            namespaces: Some(namespaces),
        }
    }
}

/// The end of one thread, for the pidfds that name it.
pub struct ThreadEnd {
    pub tid: Pid,
    pub serial: u64,
    /// With what the thread ended, as `wait4` has it, once `done` is set.
    status: AtomicU32,
    done: AtomicBool,
    pub head: Arc<Head>,
}

impl ThreadEnd {
    pub fn new(tid: Pid, serial: u64) -> Arc<ThreadEnd> {
        Arc::new(ThreadEnd {
            tid,
            serial,
            status: AtomicU32::new(0),
            done: AtomicBool::new(false),
            head: Arc::new(Head::new()),
        })
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    /// The status word of the thread, if that has ended.
    pub fn status(&self) -> Option<u32> {
        self.is_done().then(|| self.status.load(Ordering::Relaxed))
    }

    fn complete(&self, status: ExitStatus) {
        self.status.store(status.wait_status(), Ordering::Relaxed);
        self.done.store(true, Ordering::Release);
        self.head.notify(PollEvents::IN | PollEvents::HUP);
    }
}

/// Something one task waits for and another finishes once.
pub struct Completion {
    done: AtomicBool,
    finished: WaitQueue,
}

impl Completion {
    pub fn new() -> Arc<Completion> {
        Arc::new(Completion {
            done: AtomicBool::new(false),
            finished: WaitQueue::new(),
        })
    }

    pub fn complete(&self) {
        self.done.store(true, Ordering::Release);
        self.finished.wake_all();
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }
}

/// What ended a wait of a thread before it had what it waited for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Interrupted {
    /// How the call goes on.
    pub restart: Restart,
    /// The wait [gave way](way) to a rest, which its call may have turned into
    /// another error.
    pub gave_way: bool,
}

/// The user side of a task.
pub struct Thread {
    /// When this thread was created, on the host clock.
    pub started: Instant,
    /// `execve` gives the process's id to the thread that calls it.
    tid: AtomicI32,
    process: Arc<Process>,
    cred: work::DropInTask<cred::Slot>,
    login: SpinLock<cred::Login>,
    no_new_privs: AtomicBool,
    keyrings: SpinLock<keys::Held>,
    seccomp: Seccomp,
    /// Why a system call takes more than the call. A thread without limits
    /// and without a tracer has none, which is all its calls look at.
    call_work: AtomicU8,
    trace: Trace,
    /// The thread in its real user's count.
    counted: IrqSpinLock<Option<Counted>>,
    /// The thread took the user it changed to over `RLIMIT_NPROC`.
    over_nproc: AtomicBool,
    resources: Own<Resources>,
    signals: SignedLock<ThreadSignals>,
    /// Set when the thread may have something to do on its way back to
    /// user mode: a signal to take, a stop, or an exit.
    notify: AtomicBool,
    /// The thread took its control group past a limit on memory and has yet
    /// to settle that.
    owes_memory: AtomicBool,
    /// The thread is in a page fault that is to go without a new page, as its
    /// control group has no room for one.
    lacks_room: AtomicBool,
    /// Another thread's `execve` ends this one.
    exit_requested: AtomicBool,
    /// It is a kernel thread that works for the process, whose number it has.
    pub is_helper: bool,
    /// When the first timer on each clock of its own time is due.
    cpu_next: cputime::Next,
    /// Something holds the thread in the kernel for as long as a freeze of
    /// its control group would. Written under the lock of the process's
    /// threads.
    resting: AtomicBool,
    /// What others leave for the thread to do.
    work: work::Queue,
    /// The rings it uses.
    pub rings: uring::Attached,
    /// It has begun to end, and needs the process's workers no more.
    is_leaving: AtomicBool,
    /// It counts in [`State::to_stop`], under whose lock this changes.
    owes_stop: AtomicBool,
    pub translation: translation::Translation,
    /// How to restart the system call a signal interrupts.
    restart: IrqSpinLock<Option<Interrupted>>,
    /// Whether `restart` says so, which is seldom and which every call asks.
    may_restart: AtomicBool,
    /// Whether the kernel makes a call of it again of which something is left.
    /// Only the thread itself changes and reads it.
    makes_again: AtomicBool,
    /// What it does in the kernel, for its waits.
    at: way::At,
    /// The interrupted call that `restart_syscall` or the kernel goes on with.
    resume: IrqSpinLock<Option<signal::Kept>>,
    /// What the thread waits for in `semop` while it rests.
    semaphore_wait: IrqSpinLock<Option<sem::Wait>>,
    /// `set_tid_address`: where to clear the tid and wake a futex at exit.
    clear_child_tid: AtomicU64,
    /// `set_robust_list`: the head of the robust futex list.
    robust_list: AtomicU64,
    /// What it has to do with futexes that the kernel hands over.
    pub stake: futex::pi::Stake,
    pub rseq: rseq::Registration,
    /// The `vfork` parent waits for this until the thread execs or exits.
    vfork: IrqSpinLock<Option<Arc<Completion>>>,
    /// The compatibility flags and execution domain set by `personality`.
    pub persona: AtomicU32,
    /// The priority of its I/O, as `ioprio_set` gives the first one, which
    /// threads made with `CLONE_IO` share.
    pub io_context: Once<Arc<AtomicU16>>,
    /// What `set_mempolicy` set, as `syscall::numa` packs it.
    pub policy: AtomicU64,
    pub timer_slack: TimerSlack,
    pub store_bypass: bypass::Choice,
    pub branches: branches::Choice,
    /// Made when a pidfd first names the thread.
    end: IrqSpinLock<Option<Arc<ThreadEnd>>>,
    /// Its places in the table of threads.
    places: table::Places,
    /// The CPU time the thread was last said to have spent.
    shown_time: IrqSpinLock<Split>,
    faults: FaultCounter,
    io: IoCounter,
    /// The events that count what it does.
    pub perf: perf::Watched,
    /// The thread's name, `PR_SET_NAME` and `/proc/<pid>/comm`: up to 15
    /// bytes and a NUL.
    comm: IrqSpinLock<[u8; COMM_LEN]>,
    /// FPU, SIMD and TLS registers while the task is switched out. Only
    /// the scheduler switching the task and the task itself touch it.
    context: UnsafeCell<UserContext>,
    /// Where `context` was written last. Who may touch that may touch this.
    pub(crate) parked: Parked,
}

// SAFETY: `context` is reached only by the task itself while it runs and by
// the scheduler of the CPU that switches it out or in; a CPU switches a
// task in only after the one that switched it out has cleared its
// `on_cpu`.
unsafe impl Sync for Thread {}

impl Thread {
    /// Whether `personality` set `flag`, one of [`persona`].
    pub fn has_persona(&self, flag: u32) -> bool {
        self.persona.load(Ordering::Relaxed) & flag != 0
    }

    /// Whether `personality` set the domain of 32-bit programs.
    pub fn is_linux32(&self) -> bool {
        persona::is_linux32(self.persona.load(Ordering::Relaxed))
    }

    fn new(
        tid: Pid,
        process: Arc<Process>,
        cred: Arc<Cred>,
        counted: Option<Counted>,
        resources: Resources,
        signals: ThreadSignals,
        context: UserContext,
    ) -> Thread {
        Thread {
            tid: AtomicI32::new(tid),
            started: if tid == process.pid() {
                process.started
            } else {
                time::now()
            },
            process,
            cred: cred::Slot::new(cred).into(),
            login: SpinLock::new(cred::Login::UNSET),
            no_new_privs: AtomicBool::new(false),
            keyrings: SpinLock::new(keys::Held::default()),
            seccomp: Seccomp::new(),
            call_work: AtomicU8::new(0),
            translation: translation::Translation::default(),
            trace: Trace::new(),
            counted: IrqSpinLock::new(counted),
            over_nproc: AtomicBool::new(false),
            resources: Own::new(resources),
            signals: SignedLock::new(signals),
            notify: AtomicBool::new(false),
            owes_memory: AtomicBool::new(false),
            lacks_room: AtomicBool::new(false),
            exit_requested: AtomicBool::new(false),
            is_helper: false,
            cpu_next: cputime::Next::never(),
            resting: AtomicBool::new(false),
            work: work::Queue::new(),
            rings: uring::Attached::new(),
            is_leaving: AtomicBool::new(false),
            owes_stop: AtomicBool::new(false),
            restart: IrqSpinLock::new(None),
            may_restart: AtomicBool::new(false),
            makes_again: AtomicBool::new(false),
            at: way::At::new(),
            resume: IrqSpinLock::new(None),
            semaphore_wait: IrqSpinLock::new(None),
            clear_child_tid: AtomicU64::new(0),
            persona: AtomicU32::new(0),
            robust_list: AtomicU64::new(0),
            stake: futex::pi::Stake::default(),
            rseq: rseq::Registration::default(),
            vfork: IrqSpinLock::new(None),
            io_context: Once::new(),
            policy: AtomicU64::new(0),
            timer_slack: TimerSlack::new(),
            store_bypass: bypass::Choice::default(),
            branches: branches::Choice::default(),
            end: IrqSpinLock::new(None),
            places: table::Places::default(),
            shown_time: IrqSpinLock::new(Split::default()),
            faults: FaultCounter::new(),
            io: IoCounter::new(),
            perf: perf::Watched::new(),
            comm: IrqSpinLock::new([0; COMM_LEN]),
            context: UnsafeCell::new(context),
            parked: Parked::new(),
        }
    }

    pub fn tid(&self) -> Pid {
        self.tid.load(Ordering::Relaxed)
    }

    /// The thread's id in its own pid namespace.
    pub fn shown_tid(&self) -> Pid {
        self.process.pid_ns().shown(self.tid())
    }

    /// The thread's name, without its NUL.
    pub fn comm(&self) -> Vec<u8> {
        comm_text(&self.padded_comm())
    }

    /// The name, then zeros.
    pub(crate) fn padded_comm(&self) -> [u8; COMM_LEN] {
        *self.comm.lock()
    }

    /// Names the thread with the first 15 bytes of `name`, up to a NUL.
    pub fn set_comm(&self, name: &[u8]) {
        let name = name.split(|&byte| byte == 0).next().unwrap_or_default();
        let mut comm = [0; COMM_LEN];
        let len = name.len().min(COMM_LEN - 1);
        comm[..len].copy_from_slice(&name[..len]);
        *self.comm.lock() = comm;
    }

    pub fn process(&self) -> &Arc<Process> {
        &self.process
    }

    /// The end of the thread, or of its id, which `execve` replaces. Call
    /// it under the lock of the process's threads, which a thread leaves
    /// before it ends.
    pub fn end(&self) -> Arc<ThreadEnd> {
        self.end
            .lock()
            .get_or_insert_with(|| ThreadEnd::new(self.tid(), next_serial()))
            .clone()
    }

    /// Whether `end` is this thread's.
    pub fn ends_with(&self, end: &Arc<ThreadEnd>) -> bool {
        self.end
            .lock()
            .as_ref()
            .is_some_and(|own| Arc::ptr_eq(own, end))
    }

    /// The thread's id stops naming it, as if a thread ended with `status`.
    fn finish_end(&self, status: ExitStatus) {
        let end = self.end.lock().take();
        if let Some(end) = end {
            end.complete(status);
        }
    }

    /// Has `change` replace what the thread shares with others, as only the
    /// thread itself does.
    fn change_resources<R>(&self, change: impl FnOnce(&mut Resources) -> R) -> R {
        let is_own = with_current(|task| task.user().is_some_and(|own| core::ptr::eq(own, self)));
        assert!(is_own, "another thread's resources");
        // SAFETY: the calling thread is the one they belong to.
        unsafe { self.resources.change(change) }
    }

    /// The calling thread's address space.
    pub fn mm(&self) -> Arc<Mm> {
        self.live_mm().expect("thread has exited")
    }

    /// The calling thread's descriptor table.
    #[inline]
    pub fn files(&self) -> Arc<FdTable> {
        self.live_files().expect("thread has exited")
    }

    /// The address space of any thread; `None` once it lets go of it on
    /// its way out.
    pub fn live_mm(&self) -> Option<Arc<Mm>> {
        self.resources.peek().mm.as_deref().cloned()
    }

    pub fn live_files(&self) -> Option<Arc<FdTable>> {
        self.resources.peek().files.clone()
    }

    pub fn live_fs(&self) -> Option<Arc<FsContext>> {
        self.resources.peek().fs.clone()
    }

    /// Runs `look` on the descriptor table of any thread, or not once it let go
    /// of that. The table has no other reference for it, so what the thread
    /// closes with the table is closed as soon as without this.
    ///
    /// Interrupts are off meanwhile. `look` takes no memory, does not block, and
    /// takes no lock under which somebody looks at what a thread shares.
    pub fn with_files<R>(&self, look: impl FnOnce(&FdTable) -> R) -> Option<R> {
        self.resources.peek().files.as_deref().map(look)
    }

    /// The same for its address space.
    pub fn with_space<R>(&self, look: impl FnOnce(&AddressSpace) -> R) -> Option<R> {
        let resources = self.resources.peek();
        resources.mm.as_ref().map(|mm| mm.look(look))
    }

    /// What it takes back when it ends, if there may be some.
    fn live_undo(&self) -> Option<Arc<Undo>> {
        self.resources.peek().undo.clone()
    }

    pub fn live_namespaces(&self) -> Option<Arc<Namespaces>> {
        self.resources.peek().namespaces.clone()
    }

    pub fn namespaces(&self) -> Arc<Namespaces> {
        self.live_namespaces().expect("thread has exited")
    }

    /// Gives the thread another filesystem context and other namespaces, or
    /// those it has.
    pub fn set_places(&self, fs: Arc<FsContext>, namespaces: Arc<Namespaces>) {
        let old = self.change_resources(|resources| {
            let fs = resources.fs.replace(fs);
            (fs, resources.namespaces.replace(namespaces))
        });
        // The last of a mount namespace may write to a disk.
        drop(old);
    }

    /// Gives the thread a descriptor table of its own, a copy of the one it
    /// shares.
    pub fn unshare_files(&self) -> Result<(), abi::Errno> {
        self.own_files(FdTable::try_fork)
    }

    /// Gives the thread a descriptor table of its own, which `copy` makes of
    /// the one it has if it shares that.
    fn own_files(
        &self,
        copy: impl FnOnce(&FdTable) -> Result<FdTable, abi::Errno>,
    ) -> Result<(), abi::Errno> {
        let files = self.files();
        // One is of the thread, and one is here.
        if Arc::strong_count(&files) > 2 {
            let own = Arc::new(copy(&files)?);
            drop(self.change_resources(|resources| resources.files.replace(own)));
        }
        Ok(())
    }

    /// What takes back the thread's semaphore operations at its end.
    pub fn semaphore_undo(&self) -> Arc<Undo> {
        self.change_resources(|resources| {
            let Resources {
                undo, namespaces, ..
            } = resources;
            let namespaces = namespaces.as_ref().expect("thread has exited");
            undo.get_or_insert_with(|| Undo::new(namespaces.ipc.clone()))
                .clone()
        })
    }

    /// Has the thread rest with its `wait` in `semop`.
    pub fn keep_semaphore_wait(&self, wait: sem::Wait) {
        *self.semaphore_wait.lock() = Some(wait);
    }

    /// What it rested with, for the call that is made again.
    pub fn take_semaphore_wait(&self) -> Option<sem::Wait> {
        self.semaphore_wait.lock().take()
    }

    /// What `look` says of that, if there is any.
    pub fn look_at_semaphore_wait<R>(&self, look: impl FnOnce(&sem::Wait) -> R) -> Option<R> {
        self.semaphore_wait.lock().as_ref().map(look)
    }

    fn waits_for_semaphores(&self) -> bool {
        self.semaphore_wait.lock().is_some()
    }

    /// The thread no longer shares what takes back its semaphore
    /// operations, which happens if nobody else does either.
    pub fn leave_semaphores(&self) {
        if let Some(wait) = self.take_semaphore_wait() {
            wait.cancel();
        }
        let undo = self.change_resources(|resources| resources.undo.take());
        if let Some(undo) = undo {
            Undo::leave(undo, self.process.pid());
        }
    }

    /// The calling thread's filesystem context.
    pub fn fs(&self) -> Arc<FsContext> {
        self.live_fs().expect("thread has exited")
    }

    /// Whether the thread has `fs` for its filesystem context.
    fn uses_fs(&self, fs: &Arc<FsContext>) -> bool {
        let resources = self.resources.peek();
        resources
            .fs
            .as_ref()
            .is_some_and(|own| Arc::ptr_eq(own, fs))
    }

    /// Runs `f` on the thread's signal state. `signal::change_mask` changes
    /// what the thread blocks.
    #[inline]
    pub fn with_signals<R>(&self, f: impl FnOnce(&mut ThreadSignals) -> R) -> R {
        f(&mut self.signals.lock())
    }

    /// Makes the thread look for signals, stops and exits on its way back
    /// to user mode. Whoever does this after the thread took its last notice
    /// sees what the thread did before that.
    pub fn notify(&self) {
        self.notify.swap(true, Ordering::AcqRel);
    }

    fn is_notified(&self) -> bool {
        self.notify.load(Ordering::Acquire)
    }

    /// Whether [`Thread::notify`] was called since the last time. The thread
    /// asks with interrupts masked, right before it is in user mode.
    ///
    /// Most times it was not, so a look comes first. That is no barrier and need
    /// not be one: who calls `notify` from another CPU goes on to
    /// [`sched::interrupt`], which takes the lock of the thread's CPU. A thread
    /// that runs by then gets an interrupt, which waits until the thread is in
    /// user mode and has it ask again. One that is switched to later takes the
    /// lock after that, and finds the flag here.
    pub(crate) fn take_notify(&self) -> bool {
        self.notify.load(Ordering::Relaxed) && self.notify.swap(false, Ordering::AcqRel)
    }

    /// Has the thread, which is the caller or one that has yet to run, settle
    /// with its group's limits on memory before it is in user mode again.
    pub(crate) fn owe_memory(&self) {
        self.owes_memory.store(true, Ordering::Relaxed);
        self.notify();
    }

    pub(crate) fn owes_memory(&self) -> bool {
        self.owes_memory.load(Ordering::Relaxed)
    }

    pub(crate) fn take_owed_memory(&self) -> bool {
        self.owes_memory() && self.owes_memory.swap(false, Ordering::Relaxed)
    }

    pub(crate) fn set_lacks_room(&self, lacks: bool) {
        self.lacks_room.store(lacks, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn lacks_room(&self) -> bool {
        self.lacks_room.load(Ordering::Relaxed)
    }

    /// The call that said how to restart it goes on, or is made again at once.
    pub fn forget_restart(&self) {
        self.take_restart();
    }

    /// Records how to restart the call a signal is interrupting.
    pub fn set_restart(&self, restart: Restart) {
        *self.restart.lock() = Some(Interrupted {
            restart,
            gave_way: false,
        });
        self.may_restart.store(true, Ordering::Relaxed);
    }

    /// Notes that the wait that was just interrupted [gave way](way).
    fn note_way(&self) {
        if let Some(interrupted) = &mut *self.restart.lock() {
            interrupted.gave_way = true;
        }
    }

    /// Does `change` to what is left of the call, if a rest has interrupted it.
    /// Reports whether one has.
    fn change_left(&self, change: impl FnOnce(&mut signal::Left)) -> bool {
        // Only the thread itself says so and asks.
        if !self.may_restart.load(Ordering::Relaxed) {
            return false;
        }
        match &mut *self.restart.lock() {
            Some(Interrupted {
                restart: Restart::Rested(rested),
                ..
            }) => {
                change(&mut rested.left);
                true
            }
            _ => false,
        }
    }

    /// Whether a rest has interrupted the call, and nothing else.
    pub fn makes_call_again(&self) -> bool {
        self.change_left(|_| {})
    }

    #[inline]
    pub fn take_restart(&self) -> Option<Restart> {
        self.take_interrupted().map(|it| it.restart)
    }

    /// [`Thread::take_restart`], with the note on how the wait ended.
    #[inline]
    pub(crate) fn take_interrupted(&self) -> Option<Interrupted> {
        // Only the thread itself says so and asks.
        if !self.may_restart.load(Ordering::Relaxed) {
            return None;
        }
        self.may_restart.store(false, Ordering::Relaxed);
        self.restart.lock().take()
    }

    pub fn set_resume(&self, resume: Option<Resume>) {
        *self.resume.lock() = resume.map(signal::Kept::Resume);
    }

    /// What `restart_syscall` goes on with.
    pub(super) fn resume(&self) -> Option<Resume> {
        match *self.resume.lock() {
            Some(signal::Kept::Resume(call)) => Some(call),
            _ => None,
        }
    }

    /// Has the thread make a call again of which this is `left`, or go on with
    /// something else.
    pub(crate) fn set_left(&self, left: Option<signal::Left>) {
        self.makes_again.store(left.is_some(), Ordering::Relaxed);
        *self.resume.lock() = left.map(signal::Kept::Left);
    }

    #[inline]
    fn left(&self) -> Option<signal::Left> {
        if !self.makes_again.load(Ordering::Relaxed) {
            return None;
        }
        match *self.resume.lock() {
            Some(signal::Kept::Left(left)) => Some(left),
            _ => None,
        }
    }

    pub fn take_resume(&self) -> Option<Resume> {
        let resume = self.resume();
        self.set_resume(None);
        resume
    }

    pub fn set_clear_child_tid(&self, address: u64) {
        self.clear_child_tid.store(address, Ordering::Relaxed);
    }

    pub fn set_robust_list(&self, head: u64) {
        self.robust_list.store(head, Ordering::Relaxed);
    }

    pub fn robust_list(&self) -> u64 {
        self.robust_list.load(Ordering::Relaxed)
    }

    /// Lets the `vfork` parent go, once.
    fn finish_vfork(&self) {
        if let Some(completion) = self.vfork.lock().take() {
            completion.complete();
        }
    }

    pub(crate) fn context(&self) -> *mut UserContext {
        self.context.get()
    }

    /// Makes the CPU translate this thread's user addresses, or none once
    /// it has exited.
    #[inline]
    pub(crate) fn activate_address_space(&self) {
        match &self.resources.peek().mm {
            Some(mm) => mm.activate(),
            None => user::deactivate(),
        }
        self.take_branches();
    }
}

/// Runs `f` on the calling thread.
#[inline]
pub fn with_thread<R>(f: impl FnOnce(&Thread) -> R) -> R {
    with_current(|task| f(task.user().expect("a kernel thread has no user side")))
}

/// Runs `f` on what the calling thread shares with others, for which it
/// takes no reference: the threads of a process would all write to the same
/// count, on every call.
#[inline]
fn with_resources<R>(f: impl FnOnce(&Resources) -> R) -> R {
    // SAFETY: they are the calling thread's.
    with_thread(|thread| unsafe { thread.resources.with(f) })
}

/// Runs `f` on the calling thread's descriptor table.
#[inline]
pub fn with_files<R>(f: impl FnOnce(&FdTable) -> R) -> R {
    with_resources(|own| f(own.files.as_ref().expect("thread has exited")))
}

/// The file open as `fd` in the calling thread's descriptor table.
#[inline]
pub fn file(fd: i32) -> Result<Arc<OpenFile>, abi::Errno> {
    with_files(|files| files.get(fd))
}

/// Has a call wait that is about to use the files open as `fds`, and has done
/// nothing yet: see [`vfs::gate`].
#[inline]
pub fn pass_gate(fds: &[i32]) {
    if vfs::gate::is_closed() {
        pass_closed_gate(fds);
    }
}

#[cold]
#[inline(never)]
fn pass_closed_gate(fds: &[i32]) {
    for &fd in fds {
        // The thread rests there, and then nobody else may have the file.
        let path = file(fd).ok().and_then(|file| file.path().cloned());
        path.iter().for_each(vfs::gate::pass);
    }
}

/// Has a call wait at its beginning that comes to files one after another, and
/// passes the gate at each as it may have done something by then. Only one of
/// a process waits that came to a server's files so before.
#[inline]
pub fn pass_gate_first() {
    if vfs::gate::is_closed() {
        fuse::gate::wait_first();
    }
}

/// Notes that the calling process uses `file` in the middle of such a call, or
/// after it.
#[inline]
pub fn passes_gate_with(file: &OpenFile) {
    if vfs::gate::is_closed() && file.path().is_some_and(vfs::gate::is_before) {
        current().process().comes_to_gate();
    }
}

/// [`file`] for a call that has done nothing yet, which passes the gate.
#[inline]
pub fn file_to_use(fd: i32) -> Result<Arc<OpenFile>, abi::Errno> {
    pass_gate(&[fd]);
    file(fd)
}

/// [`file_to_use`] for the length of the call that the thread makes.
#[inline]
pub fn file_for_call(fd: i32) -> Result<ForCall, abi::Errno> {
    pass_gate(&[fd]);
    with_resources(|own| own.files.as_ref().expect("thread has exited").for_call(fd))
}

/// Opens `file` at the lowest free descriptor of the calling thread's table.
pub fn install(file: Arc<OpenFile>, close_on_exec: bool) -> Result<i32, abi::Errno> {
    with_files(|files| files.insert(file, close_on_exec))
}

/// Opens the file that `open` makes at the lowest free descriptor of the
/// calling thread's table, and makes none if there is no free one.
pub fn install_with<E: From<abi::Errno>>(
    close_on_exec: bool,
    open: impl FnOnce() -> Result<Arc<OpenFile>, E>,
) -> Result<i32, E> {
    with_files(|files| {
        let fd = files.reserve()?;
        Ok(fd.fill(open()?, close_on_exec))
    })
}

/// Runs `f` on the calling thread's filesystem context.
#[inline]
pub fn with_fs<R>(f: impl FnOnce(&FsContext) -> R) -> R {
    with_resources(|own| f(own.fs.as_ref().expect("thread has exited")))
}

/// Runs `f` on the calling thread's address space.
#[inline]
pub fn with_mm<R>(f: impl FnOnce(&Arc<Mm>) -> R) -> R {
    with_resources(|own| f(own.mm.as_ref().expect("thread has exited")))
}

/// The number of the calling thread's address space.
#[inline]
pub fn mm_serial() -> u64 {
    with_resources(|own| own.mm.as_ref().expect("thread has exited").serial)
}

/// `SS_DISABLE`: no alternate signal stack.
pub const SS_DISABLE: i32 = 2;

/// An alternate signal stack setting that names no stack.
pub const NO_ALTSTACK: SigaltStack = SigaltStack {
    ss_sp: 0,
    ss_flags: SS_DISABLE,
    _pad: 0,
    ss_size: 0,
};

/// The calling task and its user side.
pub struct Current {
    task: Arc<Task>,
}

impl Current {
    pub fn thread(&self) -> &Thread {
        self.task.user().expect("a kernel thread has no user side")
    }

    pub fn process(&self) -> &Arc<Process> {
        self.thread().process()
    }

    pub fn task(&self) -> &Arc<Task> {
        &self.task
    }
}

/// The running user task. Panics in a kernel thread.
#[inline(always)]
pub fn current() -> Current {
    let task = sched::current();
    assert!(task.user().is_some(), "a kernel thread has no user side");
    Current { task }
}
