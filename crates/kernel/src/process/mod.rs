//! Processes and the user side of tasks.
//!
//! A [`Process`] is a thread group: one pid, its parent, its ids, its
//! credentials and its personality. A [`Thread`] is the user side of one
//! task: the process it belongs to, the per-thread signal state and saved
//! FPU and TLS registers, and the shared parts `clone` chooses between
//! sharing and copying: the address space ([`Mm`]), the descriptor table,
//! the filesystem context and the signal handler table.
//!
//! A system call reaches all of it from [`sched::current`]: the task's
//! `user()` is the calling thread, and its `process()` the caller's
//! process.

mod exec;
mod init;

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::{cell::UnsafeCell, fmt, sync::atomic::AtomicI32, sync::atomic::Ordering};

use abi::{KernelSigaction, Personality, Pod, Rlimit, SigaltStack, Signal};
use vfs::{Cred, FdTable, FsContext};

pub use self::exec::execve;
pub use self::init::start_init;
use crate::{
    arch::{CurrentArch, Paging, User, UserContext},
    kprintln,
    mm::{
        user::{self, AddressSpace},
        PhysAddr,
    },
    sched::{self, Task},
    sync::IrqSpinLock,
};

/// A process or thread id. Thread ids and process ids share one space;
/// a process's id is the id of its first thread.
pub type Pid = i32;

/// The highest signal number, and the size of a signal set in bits.
pub const NSIG: usize = 64;

/// `RLIMIT_NLIMITS`.
pub const RLIMIT_COUNT: usize = 16;
pub const RLIMIT_STACK: usize = 3;
pub const RLIMIT_NOFILE: usize = 7;
pub const RLIM_INFINITY: u64 = u64::MAX;

fn allocate_pid() -> Pid {
    static NEXT: AtomicI32 = AtomicI32::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Every process that has not been reaped, by pid.
static PROCESSES: IrqSpinLock<BTreeMap<Pid, Weak<Process>>> = IrqSpinLock::new(BTreeMap::new());

pub fn find(pid: Pid) -> Option<Arc<Process>> {
    PROCESSES.lock().get(&pid)?.upgrade()
}

/// How many processes exist, zombies included.
pub fn count() -> usize {
    PROCESSES
        .lock()
        .values()
        .filter(|process| process.strong_count() > 0)
        .count()
}

/// Whether a live process is in group `pgid`, within session `sid` if
/// given.
pub fn group_exists(pgid: Pid, sid: Option<Pid>) -> bool {
    let processes: alloc::vec::Vec<Arc<Process>> = PROCESSES
        .lock()
        .values()
        .filter_map(Weak::upgrade)
        .collect();
    processes.iter().any(|process| {
        let group = process.group();
        group.pgid == pgid && sid.is_none_or(|sid| group.sid == sid)
    })
}

/// How a process ended, as `wait4` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    Exited(u8),
    Killed(Signal),
}

impl ExitStatus {
    /// The status word of `wait4`.
    pub fn wait_status(self) -> u32 {
        match self {
            ExitStatus::Exited(code) => u32::from(code) << 8,
            ExitStatus::Killed(signal) => signal.0,
        }
    }
}

/// The exit code a shell shows: the code, or 128 plus the signal.
impl fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExitStatus::Exited(code) => write!(f, "{code}"),
            ExitStatus::Killed(signal) => write!(f, "{}", 128 + signal.0),
        }
    }
}

/// The session and process group a process belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    pub pgid: Pid,
    pub sid: Pid,
}

/// A thread group.
pub struct Process {
    pid: Pid,
    /// `None` for init.
    parent: Option<Weak<Process>>,
    group: IrqSpinLock<Group>,
    cred: IrqSpinLock<Arc<Cred>>,
    personality: IrqSpinLock<Personality>,
    rlimits: IrqSpinLock<[Rlimit; RLIMIT_COUNT]>,
    /// Set once the last thread has exited: the process is a zombie.
    exit_status: IrqSpinLock<Option<ExitStatus>>,
}

impl Process {
    fn new(
        parent: Option<&Arc<Process>>,
        group: Group,
        cred: Cred,
        personality: Personality,
    ) -> Arc<Process> {
        let infinite = Rlimit {
            rlim_cur: RLIM_INFINITY,
            rlim_max: RLIM_INFINITY,
        };
        let mut rlimits = [infinite; RLIMIT_COUNT];
        rlimits[RLIMIT_STACK].rlim_cur = user::STACK_SIZE;
        rlimits[RLIMIT_NOFILE] = Rlimit {
            rlim_cur: vfs::DEFAULT_NOFILE.into(),
            rlim_max: 4096,
        };
        let process = Arc::new(Process {
            pid: allocate_pid(),
            parent: parent.map(Arc::downgrade),
            group: IrqSpinLock::new(group),
            cred: IrqSpinLock::new(Arc::new(cred)),
            personality: IrqSpinLock::new(personality),
            rlimits: IrqSpinLock::new(rlimits),
            exit_status: IrqSpinLock::new(None),
        });
        PROCESSES
            .lock()
            .insert(process.pid, Arc::downgrade(&process));
        process
    }

    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// The parent's pid, 0 for init.
    pub fn ppid(&self) -> Pid {
        self.parent
            .as_ref()
            .and_then(Weak::upgrade)
            .map_or(0, |parent| parent.pid)
    }

    pub fn group(&self) -> Group {
        *self.group.lock()
    }

    pub fn set_group(&self, group: Group) {
        *self.group.lock() = group;
    }

    pub fn cred(&self) -> Arc<Cred> {
        self.cred.lock().clone()
    }

    /// The ABI the process's image speaks, which `execve` sets.
    pub fn personality(&self) -> Personality {
        *self.personality.lock()
    }

    pub fn rlimit(&self, resource: usize) -> Rlimit {
        self.rlimits.lock()[resource]
    }

    pub fn set_rlimit(&self, resource: usize, limit: Rlimit) {
        self.rlimits.lock()[resource] = limit;
    }
}

/// A user address space and the lock every access goes through. Tasks
/// that share it (`CLONE_VM`) share the `Arc`.
pub struct Mm {
    root: PhysAddr,
    space: IrqSpinLock<AddressSpace>,
}

impl Mm {
    pub fn new(space: AddressSpace) -> Arc<Mm> {
        Arc::new(Mm {
            root: space.root(),
            space: IrqSpinLock::new(space),
        })
    }

    /// Runs `f` on the address space. `f` must not block.
    pub fn with<R>(&self, f: impl FnOnce(&mut AddressSpace) -> R) -> R {
        f(&mut self.space.lock())
    }

    fn activate(&self) {
        CurrentArch::switch_user_root(Some(self.root));
    }
}

/// What each signal does, shared per `CLONE_SIGHAND`.
pub struct SignalHandlers {
    actions: IrqSpinLock<[KernelSigaction; NSIG]>,
}

impl SignalHandlers {
    pub fn new() -> Arc<SignalHandlers> {
        Arc::new(SignalHandlers {
            actions: IrqSpinLock::new([KernelSigaction::zeroed(); NSIG]),
        })
    }

    /// The action of `signal`, numbered from 1.
    pub fn action(&self, signal: usize) -> KernelSigaction {
        self.actions.lock()[signal - 1]
    }

    pub fn set_action(&self, signal: usize, action: KernelSigaction) {
        self.actions.lock()[signal - 1] = action;
    }

    /// What `execve` does: caught signals go back to their default action,
    /// ignored ones stay ignored.
    fn reset_caught(&self) {
        const SIG_IGN: u64 = 1;
        for action in self.actions.lock().iter_mut() {
            if action.sa_handler != SIG_IGN {
                *action = KernelSigaction::zeroed();
            }
        }
    }
}

/// The signal state of one thread.
#[derive(Clone, Copy)]
pub struct ThreadSignals {
    /// Blocked signals, bit `n - 1` for signal `n`.
    pub mask: u64,
    pub altstack: SigaltStack,
}

/// The parts of a thread `clone` shares or copies, and `execve` and `exit`
/// replace. `None` once the thread has exited.
struct Resources {
    mm: Option<Arc<Mm>>,
    files: Option<Arc<FdTable>>,
    fs: Option<Arc<FsContext>>,
    signal_handlers: Arc<SignalHandlers>,
}

/// The user side of a task.
pub struct Thread {
    tid: Pid,
    process: Arc<Process>,
    resources: IrqSpinLock<Resources>,
    signals: IrqSpinLock<ThreadSignals>,
    /// `set_tid_address`: where to clear the tid and wake a futex at exit.
    clear_child_tid: IrqSpinLock<u64>,
    /// `set_robust_list`: the head of the robust futex list.
    robust_list: IrqSpinLock<u64>,
    /// FPU, SIMD and TLS registers while the task is switched out. Only
    /// the scheduler of the home CPU and the task itself touch it.
    context: UnsafeCell<UserContext>,
}

// SAFETY: `context` is reached only by the task itself while it runs and by
// its home CPU's scheduler while it switches; never both at once.
unsafe impl Sync for Thread {}

impl Thread {
    fn new(
        tid: Pid,
        process: Arc<Process>,
        files: Arc<FdTable>,
        fs: Arc<FsContext>,
        signal_handlers: Arc<SignalHandlers>,
    ) -> Thread {
        Thread {
            tid,
            process,
            resources: IrqSpinLock::new(Resources {
                mm: None,
                files: Some(files),
                fs: Some(fs),
                signal_handlers,
            }),
            signals: IrqSpinLock::new(ThreadSignals {
                mask: 0,
                altstack: SigaltStack {
                    ss_sp: 0,
                    ss_flags: SS_DISABLE,
                    _pad: 0,
                    ss_size: 0,
                },
            }),
            clear_child_tid: IrqSpinLock::new(0),
            robust_list: IrqSpinLock::new(0),
            context: UnsafeCell::new(CurrentArch::new_user_context()),
        }
    }

    pub fn tid(&self) -> Pid {
        self.tid
    }

    pub fn process(&self) -> &Arc<Process> {
        &self.process
    }

    pub fn mm(&self) -> Arc<Mm> {
        self.resources.lock().mm.clone().expect("thread has exited")
    }

    pub fn files(&self) -> Arc<FdTable> {
        self.resources
            .lock()
            .files
            .clone()
            .expect("thread has exited")
    }

    pub fn fs(&self) -> Arc<FsContext> {
        self.resources.lock().fs.clone().expect("thread has exited")
    }

    pub fn signal_handlers(&self) -> Arc<SignalHandlers> {
        self.resources.lock().signal_handlers.clone()
    }

    pub fn signals(&self) -> ThreadSignals {
        *self.signals.lock()
    }

    pub fn set_signals(&self, signals: ThreadSignals) {
        *self.signals.lock() = signals;
    }

    pub fn set_clear_child_tid(&self, address: u64) {
        *self.clear_child_tid.lock() = address;
    }

    pub fn set_robust_list(&self, head: u64) {
        *self.robust_list.lock() = head;
    }

    pub(crate) fn context(&self) -> *mut UserContext {
        self.context.get()
    }

    /// Makes the CPU translate this thread's user addresses, or none once
    /// it has exited.
    pub(crate) fn activate_address_space(&self) {
        match &self.resources.lock().mm {
            Some(mm) => mm.activate(),
            None => user::deactivate(),
        }
    }
}

/// `SS_DISABLE`: no alternate signal stack.
pub const SS_DISABLE: i32 = 2;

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
pub fn current() -> Current {
    let task = sched::current();
    assert!(task.user().is_some(), "a kernel thread has no user side");
    Current { task }
}

/// Ends the calling thread, and with it the process: every process has a
/// single thread until `clone` exists. Closes its files, frees its address
/// space and leaves a zombie for the parent to reap.
pub fn exit(status: ExitStatus) -> ! {
    let current = current();
    let thread = current.thread();
    let process = thread.process();
    let released = {
        let mut resources = thread.resources.lock();
        (
            resources.mm.take(),
            resources.files.take(),
            resources.fs.take(),
        )
    };
    user::deactivate();
    drop(released);
    *process.exit_status.lock() = Some(status);
    if process.pid == 1 {
        kprintln!("Epitaph init exited status={status}");
    }
    drop(current);
    sched::exit()
}
