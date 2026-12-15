//! seccomp: which system calls a thread may still make. A thread starts
//! without any limit, and one it gains stays: `fork`, `clone` and `execve`
//! pass it on.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU8, Ordering};

use abi::Errno;
use bpf::{Program, SeccompData};

use super::{current, Pid, Thread};
use crate::{sched::Task, sync::IrqSpinLock};

/// The most instructions all the filters of a thread have together, each
/// filter counting [`FILTER_COST`] more.
const MAX_INSTRUCTIONS: usize = 32768;
const FILTER_COST: usize = 4;

const ACTION: u32 = 0xffff_0000;
const DATA: u32 = 0x0000_ffff;
const KILL_PROCESS: u32 = 0x8000_0000;
const KILL_THREAD: u32 = 0x0000_0000;
const TRAP: u32 = 0x0003_0000;
const ERRNO: u32 = 0x0005_0000;
const USER_NOTIF: u32 = 0x7fc0_0000;
const TRACE: u32 = 0x7ff0_0000;
const LOG: u32 = 0x7ffc_0000;
const ALLOW: u32 = 0x7fff_0000;
/// The largest error number a filter makes a call fail with.
const MAX_ERRNO: u32 = 4095;

/// What holds a thread back, as `PR_GET_SECCOMP` numbers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Disabled = 0,
    /// Only `read`, `write`, `exit` and `rt_sigreturn`.
    Strict = 1,
    /// What its filters say.
    Filter = 2,
}

/// What becomes of a system call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    KillProcess,
    KillThread,
    /// A `SIGSYS` that carries these 16 bits, and no call.
    Trap(u16),
    /// No call, and this error, or success for 0.
    Fail(i32),
    /// The call runs, and the console says so.
    Log,
    Allow,
}

impl Action {
    /// What a filter means by `value`; an action the kernel does not know
    /// kills the process. No tracer and no listener can be there for the
    /// actions that ask one, so the call fails with `ENOSYS`.
    fn from_result(value: u32) -> Action {
        let data = value & DATA;
        match value & ACTION {
            ALLOW => Action::Allow,
            LOG => Action::Log,
            TRACE | USER_NOTIF => Action::Fail(Errno::ENOSYS as i32),
            ERRNO => Action::Fail(data.min(MAX_ERRNO) as i32),
            TRAP => Action::Trap(data as u16),
            KILL_THREAD => Action::KillThread,
            _ => Action::KillProcess,
        }
    }
}

/// Whether filters may return `action` and have it do what it says, for
/// `SECCOMP_GET_ACTION_AVAIL`.
pub fn knows_action(action: u32) -> bool {
    matches!(
        action,
        KILL_PROCESS | KILL_THREAD | TRAP | ERRNO | TRACE | LOG | ALLOW
    )
}

/// The filters of a thread, the newest last.
type Filters = Arc<Vec<Arc<Program>>>;

/// The seccomp state of one thread.
pub(super) struct Seccomp {
    mode: AtomicU8,
    filters: IrqSpinLock<Filters>,
}

impl Seccomp {
    pub(super) fn new() -> Seccomp {
        Seccomp {
            mode: AtomicU8::new(Mode::Disabled as u8),
            filters: IrqSpinLock::new(Arc::default()),
        }
    }

    fn mode(&self) -> Mode {
        match self.mode.load(Ordering::Acquire) {
            0 => Mode::Disabled,
            1 => Mode::Strict,
            _ => Mode::Filter,
        }
    }

    fn filters(&self) -> Filters {
        self.filters.lock().clone()
    }

    /// The mode goes last: who sees it sees the filters.
    fn set(&self, mode: Mode, filters: Filters) {
        let old = core::mem::replace(&mut *self.filters.lock(), filters);
        self.mode.store(mode as u8, Ordering::Release);
        drop(old);
    }
}

/// Whether `filters` starts with all of `older`, so that a thread with
/// `older` may take `filters` without losing one.
fn extends(filters: &Filters, older: &Filters) -> bool {
    older.len() <= filters.len() && older.iter().zip(&**filters).all(|(a, b)| Arc::ptr_eq(a, b))
}

/// Why a filter was not installed.
pub enum Refusal {
    Error(Errno),
    /// This thread has a filter of its own, so the process's threads
    /// cannot all get the caller's.
    Thread(Pid),
}

impl Thread {
    pub fn seccomp_mode(&self) -> Mode {
        self.seccomp.mode()
    }

    pub fn seccomp_filter_count(&self) -> usize {
        self.seccomp.filters().len()
    }

    /// What the thread's filters make of a call: the strictest of their
    /// answers, and the newest filter's among equals.
    pub fn judge(&self, call: &SeccompData) -> Action {
        // The order of strictness is that of the actions as signed numbers.
        let strictness = |value: u32| (value & ACTION) as i32;
        let filters = self.seccomp.filters();
        let mut result = ALLOW;
        for filter in filters.iter().rev() {
            let value = filter.run(call);
            if strictness(value) < strictness(result) {
                result = value;
            }
        }
        Action::from_result(result)
    }

    /// Takes over the limits of `parent`, which makes this thread. The
    /// caller holds the list of threads this one joins, so that limits
    /// that go to every thread of the list miss none.
    pub(super) fn inherit_limits(&self, parent: &Thread) {
        if parent.no_new_privs() {
            self.set_no_new_privs();
        }
        self.seccomp
            .set(parent.seccomp.mode(), parent.seccomp.filters());
        drop(self.limit_to(parent.cred().domain.clone()));
    }
}

/// Puts the calling thread in strict mode. `EINVAL` if it has filters.
pub fn enter_strict() -> Result<(), Errno> {
    let current = current();
    let seccomp = &current.thread().seccomp;
    if seccomp.mode() == Mode::Filter {
        return Err(Errno::EINVAL);
    }
    seccomp.set(Mode::Strict, Arc::default());
    Ok(())
}

/// Adds `program` to the filters of the calling thread, and with
/// `everywhere` gives every thread of the process the same ones.
pub fn add_filter(program: Program, everywhere: bool) -> Result<(), Refusal> {
    let current = current();
    let thread = current.thread();
    let program = Arc::new(program);
    // Another thread may be giving this one its filters.
    thread.process().with_threads(|threads| {
        if thread.seccomp.mode() == Mode::Strict {
            return Err(Refusal::Error(Errno::EINVAL));
        }
        let old = thread.seccomp.filters();
        let others = || {
            threads
                .iter()
                .filter_map(|task: &Arc<Task>| task.user())
                .filter(|other| !core::ptr::eq(*other, thread))
        };
        if everywhere {
            let differs = others().find(|other| {
                other.seccomp.mode() == Mode::Strict || !extends(&old, &other.seccomp.filters())
            });
            if let Some(other) = differs {
                return Err(Refusal::Thread(other.tid()));
            }
        }
        let cost: usize = old.iter().map(|filter| filter.len() + FILTER_COST).sum();
        if cost + program.len() > MAX_INSTRUCTIONS {
            return Err(Refusal::Error(Errno::ENOMEM));
        }
        let mut filters = Vec::with_capacity(old.len() + 1);
        filters.extend(old.iter().cloned());
        filters.push(program);
        let filters = Arc::new(filters);
        if everywhere {
            for other in others() {
                // A filter stands on the promise that it meets no program
                // with more privileges.
                if thread.no_new_privs() {
                    other.set_no_new_privs();
                }
                other.seccomp.set(Mode::Filter, filters.clone());
            }
        }
        thread.seccomp.set(Mode::Filter, filters);
        Ok(())
    })
}
