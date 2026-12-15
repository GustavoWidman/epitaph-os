//! seccomp: which system calls a thread may still make. A thread starts
//! without any limit, and one it gains stays: `fork`, `clone` and `execve`
//! pass it on.

mod listener;

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU8, Ordering};

use abi::Errno;
use bpf::{Instruction, Program, SeccompData};

pub use self::listener::{Answer, Listener, Notifier};
use super::{current, trace::LIMITED, Pid, Thread};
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
pub enum Action {
    /// The end by a `SIGSYS` that carries these 16 bits.
    KillProcess(u16),
    KillThread(u16),
    /// A `SIGSYS` that carries these 16 bits, and no call.
    Trap(u16),
    /// No call, and this error, or success for 0.
    Fail(i32),
    /// The tracer decides, told these 16 bits. Without one that asked for
    /// that there is no call, and it fails with `ENOSYS`.
    Trace(u16),
    /// The supervisor behind the filter's listener decides.
    Ask(Arc<Notifier>),
    /// The call runs, and the console says so.
    Log,
    Allow,
}

impl Action {
    /// What `filter` means by `value`; an action the kernel does not know
    /// kills the process. Without a listener to ask the call fails with
    /// `ENOSYS`.
    fn from_result(value: u32, filter: Option<&Filter>) -> Action {
        let data = value & DATA;
        match value & ACTION {
            ALLOW => Action::Allow,
            LOG => Action::Log,
            TRACE => Action::Trace(data as u16),
            USER_NOTIF => match filter.and_then(|filter| filter.notifier.clone()) {
                Some(notifier) => Action::Ask(notifier),
                None => Action::Fail(Errno::ENOSYS as i32),
            },
            ERRNO => Action::Fail(data.min(MAX_ERRNO) as i32),
            TRAP => Action::Trap(data as u16),
            KILL_THREAD => Action::KillThread(data as u16),
            _ => Action::KillProcess(data as u16),
        }
    }
}

/// Whether filters may return `action` and have it do what it says, for
/// `SECCOMP_GET_ACTION_AVAIL`.
pub fn knows_action(action: u32) -> bool {
    matches!(
        action,
        KILL_PROCESS | KILL_THREAD | TRAP | ERRNO | USER_NOTIF | TRACE | LOG | ALLOW
    )
}

/// One filter, which every thread that inherits it shares.
pub struct Filter {
    program: Program,
    /// The program as it came, for a tracer that asks.
    listing: Vec<Instruction>,
    /// `SECCOMP_FILTER_FLAG_LOG`.
    logs: bool,
    /// The way to the supervisor that a listener was made for.
    notifier: Option<Arc<Notifier>>,
}

impl Drop for Filter {
    fn drop(&mut self) {
        if let Some(notifier) = &self.notifier {
            notifier.end();
        }
    }
}

impl Filter {
    /// `EINVAL` if the instructions are no program for system calls.
    pub fn new(
        listing: Vec<Instruction>,
        logs: bool,
        notifier: Option<Arc<Notifier>>,
    ) -> Result<Filter, Errno> {
        let program = Program::for_seccomp(&listing).map_err(|_| Errno::EINVAL)?;
        Ok(Filter {
            program,
            listing,
            logs,
            notifier,
        })
    }

    pub fn listing(&self) -> &[Instruction] {
        &self.listing
    }

    pub fn logs(&self) -> bool {
        self.logs
    }

    /// Whether somebody has its listener open.
    fn is_supervised(&self) -> bool {
        (self.notifier.as_ref()).is_some_and(|notifier| !notifier.is_closed())
    }
}

/// The filters of a thread, the newest last.
type Filters = Arc<Vec<Arc<Filter>>>;

/// The seccomp state of one thread.
pub(super) struct Seccomp {
    mode: AtomicU8,
    /// `None` once the thread makes no more calls.
    filters: IrqSpinLock<Option<Filters>>,
}

impl Seccomp {
    pub(super) fn new() -> Seccomp {
        Seccomp {
            mode: AtomicU8::new(Mode::Disabled as u8),
            filters: IrqSpinLock::new(Some(Arc::default())),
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
        self.filters.lock().clone().unwrap_or_default()
    }

    /// The mode goes last: who sees it sees the filters.
    fn set(&self, mode: Mode, filters: Filters) {
        let old = match &mut *self.filters.lock() {
            Some(held) => core::mem::replace(held, filters),
            None => filters,
        };
        self.mode.store(mode as u8, Ordering::Release);
        drop(old);
    }

    /// Lets go of the filters of a thread that ends: a supervisor hears when
    /// the last one is gone.
    pub(super) fn end(&self) {
        let filters = self.filters.lock().take();
        drop(filters);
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

    /// Filter number `index` of the thread, the oldest being 0.
    pub fn seccomp_filter(&self, index: u64) -> Result<Arc<Filter>, Errno> {
        if self.seccomp.mode() != Mode::Filter {
            return Err(Errno::EINVAL);
        }
        let filters = self.seccomp.filters();
        let filter = usize::try_from(index).ok().and_then(|n| filters.get(n));
        filter.cloned().ok_or(Errno::ENOENT)
    }

    /// What the thread's filters make of a call: the strictest of their
    /// answers, and the newest filter's among equals.
    pub fn judge(&self, call: &SeccompData) -> Action {
        // The order of strictness is that of the actions as signed numbers.
        let strictness = |value: u32| (value & ACTION) as i32;
        let filters = self.seccomp.filters();
        let (mut result, mut strictest) = (ALLOW, None);
        for filter in filters.iter().rev() {
            let value = filter.program.run(call);
            if strictness(value) < strictness(result) {
                (result, strictest) = (value, Some(&**filter));
            }
        }
        Action::from_result(result, strictest)
    }

    /// Takes over the limits of `parent`, which makes this thread. The
    /// caller holds the list of threads this one joins, so that limits
    /// that go to every thread of the list miss none.
    pub(super) fn inherit_limits(&self, parent: &Thread) {
        if parent.no_new_privs() {
            self.set_no_new_privs();
        }
        let mode = parent.seccomp.mode();
        if mode != Mode::Disabled {
            self.limit(mode, parent.seccomp.filters());
        }
        drop(self.limit_to(parent.cred().domain.clone()));
    }

    fn limit(&self, mode: Mode, filters: Filters) {
        self.seccomp.set(mode, filters);
        self.add_call_work(LIMITED);
    }
}

/// Puts the calling thread in strict mode. `EINVAL` if it has filters.
pub fn enter_strict() -> Result<(), Errno> {
    let current = current();
    let thread = current.thread();
    if thread.seccomp.mode() == Mode::Filter {
        return Err(Errno::EINVAL);
    }
    thread.limit(Mode::Strict, Arc::default());
    Ok(())
}

/// Adds `filter` to the filters of the calling thread, and with
/// `everywhere` gives every thread of the process the same ones. Only one
/// may have a listener.
pub fn add_filter(filter: Filter, everywhere: bool) -> Result<(), Refusal> {
    let current = current();
    let thread = current.thread();
    // Another thread may be giving this one its filters.
    thread.process().with_threads(|threads| {
        if thread.seccomp.mode() == Mode::Strict {
            return Err(Refusal::Error(Errno::EINVAL));
        }
        let old = thread.seccomp.filters();
        if filter.notifier.is_some() && old.iter().any(|filter| filter.is_supervised()) {
            return Err(Refusal::Error(Errno::EBUSY));
        }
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
        let cost: usize = old
            .iter()
            .map(|filter| filter.listing.len() + FILTER_COST)
            .sum();
        if cost + filter.listing.len() > MAX_INSTRUCTIONS {
            return Err(Refusal::Error(Errno::ENOMEM));
        }
        let mut filters = Vec::with_capacity(old.len() + 1);
        filters.extend(old.iter().cloned());
        filters.push(Arc::new(filter));
        let filters = Arc::new(filters);
        if everywhere {
            for other in others() {
                // A filter stands on the promise that it meets no program
                // with more privileges.
                if thread.no_new_privs() {
                    other.set_no_new_privs();
                }
                other.limit(Mode::Filter, filters.clone());
            }
        }
        thread.limit(Mode::Filter, filters);
        Ok(())
    })
}
