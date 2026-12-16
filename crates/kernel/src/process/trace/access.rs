//! Who may look into a process and hold it: the check that `ptrace`,
//! `process_vm_readv`, `pidfd_getfd` and `/proc/<pid>/mem` share, with the
//! scope that `kernel.yama.ptrace_scope` sets.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicU8, Ordering};

use abi::Errno;
use cred::{Capability, Cred};

use crate::process::{self, current, Process};

/// `kernel.yama.ptrace_scope`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Whoever could otherwise.
    Classic = 0,
    /// Only who is above the process, or whom that names with
    /// `PR_SET_PTRACER`.
    Restricted = 1,
    /// Only who has `CAP_SYS_PTRACE`.
    Admin = 2,
    /// Nobody, until the next boot.
    Nobody = 3,
}

static SCOPE: AtomicU8 = AtomicU8::new(Scope::Restricted as u8);

pub fn scope() -> Scope {
    match SCOPE.load(Ordering::Relaxed) {
        0 => Scope::Classic,
        1 => Scope::Restricted,
        2 => Scope::Admin,
        _ => Scope::Nobody,
    }
}

pub fn set_scope(value: i64) -> Result<(), Errno> {
    process::require(Capability::SysPtrace)?;
    let new = u8::try_from(value)
        .ok()
        .filter(|&new| new <= Scope::Nobody as u8 && (scope() != Scope::Nobody || new == 3))
        .ok_or(Errno::EINVAL)?;
    SCOPE.store(new, Ordering::Relaxed);
    Ok(())
}

/// Whom a process lets trace it although it is not above the process.
pub enum Exception {
    Anyone,
    /// This process, and those below it.
    Process(Weak<Process>),
}

/// Which of the caller's ids the check goes by.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Ids {
    Real,
    /// Those that files are opened with.
    Filesystem,
}

/// Whether the caller may hold a thread of `process` that has `target` for
/// its credentials.
pub fn may_attach(process: &Arc<Process>, target: &Cred, ids: Ids) -> bool {
    let current = current();
    let caller = current.process();
    if Arc::ptr_eq(caller, process) {
        return true;
    }
    let cred = process::cred();
    let guard = process.guard();
    let allowed = match ids {
        Ids::Real => cred.may_trace(target, guard.as_ref()),
        Ids::Filesystem => cred.may_inspect(target, guard.as_ref()),
    };
    let privileged = || cred.capable_in(&target.user_ns, Capability::SysPtrace);
    allowed
        && match scope() {
            Scope::Classic => true,
            Scope::Restricted => {
                privileged() || descends(process, caller) || is_excepted(process, caller)
            }
            Scope::Admin => privileged(),
            Scope::Nobody => false,
        }
}

/// Runs `reach`, which checks whether the caller may look into `process` and
/// takes something of it, until no `execve` falls in between: what was asked
/// about one program says nothing about the next. `execve` sees to it that
/// the process is never more open than the program whose memory it has.
pub fn within_program<T>(
    process: &Process,
    mut reach: impl FnMut() -> Result<T, Errno>,
) -> Result<T, Errno> {
    loop {
        let before = process.memory();
        let reached = reach();
        let after = process.memory();
        // `before` is still there, so that no other memory has its address.
        if before.as_ref().map(Arc::as_ptr) == after.as_ref().map(Arc::as_ptr) {
            return reached;
        }
    }
}

/// Whether the caller, which acts as `own`, may have its parent, which acts
/// as `parent`, hold it.
pub(super) fn may_offer(own: &Cred, parent: &Cred) -> bool {
    parent.may_be_offered(own)
        && match scope() {
            Scope::Classic | Scope::Restricted => true,
            Scope::Admin => parent.capable_in(&own.user_ns, Capability::SysPtrace),
            Scope::Nobody => false,
        }
}

/// Whether `process` is `above` or somewhere below it.
fn descends(process: &Arc<Process>, above: &Arc<Process>) -> bool {
    let mut next = Some(process.clone());
    while let Some(process) = next {
        if Arc::ptr_eq(&process, above) {
            return true;
        }
        next = process.parent();
    }
    false
}

/// Whether `process` lets `caller` trace it: it said so, or `caller` does
/// already.
fn is_excepted(process: &Arc<Process>, caller: &Arc<Process>) -> bool {
    if process
        .tracer()
        .is_some_and(|tracer| Arc::ptr_eq(&tracer, caller))
    {
        return true;
    }
    let named = match &*process.controls.exception.lock() {
        None => return false,
        Some(Exception::Anyone) => return true,
        Some(Exception::Process(named)) => named.upgrade(),
    };
    named.is_some_and(|named| descends(caller, &named))
}
