//! Whose a thread is and what it may do. Credentials belong to each
//! thread, as Linux keeps them: the calls that change them change the
//! caller's alone, and a C library makes them process-wide by calling on
//! every thread.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use abi::Errno;
use cred::{Capability, Cred, UserNs};

use super::{current, Process, Thread};

/// The credentials the calling thread acts with.
pub fn cred() -> Arc<Cred> {
    current().thread().cred()
}

/// The user namespace the calling thread is in, whose names for ids it
/// gives and is shown.
#[inline]
pub fn user_ns() -> UserNs {
    let current = current();
    let ns = current.thread().cred.lock().user_ns.clone();
    ns
}

/// Whether the calling thread has `capability` over the whole system.
pub fn capable(capability: Capability) -> bool {
    cred().capable(capability)
}

/// `EPERM` unless [`capable`] holds.
pub fn require(capability: Capability) -> Result<(), Errno> {
    cred().require(capability)
}

/// Changes the calling thread's credentials the way `change` does, or
/// leaves them when it fails.
pub fn change_cred<T>(change: impl FnOnce(&mut Cred) -> Result<T, Errno>) -> Result<T, Errno> {
    let current = current();
    let thread = current.thread();
    let old = thread.cred();
    let mut new = (*old).clone();
    let value = change(&mut new)?;
    if new == *old {
        return Ok(value);
    }
    if old.changes_identity(&new) {
        // Others who were the process's user may no longer look into it,
        // and its parent may no longer have a signal sent to it.
        let controls = &thread.process().controls;
        controls.undumpable.store(true, Ordering::Relaxed);
        controls.death_signal.store(0, Ordering::Relaxed);
    }
    thread.set_cred(new);
    Ok(value)
}

impl Thread {
    pub fn cred(&self) -> Arc<Cred> {
        self.cred.lock().clone()
    }

    /// Only the thread itself changes its credentials.
    pub(super) fn set_cred(&self, new: Cred) {
        let new = Arc::new(new);
        if self.cred().uid != new.uid {
            self.count_as(new.uid);
        }
        if self.tid() == self.process().pid() {
            *self.process().cred.lock() = new.clone();
        }
        *self.cred.lock() = new;
    }

    /// Whether `execve` gives the thread no privileges it does not have.
    pub fn no_new_privs(&self) -> bool {
        self.no_new_privs.load(Ordering::Relaxed)
    }

    /// `PR_SET_NO_NEW_PRIVS`, which nothing takes back.
    pub fn set_no_new_privs(&self) {
        self.no_new_privs.store(true, Ordering::Relaxed);
    }
}

impl Process {
    /// The credentials of the process's first thread, which stand for the
    /// process where others look at it, after that thread is gone too.
    pub fn cred(&self) -> Arc<Cred> {
        self.cred.lock().clone()
    }

    /// Whether others of the process's user may look into it.
    pub fn dumpable(&self) -> bool {
        !self.controls.undumpable.load(Ordering::Relaxed)
    }

    /// The user and group that own what may not be dumped of the process:
    /// the root of the user namespace its program was started in, if that
    /// has one.
    pub fn program_root(&self) -> Option<(u32, u32)> {
        let ns = self.program_ns.lock();
        Some((ns.global_uid(0)?, ns.global_gid(0)?))
    }

    /// Whether a caller with `cred` may look into the process.
    pub fn may_be_inspected(&self, cred: &Cred) -> bool {
        let guard = (!self.dumpable()).then(|| self.program_ns.lock().clone());
        cred.may_inspect(&self.cred(), guard.as_ref())
    }

    /// Whether the calling thread may look into the process: its memory
    /// map, its environment, its descriptors. `EACCES` if not.
    pub fn check_inspect(&self) -> Result<(), Errno> {
        if current().process().pid() == self.pid() {
            return Ok(());
        }
        if self.may_be_inspected(&cred()) {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }
}
