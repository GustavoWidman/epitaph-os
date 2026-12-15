//! Whose a thread is and what it may do. Credentials belong to each
//! thread, as Linux keeps them: the calls that change them change the
//! caller's alone, and a C library makes them process-wide by calling on
//! every thread. Only the Landlock domain may come from another thread,
//! which holds the process's list of threads while it sets it.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use abi::Errno;
use cred::{Capability, Cred, UserNs};
use landlock::Domain;

use super::{current, Process, Thread};
use crate::sync::IrqSpinLock;

/// Where a thread or a process has its credentials.
pub(super) struct Slot {
    cred: IrqSpinLock<Arc<Cred>>,
    /// They are of a user namespace below the initial one, which nobody
    /// leaves again. Most are not, and need no lock to say so.
    nested: AtomicBool,
}

impl Slot {
    pub fn new(cred: Arc<Cred>) -> Slot {
        Slot {
            nested: AtomicBool::new(!cred.user_ns.is_initial()),
            cred: IrqSpinLock::new(cred),
        }
    }

    fn get(&self) -> Arc<Cred> {
        self.cred.lock().clone()
    }

    /// Returns the old ones, for the caller to drop without a lock: what
    /// they hold may take a while to let go.
    #[must_use]
    fn replace(&self, new: Arc<Cred>) -> Arc<Cred> {
        let mut cred = self.cred.lock();
        self.nested
            .store(!new.user_ns.is_initial(), Ordering::Relaxed);
        core::mem::replace(&mut *cred, new)
    }

    #[inline]
    pub fn user_ns(&self) -> UserNs {
        match self.nested.load(Ordering::Relaxed) {
            true => self.cred.lock().user_ns.clone(),
            false => UserNs::INITIAL,
        }
    }
}

/// The credentials the calling thread acts with.
pub fn cred() -> Arc<Cred> {
    current().thread().cred()
}

/// The user namespace the calling thread is in, whose names for ids it
/// gives and is shown.
#[inline]
pub fn user_ns() -> UserNs {
    current().thread().cred.user_ns()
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
/// leaves them when it fails. Its Landlock domain is for [`confine`] alone.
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

/// Gives the calling thread the Landlock domain that `enter` makes of the
/// one it has, and with `everywhere` the other threads of its process the
/// same one, whatever they had. Fails before any of them has it.
pub fn confine(
    everywhere: bool,
    enter: impl Fn(Option<&Domain>) -> Result<Option<Domain>, Errno>,
) -> Result<(), Errno> {
    let current = current();
    let thread = current.thread();
    loop {
        let outer = thread.cred().domain.clone();
        let domain = enter(outer.as_ref())?;
        let mut replaced = Vec::new();
        let entered = thread.process().with_threads(|threads| {
            // Another thread may have given this one a domain since.
            if thread.cred().domain != outer {
                return Ok(false);
            }
            let others = match everywhere {
                true => threads,
                false => &[],
            };
            replaced
                .try_reserve(others.len() + 1)
                .map_err(|_| Errno::ENOMEM)?;
            let others = others.iter().filter_map(|task| task.user());
            for other in others.filter(|other| !core::ptr::eq(*other, thread)) {
                // A domain stands on the promise that it meets no program
                // with more privileges.
                if thread.no_new_privs() {
                    other.set_no_new_privs();
                }
                replaced.push(other.limit_to(domain.clone()));
            }
            replaced.push(thread.limit_to(domain.clone()));
            Ok(true)
        })?;
        if entered {
            return Ok(());
        }
    }
}

impl Thread {
    pub fn cred(&self) -> Arc<Cred> {
        self.cred.get()
    }

    /// Only the thread itself changes its credentials. They keep the
    /// Landlock domain it has.
    pub(super) fn set_cred(&self, new: Cred) {
        if self.cred().uid != new.uid {
            self.count_as(new.uid);
        }
        let old = self.process().with_threads(|_| {
            let domain = self.cred().domain.clone();
            self.put_cred(Cred { domain, ..new })
        });
        drop(old);
    }

    /// Has the thread act in `domain`. The caller holds the list of threads
    /// this one is in or joins, and drops what this returns without it.
    #[must_use]
    pub(super) fn limit_to(&self, domain: Option<Domain>) -> Arc<Cred> {
        let old = self.cred();
        if old.domain == domain {
            return old;
        }
        self.put_cred(Cred {
            domain,
            ..(*old).clone()
        })
    }

    #[must_use]
    fn put_cred(&self, new: Cred) -> Arc<Cred> {
        let new = Arc::new(new);
        if self.tid() == self.process().pid() {
            // The thread has the same ones, for the caller to drop.
            drop(self.process().cred.replace(new.clone()));
        }
        self.cred.replace(new)
    }

    /// Acts with `cred` for a while, without being counted as another user.
    pub(super) fn act_as(&self, cred: Arc<Cred>) {
        drop(self.cred.replace(cred));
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
        self.cred.get()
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
