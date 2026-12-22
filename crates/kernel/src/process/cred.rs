//! Whose a thread is and what it may do. Credentials belong to each
//! thread, as Linux keeps them: the calls that change them change the
//! caller's alone, and a C library makes them process-wide by calling on
//! every thread. Only the Landlock domain may come from another thread,
//! which holds the process's list of threads while it sets it.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use abi::Errno;
use cred::{Capability, Cred, UserNs};
use landlock::Domain;

use super::{current, with_thread, Current, Mm, Pid, Process, Thread};
use crate::sync::{IrqSpinLock, Own, SpinLock};

/// The login a thread belongs to, independent of later changes of user
/// and of the session for job control.
#[derive(Clone, Copy)]
pub struct Login {
    pub uid: u32,
    pub session: u32,
}

impl Login {
    pub(super) const UNSET: Self = Self {
        uid: u32::MAX,
        session: u32::MAX,
    };
}

/// Where a thread or a process has its credentials.
pub(super) struct Slot {
    held: IrqSpinLock<Held>,
    /// Those it acts with are of a user namespace below the initial one,
    /// which nobody leaves again. Most are not, and need no lock to say so.
    nested: AtomicBool,
    /// How many times those it acts with changed.
    changes: AtomicU32,
    /// Those the thread last saw that it acts with. Others may give it new
    /// ones, so it compares `changes` before it goes by them.
    seen: Own<Option<Seen>>,
}

struct Seen {
    cred: Arc<Cred>,
    changes: u32,
}

struct Held {
    /// What it acts with.
    acting: Arc<Cred>,
    /// Its own, while it acts with others.
    own: Option<Arc<Cred>>,
}

impl Slot {
    pub fn new(cred: Arc<Cred>) -> Slot {
        Slot {
            nested: AtomicBool::new(!cred.user_ns.is_initial()),
            held: IrqSpinLock::new(Held {
                acting: cred,
                own: None,
            }),
            changes: AtomicU32::new(0),
            seen: Own::new(None),
        }
    }

    /// Runs `f` on those it acts with, for which the thread takes no
    /// reference unless they changed.
    ///
    /// # Safety
    ///
    /// The caller is the thread that the slot is of.
    #[inline]
    unsafe fn with<R>(&self, f: impl FnOnce(&Arc<Cred>) -> R) -> R {
        let changes = self.changes.load(Ordering::Acquire);
        let is_seen = |seen: &Option<Seen>| seen.as_ref().is_some_and(|it| it.changes == changes);
        // SAFETY: the caller is the thread, as it is below.
        if !unsafe { self.seen.with(is_seen) } {
            // SAFETY: as above.
            if unsafe { self.seen.is_lent() } {
                return f(&self.get());
            }
            let held = self.held.lock();
            let now = Seen {
                cred: held.acting.clone(),
                changes: self.changes.load(Ordering::Relaxed),
            };
            drop(held);
            // SAFETY: as above.
            drop(unsafe { self.seen.change(|seen| seen.replace(now)) });
        }
        // SAFETY: as above.
        unsafe {
            self.seen
                .with(|seen| f(&seen.as_ref().expect("seen above").cred))
        }
    }

    fn get(&self) -> Arc<Cred> {
        self.held.lock().acting.clone()
    }

    fn own(&self) -> Arc<Cred> {
        let held = self.held.lock();
        held.own.as_ref().unwrap_or(&held.acting).clone()
    }

    /// Changes its own ones. Returns the old ones, for the caller to drop
    /// without a lock: what they hold may take a while to let go.
    #[must_use]
    fn replace(&self, new: Arc<Cred>) -> Arc<Cred> {
        let mut held = self.held.lock();
        match &mut held.own {
            Some(own) => core::mem::replace(own, new),
            None => self.act(&mut held, new),
        }
    }

    /// Acts with `cred` until [`Slot::give_back`], which takes what this
    /// returns: those it acted with, if they were borrowed too.
    #[must_use]
    fn borrow(&self, cred: Arc<Cred>) -> Option<Arc<Cred>> {
        let mut held = self.held.lock();
        let before = self.act(&mut held, cred);
        match held.own {
            None => {
                held.own = Some(before);
                None
            }
            Some(_) => Some(before),
        }
    }

    /// Acts as `before` again, or with its own, and returns those it borrowed
    /// last.
    #[must_use]
    fn give_back(&self, before: Option<Arc<Cred>>) -> Arc<Cred> {
        let mut held = self.held.lock();
        let with = before.or_else(|| held.own.take());
        self.act(&mut held, with.expect("borrowed credentials"))
    }

    fn act(&self, held: &mut Held, with: Arc<Cred>) -> Arc<Cred> {
        self.nested
            .store(!with.user_ns.is_initial(), Ordering::Relaxed);
        self.changes.fetch_add(1, Ordering::Release);
        core::mem::replace(&mut held.acting, with)
    }

    #[inline]
    pub fn user_ns(&self) -> UserNs {
        match self.nested.load(Ordering::Relaxed) {
            true => self.held.lock().acting.user_ns.clone(),
            false => UserNs::INITIAL,
        }
    }
}

/// The credentials the calling thread acts with.
pub fn cred() -> Arc<Cred> {
    current().thread().cred()
}

/// Runs `f` on the credentials the calling thread acts with, for which it
/// takes no reference.
#[inline]
pub fn with_cred<R>(f: impl FnOnce(&Arc<Cred>) -> R) -> R {
    // SAFETY: the slot is the calling thread's.
    with_thread(|thread| unsafe { thread.cred.with(f) })
}

/// The user namespace the calling thread is in, whose names for ids it
/// gives and is shown.
#[inline]
pub fn user_ns() -> UserNs {
    with_thread(|thread| thread.cred.user_ns())
}

/// Whether the calling thread has `capability` over the whole system.
pub fn capable(capability: Capability) -> bool {
    with_cred(|cred| cred.capable(capability))
}

/// `EPERM` unless [`capable`] holds.
pub fn require(capability: Capability) -> Result<(), Errno> {
    with_cred(|cred| cred.require(capability))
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
        thread.mm().core.guard();
        let death_signal = &thread.process().controls.death_signal;
        death_signal.store(0, Ordering::Relaxed);
    }
    thread.set_cred(new);
    Ok(value)
}

/// Gives the calling thread the Landlock domain that `enter` makes of the
/// one it has, and with `everywhere` the other threads of its process the
/// same one, whatever they had. Fails before any of them has it.
pub fn confine(
    everywhere: bool,
    acquire: bool,
    enter: impl Fn(Option<&Domain>) -> Result<Option<Domain>, Errno>,
) -> Result<(), Errno> {
    let current = current();
    let thread = current.thread();
    loop {
        let outer = thread.own_cred().domain.clone();
        let domain = enter(outer.as_ref())?;
        let mut replaced = Vec::new();
        let entered = thread.process().with_threads(|threads| {
            // Another thread may have given this one a domain since.
            if thread.own_cred().domain != outer {
                return Ok(false);
            }
            let others = match everywhere {
                true => threads,
                false => &[],
            };
            replaced
                .try_reserve(others.len() + 1)
                .map_err(|_| Errno::ENOMEM)?;
            if acquire {
                thread.set_no_new_privs();
            }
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

/// Runs `call` with `cred`, if there is any, in place of the calling
/// thread's own credentials. Others go by its own meanwhile.
pub fn acting_as<T>(cred: Option<&Arc<Cred>>, call: impl FnOnce() -> T) -> T {
    let Some(cred) = cred else {
        return call();
    };
    let current = current();
    let slot = &current.thread().cred;
    let before = slot.borrow(cred.clone());
    let result = call();
    drop(slot.give_back(before));
    result
}

/// [`acting_as`] for a filesystem that is above others. A thread of the kernel
/// has no credentials, and stays the kernel to whoever asks.
pub fn in_name_of(cred: &Arc<Cred>, call: &mut dyn FnMut()) {
    let has_some = crate::sched::current().user().is_some();
    acting_as(has_some.then_some(cred), call);
}

impl Current {
    /// A thread may start its first login without privilege. Each later
    /// assignment, even of the same user, begins another audit session.
    pub fn set_loginuid(&self, uid: u32) -> Result<(), Errno> {
        static SESSION: AtomicU32 = AtomicU32::new(0);

        let mut login = self.thread().login.lock();
        if login.uid != u32::MAX {
            require(Capability::AuditControl)?;
        }
        if uid == u32::MAX {
            *login = Login::UNSET;
            return Ok(());
        }
        // Skip the reserved session number when the counter wraps.
        loop {
            let session = SESSION.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            if session != u32::MAX {
                *login = Login { uid, session };
                return Ok(());
            }
        }
    }
}

impl Thread {
    /// Those it acts with, which may be borrowed: see [`acting_as`].
    pub fn cred(&self) -> Arc<Cred> {
        self.cred.get()
    }

    /// Its own, which others go by.
    pub fn own_cred(&self) -> Arc<Cred> {
        self.cred.own()
    }

    /// Only the thread itself changes its credentials. They keep the
    /// Landlock domain it has.
    pub(super) fn set_cred(&self, new: Cred) {
        let old = self.own_cred();
        if old.uid != new.uid {
            self.count_as(new.uid);
        }
        if (old.fsuid, old.fsgid) != (new.fsuid, new.fsgid) {
            self.keyrings.lock().follow(&new);
        }
        let old = self.process().with_threads(|_| {
            let domain = self.own_cred().domain.clone();
            self.put_cred(Cred { domain, ..new })
        });
        drop(old);
    }

    /// Has the thread act in `domain`. The caller holds the list of threads
    /// this one is in or joins, and drops what this returns without it.
    #[must_use]
    pub(super) fn limit_to(&self, domain: Option<Domain>) -> Arc<Cred> {
        let old = self.own_cred();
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

    /// Takes `cred` for its own without being counted as another user, as a
    /// worker does.
    pub(super) fn act_as(&self, cred: Arc<Cred>) {
        drop(self.cred.replace(cred));
    }

    pub fn keyrings(&self) -> &SpinLock<keys::Held> {
        &self.keyrings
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
    /// The leader's login remains readable after the leader exits.
    pub fn login(&self, tid: Pid) -> Result<Login, Errno> {
        if let Some(task) = self.thread(tid) {
            return Ok(*task.user().ok_or(Errno::ESRCH)?.login.lock());
        }
        if tid == self.pid() {
            return Ok(*self.last_login.lock());
        }
        Err(Errno::ESRCH)
    }

    /// The credentials of the process's first thread, which stand for the
    /// process where others look at it, after that thread is gone too.
    pub fn cred(&self) -> Arc<Cred> {
        self.cred.get()
    }

    /// Reads the credentials under their IRQ lock. Signal delivery can
    /// race a replacement and must not drop the old credentials itself.
    pub(crate) fn with_cred<T>(&self, read: impl FnOnce(&Cred) -> T) -> T {
        read(&self.cred.held.lock().acting)
    }

    /// The user and group that own what `/proc` shows of the process's
    /// memory: its own, or if that may not be dumped the root of the
    /// namespace that guards it, or the host's if that has none.
    pub fn owners(&self) -> (u32, u32) {
        match self.guard() {
            None => self.with_cred(|cred| (cred.euid, cred.egid)),
            Some(ns) => ns.global_uid(0).zip(ns.global_gid(0)).unwrap_or_default(),
        }
    }

    /// Whether a caller with `cred` may look into the process.
    pub fn may_be_inspected(&self, cred: &Cred) -> bool {
        cred.may_inspect(&self.cred(), self.guard().as_ref())
    }

    /// The user namespace that guards the process's memory, if that may not
    /// be dumped. It goes on guarding what is left of the process once the
    /// memory is gone.
    pub(super) fn guard(&self) -> Option<UserNs> {
        match self.memory() {
            Some(mm) => mm.guard(),
            None => self.last_guard.lock().clone(),
        }
    }

    /// Keeps the guard of `mm`, which a thread is about to let go of.
    pub(super) fn keep_guard(&self, mm: &Mm) {
        let guard = mm.guard();
        let old = core::mem::replace(&mut *self.last_guard.lock(), guard);
        drop(old);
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

    /// [`Process::check_inspect`] for a call that names the process, which
    /// goes by the caller's real ids as `ptrace` does. `EPERM` if it may not.
    pub fn check_named(&self) -> Result<(), Errno> {
        let is_own = current().process().pid() == self.pid();
        let allowed = || cred().may_trace(&self.cred(), self.guard().as_ref());
        match is_own || allowed() {
            true => Ok(()),
            false => Err(Errno::EPERM),
        }
    }
}
