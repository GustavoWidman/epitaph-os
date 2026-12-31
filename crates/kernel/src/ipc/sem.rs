//! Semaphore sets, and the threads that wait for them.
//!
//! Whoever changes a set also does the operations that were waiting for the
//! change, under the set's lock, and then wakes the threads they belong to,
//! which only learn how it went. As thousands may wait, it lets go of the lock
//! after every so many operations. Whoever takes it then goes on with that
//! first, so that nothing comes in between.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

pub use ::ipc::sem::Op;
use ::ipc::{
    sem::{Attempt, Caller, Finished, Owner, Semaphore, Set, Settled},
    Ids, Perm, READ, WRITE,
};
use abi::Errno;
use cred::UserNs;

use super::{in_pieces, now, Limit, Namespace};
use crate::{
    mm::asked,
    process::{self, current, Pid, Restart},
    sched,
    sync::{IrqSpinLock, IrqSpinLockGuard},
    time::Instant,
};

/// How many operations of those who wait are tried in one go, with interrupts
/// masked: about as many as one call may have.
pub(super) const PIECE: usize = 512;

/// The sets of a namespace. The table's lock comes before that of a set.
pub struct Sets {
    pub(super) table: IrqSpinLock<Table>,
    /// The most semaphores in a set.
    pub per_set: Limit,
    /// The most semaphores in all sets.
    pub all: Limit,
    /// The most operations in a call.
    pub ops: Limit,
    /// The most sets.
    pub count: Limit,
}

pub(super) struct Table {
    pub(super) ids: Ids<Arc<Shared>>,
    /// The semaphores of all sets.
    pub(super) semaphores: usize,
}

/// A set with those who wait for it.
pub(super) struct Shared {
    pub(super) count: usize,
    pub(super) state: IrqSpinLock<State>,
}

pub(super) struct State {
    /// None once the set was removed.
    pub(super) set: Option<Set<Arc<Waiter>>>,
    /// When something was done to it last.
    pub(super) operated: i64,
    pub(super) changed: i64,
}

/// A thread that waits for its operations to be done.
pub(super) type Waiter = super::Waiter<()>;

fn wake(finished: Finished<Arc<Waiter>>) {
    for (waiter, outcome) in finished {
        waiter.finish(outcome);
    }
}

/// A set, as `semctl` reports it.
pub struct Status {
    pub perm: Perm,
    pub count: usize,
    pub operated: i64,
    pub changed: i64,
}

impl Shared {
    /// The set, once everyone went on who can after the last change.
    fn settled(&self) -> IrqSpinLockGuard<'_, State> {
        loop {
            let mut finished = Vec::new();
            let mut state = self.state.lock();
            let settled = match &mut state.set {
                Some(set) => set.go_on(&mut finished),
                None => Settled::Yes,
            };
            if settled == Settled::Yes && finished.is_empty() {
                return state;
            }
            drop(state);
            wake(finished);
            sched::reschedule_if_needed();
        }
    }

    /// Runs `f` on the set, and then wakes whom it let go on. `EIDRM` if the
    /// set was removed.
    fn with<R>(
        &self,
        f: impl FnOnce(&mut Set<Arc<Waiter>>, &mut Finished<Arc<Waiter>>) -> Result<(R, Touched), Errno>,
    ) -> Result<R, Errno> {
        let mut finished = Vec::new();
        let (outcome, settled) = {
            let mut state = self.settled();
            let state = &mut *state;
            let set = state.set.as_mut().ok_or(Errno::EIDRM)?;
            let outcome = f(set, &mut finished).map(|(result, touched)| {
                match touched {
                    Touched::No => {}
                    Touched::Operated => state.operated = now(),
                    Touched::Changed => state.changed = now(),
                }
                result
            });
            (outcome, set.is_settled())
        };
        wake(finished);
        if !settled {
            drop(self.settled());
        }
        outcome
    }

    fn status(&self, perm: &Perm) -> Status {
        let state = self.state.lock();
        Status {
            perm: *perm,
            count: self.count,
            operated: state.operated,
            changed: state.changed,
        }
    }
}

/// Which time of a set a call moves.
enum Touched {
    No,
    Operated,
    Changed,
}

/// Something `semctl` reads of one semaphore.
#[derive(Clone, Copy)]
pub enum Query {
    Value,
    Pid,
    /// How many wait for it to rise.
    Waiting,
    /// How many wait for it to be zero.
    WaitingForZero,
}

impl Sets {
    pub(super) fn next_id(&self) -> Option<u32> {
        self.table.lock().ids.next_id()
    }

    pub(super) fn request_id(&self, id: u32) {
        self.table.lock().ids.request_id(id);
    }

    pub(super) const fn new(owner: UserNs) -> Sets {
        Sets {
            table: IrqSpinLock::new(Table {
                ids: Ids::new(owner),
                semaphores: 0,
            }),
            per_set: Limit::new(32000),
            all: Limit::new(32000 * 32000),
            ops: Limit::new(500),
            count: Limit::new(32000),
        }
    }

    /// `semget`: the set `key` names, or a new one of `count` semaphores.
    pub fn get(&self, key: i32, count: i32, flags: u32) -> Result<i32, Errno> {
        let count = usize::try_from(count).map_err(|_| Errno::EINVAL)?;
        if count > self.per_set.count() {
            return Err(Errno::EINVAL);
        }
        let cred = current().thread().cred();
        let mut semaphores = None;
        let (mut table, semaphores) = loop {
            let table = self.table.lock();
            let suits = |set: &Arc<Shared>| set.count >= count;
            if let Some(id) = table.ids.find(key, flags, &cred, suits)? {
                return Ok(id);
            }
            if count == 0 {
                return Err(Errno::EINVAL);
            }
            if table.semaphores + count > self.all.count() {
                return Err(Errno::ENOSPC);
            }
            if let Some(semaphores) = semaphores.take() {
                break (table, semaphores);
            }
            // Memory may take a while to find, which nobody else is to wait for.
            drop(table);
            semaphores = Some(asked::filled(Semaphore::default(), count)?);
        };
        let set = Shared {
            count,
            state: IrqSpinLock::new(State {
                set: Some(Set::in_pieces(semaphores, PIECE)),
                operated: 0,
                changed: now(),
            }),
        };
        let perm = Perm::new(key, &cred, flags);
        let id = table.ids.insert(self.count.count(), perm, Arc::new(set))?;
        table.semaphores += count;
        Ok(id)
    }

    fn access(&self, id: i32, want: u32) -> Result<Arc<Shared>, Errno> {
        let cred = current().thread().cred();
        let mut table = self.table.lock();
        let (_, set) = table.ids.access(id, &cred, want)?;
        Ok(set.clone())
    }

    /// `semop`: does all of `ops`, waiting until `deadline` for what stands
    /// in their way (`EAGAIN`).
    pub fn operate(&self, id: i32, ops: Vec<Op>, deadline: Option<Instant>) -> Result<(), Errno> {
        let changes = ops.iter().any(|op| op.change != 0);
        let set = {
            let cred = current().thread().cred();
            let table = self.table.lock();
            let (perm, set) = table.ids.get(id)?;
            if ops.iter().any(|op| op.semaphore >= set.count) {
                return Err(Errno::EFBIG);
            }
            let want = if changes { WRITE } else { READ };
            if !perm.allows(&cred, want, table.ids.owner()) {
                return Err(Errno::EACCES);
            }
            set.clone()
        };
        let current = current();
        let undone = ops.iter().any(|op| op.undo);
        let caller = Caller {
            pid: current.process().pid(),
            owner: match undone {
                true => current.thread().semaphore_undo().owner,
                false => 0,
            },
        };
        let owner = caller.owner;
        if undone && !set.with(|set, _| Ok((set.has_undo(owner), Touched::No)))? {
            let room = asked::filled(0, set.count)?;
            set.with(|set, _| Ok((set.give_undo(owner, room), Touched::No)))?;
        }
        let waiter = set.with(|set, finished| match set.operate(&ops, caller, finished)? {
            Attempt::Done => Ok((None, Touched::Operated)),
            Attempt::Blocked(blocking) => {
                let waiter = Arc::new(Waiter::new());
                set.wait(ops, caller, blocking, waiter.clone());
                Ok((Some(waiter), Touched::No))
            }
        })?;
        match waiter {
            Some(waiter) => {
                let set = Some(set);
                Wait { set, waiter }.go_on(deadline)
            }
            None => Ok(()),
        }
    }

    /// The id of the set in the place `index`.
    pub fn at(&self, index: i32) -> Result<i32, Errno> {
        self.table.lock().ids.at(index)
    }

    pub fn status(&self, id: i32, anyone: bool) -> Result<Status, Errno> {
        let want = if anyone { 0 } else { READ };
        let cred = current().thread().cred();
        let mut table = self.table.lock();
        let (perm, set) = table.ids.access(id, &cred, want)?;
        Ok(set.status(perm))
    }

    pub fn query(&self, id: i32, number: i32, query: Query) -> Result<i32, Errno> {
        let set = self.access(id, READ)?;
        let number = usize::try_from(number).map_err(|_| Errno::EINVAL)?;
        set.with(|set, _| {
            let found = match query {
                Query::Value => set.value(number)?,
                Query::Pid => process::shown(set.pid(number)?),
                Query::Waiting => set.waiting(number, false)? as i32,
                Query::WaitingForZero => set.waiting(number, true)? as i32,
            };
            Ok((found, Touched::No))
        })
    }

    pub fn values(&self, id: i32) -> Result<Vec<u16>, Errno> {
        let set = self.access(id, READ)?;
        let mut values = asked::room(set.count)?;
        set.with(|set, _| {
            values.extend(set.values().map(|value| value as u16));
            Ok(((), Touched::No))
        })?;
        Ok(values)
    }

    pub fn set_value(&self, id: i32, number: i32, value: i32) -> Result<(), Errno> {
        let set = self.access(id, WRITE)?;
        let number = usize::try_from(number).map_err(|_| Errno::EINVAL)?;
        let pid = current().process().pid();
        set.with(|set, finished| {
            set.set_value(number, value, pid, finished)?;
            Ok(((), Touched::Changed))
        })
    }

    /// How many values [`Sets::set_values`] takes.
    pub fn writable_len(&self, id: i32) -> Result<usize, Errno> {
        Ok(self.access(id, WRITE)?.count)
    }

    pub fn set_values(&self, id: i32, values: &[u16]) -> Result<(), Errno> {
        let set = self.access(id, WRITE)?;
        let pid = current().process().pid();
        set.with(|set, finished| {
            set.set_values(values, pid, finished)?;
            Ok(((), Touched::Changed))
        })
    }

    pub fn set(&self, id: i32, uid: u32, gid: u32, mode: u32) -> Result<(), Errno> {
        let cred = current().thread().cred();
        let mut table = self.table.lock();
        let (perm, set) = table.ids.own(id, &cred)?;
        perm.change(uid, gid, mode);
        set.state.lock().changed = now();
        Ok(())
    }

    /// Takes the set away. Those who wait for it fail with `EIDRM`.
    pub fn remove(&self, id: i32) -> Result<(), Errno> {
        let cred = current().thread().cred();
        let removed = {
            let mut table = self.table.lock();
            table.ids.own(id, &cred)?;
            let removed = table.ids.remove(id)?;
            table.semaphores -= removed.count;
            removed
        };
        let set = removed.settled().set.take();
        wake(set.map(Set::remove).unwrap_or_default());
        Ok(())
    }

    pub fn highest(&self) -> i32 {
        self.table.lock().ids.highest()
    }

    /// How many sets there are, and how many semaphores in them.
    pub fn usage(&self) -> (usize, usize) {
        let table = self.table.lock();
        (table.ids.len(), table.semaphores)
    }

    /// Those from the place `from` in the table on, but no more than `most`.
    pub fn list(&self, from: u32, most: usize) -> Vec<(i32, Status)> {
        let table = self.table.lock();
        let each = table.ids.iter_from(from).take(most);
        each.map(|(id, perm, set)| (id, set.status(perm))).collect()
    }
}

/// The operations of a thread that wait in a set.
///
/// They stay there while all programs rest, and the thread keeps this for the
/// call that is made again after that. Otherwise a semaphore that is zero for a
/// moment before the thread comes back would not let it go.
pub struct Wait {
    /// None if they are done, or never will be, and the waiter knows that.
    pub(super) set: Option<Arc<Shared>>,
    pub(super) waiter: Arc<Waiter>,
}

impl Wait {
    /// Waits until `deadline` for the operations of the calling thread to be
    /// done (`EAGAIN`), or until a signal comes.
    pub fn go_on(self, deadline: Option<Instant>) -> Result<(), Errno> {
        let why = match self.waiter.wait_within(deadline, Restart::Never) {
            Ok(outcome) => return outcome,
            Err(why) => why,
        };
        let current = current();
        let thread = current.thread();
        // A translator makes the call again itself.
        if why == Errno::EINTR && thread.makes_call_again() && !thread.is_translated() {
            thread.keep_semaphore_wait(self);
            return Err(why);
        }
        self.waiter.give_up(why, self.cancel())
    }

    /// Takes the operations out of the set. False if they are done, or never
    /// will be.
    pub fn cancel(&self) -> bool {
        let Some(set) = &self.set else {
            return false;
        };
        let cancelled = set.with(|set, _| Ok((set.cancel(&self.waiter), Touched::No)));
        // Without the set, its removal finished the waiter.
        cancelled.unwrap_or(false)
    }
}

/// Whose operations with `SEM_UNDO` are taken back together, when the last
/// thread that shares this ends.
pub struct Undo {
    pub(super) owner: Owner,
    namespace: Arc<Namespace>,
}

impl Undo {
    pub fn new(namespace: Arc<Namespace>) -> Arc<Undo> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let owner = NEXT.fetch_add(1, Ordering::Relaxed);
        Arc::new(Undo { owner, namespace })
    }

    /// A thread of `pid` ends and lets go of `undo`.
    pub fn leave(undo: Arc<Undo>, pid: Pid) {
        let Some(undo) = Arc::into_inner(undo) else {
            return;
        };
        let owner = undo.owner;
        let piece = |from, most| -> Vec<_> {
            let table = undo.namespace.sem.table.lock();
            let each = table.ids.iter_from(from).take(most);
            each.map(|(id, _, set)| (id, set.clone())).collect()
        };
        for (_, set) in in_pieces(piece, |(id, _)| *id) {
            // One that was removed meanwhile has nothing to take back.
            let _ = set.with(|set, finished| {
                let touched = match set.end(Caller { pid, owner }, finished) {
                    true => Touched::Operated,
                    false => Touched::No,
                };
                Ok(((), touched))
            });
        }
    }
}
