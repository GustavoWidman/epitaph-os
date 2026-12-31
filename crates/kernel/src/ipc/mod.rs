//! System V IPC and POSIX message queues. What the objects are and who may
//! use them is in the `ipc` crate; here are the memory behind shared
//! segments, the threads that wait for semaphores and messages, the `mqueue`
//! filesystem, and the files in `/proc`.
//!
//! Everything lives in a [`Namespace`], and nothing reaches it another way.

pub mod mqueue;
pub mod msg;
pub mod proc;
pub mod record;
pub mod sem;
pub mod shm;

use alloc::{sync::Arc, vec::Vec};
use core::{
    iter,
    sync::atomic::{AtomicU64, Ordering},
};

use abi::Errno;
use cred::{Cred, NsKind, UserNs};
use handover::parts;
use spin::Once;
use vfs::{Path, Vfs};

use crate::{
    namespace::Origin,
    process::{current, signal, slack, Restart},
    sched::WaitQueue,
    sync::IrqSpinLock,
    time::{self, Instant},
};

/// The number Linux keeps for the initial namespace.
const INITIAL: u64 = 0xefffffff;

/// The places in a table, which bound how many objects there can be.
const PLACES: u64 = 1 << ::ipc::INDEX_BITS;
/// How many objects a piece of a table has.
const MOST: usize = 128;

/// All objects of a table that others use meanwhile. `piece` has up to as many
/// as it is told from a place on, and `id` is that of an object.
fn in_pieces<T>(
    piece: impl Fn(u32, usize) -> Vec<T>,
    id: impl Fn(&T) -> i32,
) -> impl Iterator<Item = T> {
    let mut from = Some(0);
    let pieces = iter::from_fn(move || {
        let piece = piece(from?, MOST);
        let last = piece.last().map(|it| id(it) as u32 % PLACES as u32);
        from = last.map(|place| place + 1);
        Some(piece)
    });
    pieces.flatten()
}

/// The IPC objects some processes share, and the limits on them.
pub struct Namespace {
    pub origin: Origin,
    pub shm: shm::Segments,
    pub sem: sem::Sets,
    pub msg: msg::Queues,
    pub mqueue: Arc<mqueue::Queues>,
    /// The directory of those, mounted nowhere.
    queues_root: Once<Path>,
}

impl Namespace {
    pub fn initial() -> Arc<Namespace> {
        Namespace::with_origin(Origin::initial(INITIAL))
    }

    /// One without objects, for a thread with `cred`.
    pub fn new(cred: &Cred) -> Result<Arc<Namespace>, Errno> {
        Origin::new(NsKind::Ipc, cred).map(Namespace::with_origin)
    }

    /// That of the calling thread.
    pub fn current() -> Arc<Namespace> {
        current().thread().namespaces().ipc.clone()
    }

    /// The one that the last kernel `left`, which belongs to `owner` and has no
    /// objects yet.
    pub fn arrived(left: &parts::Namespace, owner: UserNs) -> Arc<Namespace> {
        Namespace::with_origin(Origin::arrived(NsKind::Ipc, left, owner))
    }

    /// Has the directory of its queues in the mount `id`, where the last kernel
    /// had it.
    pub fn has_queues_at(&self, id: u64) {
        self.queues_root
            .call_once(|| Vfs::detached_as(id, self.mqueue.clone()));
    }

    fn with_origin(origin: Origin) -> Arc<Namespace> {
        let owner = &origin.owner;
        Arc::new(Namespace {
            shm: shm::Segments::new(owner.clone()),
            sem: sem::Sets::new(owner.clone()),
            msg: msg::Queues::new(owner.clone()),
            mqueue: mqueue::Queues::new(owner),
            origin,
            queues_root: Once::new(),
        })
    }

    pub fn queues_root(&self) -> &Path {
        self.queues_root
            .call_once(|| Vfs::detached(self.mqueue.clone()))
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        self.mqueue.leave();
    }
}

/// A thread that waits for others to do what it asked for. Who does it, under
/// the lock of the object that names the waiter, then only tells it how it
/// went.
struct Waiter<T> {
    outcome: IrqSpinLock<Option<Result<T, Errno>>>,
    done: WaitQueue,
}

impl<T> Waiter<T> {
    fn new() -> Waiter<T> {
        Waiter {
            outcome: IrqSpinLock::new(None),
            done: WaitQueue::new(),
        }
    }

    fn finish(&self, outcome: Result<T, Errno>) {
        *self.outcome.lock() = Some(outcome);
        self.done.wake_all();
    }

    /// Waits for the outcome until a signal comes, which restarts the call as
    /// `restart` says. `cancel` then takes the waiter from the object, and
    /// returns false if somebody has done so to finish it, which counts.
    fn wait(&self, restart: Restart, cancel: impl FnOnce() -> bool) -> Result<T, Errno> {
        match self.wait_within(None, restart) {
            Ok(outcome) => outcome,
            Err(why) => self.give_up(why, cancel()),
        }
    }

    /// The outcome, or why the calling thread is to give up or to rest:
    /// `deadline` passed (`EAGAIN`), or a signal came.
    fn wait_within(
        &self,
        deadline: Option<Instant>,
        restart: Restart,
    ) -> Result<Result<T, Errno>, Errno> {
        let outcome = || self.outcome.lock().take();
        let slack = slack::own();
        let done = signal::wait_within(&self.done, deadline, slack, restart, outcome)?;
        done.ok_or(Errno::EAGAIN)
    }

    /// The end of a wait because of `why`. If the waiter `is_cancelled`, nobody
    /// finishes it any more. Otherwise somebody has, and that counts.
    fn give_up(&self, why: Errno, is_cancelled: bool) -> Result<T, Errno> {
        match is_cancelled {
            true => Err(why),
            false => self.done.wait_until(|| self.outcome.lock().take()),
        }
    }
}

impl<T> PartialEq for Waiter<T> {
    fn eq(&self, other: &Waiter<T>) -> bool {
        core::ptr::eq(self, other)
    }
}

/// A limit that `/proc/sys` sets.
pub struct Limit(AtomicU64);

impl Limit {
    const fn new(value: u64) -> Limit {
        Limit(AtomicU64::new(value))
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn set(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }

    /// The limit on how many of something there are.
    fn count(&self) -> usize {
        usize::try_from(self.get()).unwrap_or(usize::MAX)
    }
}

/// The time of day in seconds, as the objects keep it.
fn now() -> i64 {
    time::realtime().as_secs() as i64
}
