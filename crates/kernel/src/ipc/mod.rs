//! System V IPC and POSIX message queues. What the objects are and who may
//! use them is in the `ipc` crate; here are the memory behind shared
//! segments, the threads that wait for semaphores and messages, the `mqueue`
//! filesystem, and the files in `/proc`.
//!
//! Everything lives in a [`Namespace`], and nothing reaches it another way.

pub mod mqueue;
pub mod msg;
pub mod proc;
pub mod sem;
pub mod shm;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use abi::Errno;
use cred::{Cred, NsKind};
use spin::Once;
use vfs::Path;

use crate::{
    fs::vfs,
    namespace::Origin,
    process::{current, signal, slack, Restart},
    sched::WaitQueue,
    sync::IrqSpinLock,
    time::{self, Instant},
};

/// The number Linux keeps for the initial namespace.
const INITIAL: u64 = 0xefffffff;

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
        Namespace::with_queues(Origin::initial(INITIAL), mqueue::first())
    }

    /// One without objects, for a thread with `cred`.
    pub fn new(cred: &Cred) -> Result<Arc<Namespace>, Errno> {
        Origin::new(NsKind::Ipc, cred).map(Namespace::with_origin)
    }

    /// That of the calling thread.
    pub fn current() -> Arc<Namespace> {
        current().thread().namespaces().ipc.clone()
    }

    fn with_origin(origin: Origin) -> Arc<Namespace> {
        let mqueue = mqueue::Queues::new(&origin.owner);
        Namespace::with_queues(origin, mqueue)
    }

    fn with_queues(origin: Origin, mqueue: Arc<mqueue::Queues>) -> Arc<Namespace> {
        let owner = &origin.owner;
        Arc::new(Namespace {
            shm: shm::Segments::new(owner.clone()),
            sem: sem::Sets::new(owner.clone()),
            msg: msg::Queues::new(owner.clone()),
            mqueue,
            origin,
            queues_root: Once::new(),
        })
    }

    pub fn queues_root(&self) -> &Path {
        self.queues_root
            .call_once(|| vfs().detached(self.mqueue.clone()))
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

    /// Waits for the outcome until `deadline` (`EAGAIN`), or until a signal
    /// comes. `cancel` then takes the waiter from the object, and returns
    /// false if somebody has done so to finish it, which counts.
    fn wait(&self, deadline: Option<Instant>, cancel: impl FnOnce() -> bool) -> Result<T, Errno> {
        let outcome = || self.outcome.lock().take();
        let given_up = match signal::wait_within(
            &self.done,
            deadline,
            slack::own(),
            Restart::Never,
            outcome,
        ) {
            Ok(Some(outcome)) => return outcome,
            Ok(None) => Errno::EAGAIN,
            Err(err) => err,
        };
        match cancel() {
            true => Err(given_up),
            false => self.done.wait_until(outcome),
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
