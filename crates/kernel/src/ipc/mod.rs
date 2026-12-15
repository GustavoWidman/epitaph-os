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

use crate::{fs::vfs, namespace::Origin, process::current, time};

/// The number Linux keeps for the initial namespace.
const INITIAL: u32 = 0xefffffff;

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
            .call_once(|| vfs().detached(self.mqueue.clone()))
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
