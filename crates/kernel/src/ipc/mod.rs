//! System V IPC and POSIX message queues. What the objects are and who may
//! use them is in the `ipc` crate; here are the memory behind shared
//! segments, the threads that wait for semaphores and messages, the `mqueue`
//! filesystem, and the files in `/proc`.
//!
//! Everything lives in a [`Namespace`], which a process has from its parent
//! and which nothing reaches another way.

pub mod mqueue;
pub mod msg;
pub mod proc;
pub mod sem;
pub mod shm;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use spin::Once;
use vfs::Path;

use crate::{fs::vfs, time};

/// The IPC objects some processes share, and the limits on them.
pub struct Namespace {
    pub shm: shm::Segments,
    pub sem: sem::Sets,
    pub msg: msg::Queues,
    pub mqueue: Arc<mqueue::Queues>,
    /// The directory of those, mounted nowhere.
    queues_root: Once<Path>,
}

impl Namespace {
    pub fn new() -> Arc<Namespace> {
        Arc::new(Namespace {
            shm: shm::Segments::new(),
            sem: sem::Sets::new(),
            msg: msg::Queues::new(),
            mqueue: mqueue::Queues::new(),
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
