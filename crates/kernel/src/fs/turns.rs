//! Whose turn it is to mount a disk.

use alloc::collections::BTreeSet;

use vfs::Dev;

use crate::{sched::WaitQueue, sync::SpinLock};

/// The disks that a kind of filesystem is being mounted from. One mount of
/// a disk at a time, so a disk mounted twice at once is one filesystem. The
/// mounts of other disks go on meanwhile, as a disk may take as long as it
/// likes to answer: a suspended one does not until it is resumed.
pub(super) struct Turns {
    taken: SpinLock<BTreeSet<Dev>>,
    over: WaitQueue,
}

impl Turns {
    pub const fn new() -> Self {
        Self {
            taken: SpinLock::new(BTreeSet::new()),
            over: WaitQueue::new(),
        }
    }

    /// Waits until no one else mounts `disk`. The turn lasts until what this
    /// returns is dropped.
    pub fn take(&self, disk: Dev) -> Turn<'_> {
        self.over
            .wait_until(|| self.taken.lock().insert(disk).then_some(()));
        Turn { turns: self, disk }
    }
}

pub(super) struct Turn<'a> {
    turns: &'a Turns,
    disk: Dev,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.turns.taken.lock().remove(&self.disk);
        self.turns.over.wake_all();
    }
}
