//! The lock of a volume.
//!
//! Who changes a volume publishes how full it is as it lets go of the lock,
//! so that others can ask without it.

use core::{
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use abi::Errno;
use cairn::{Absent, Error, Promise, Volume};

use super::{disk::Disk, report, PAGE};
use crate::{
    mm, sched,
    sync::{ReadGuard, RwLock, SpinLock, WriteGuard},
};

/// The least and the most bytes of changes that a volume holds in memory
/// before a checkpoint, whatever memory there is.
const LEAST_HELD: usize = 4 << 20;
const MOST_HELD: usize = 64 << 20;

/// About how much memory the trees of all volumes take, which nothing can
/// give back while they are mounted.
static TREES: AtomicUsize = AtomicUsize::new(0);

/// How much the trees may take together. A volume whose files would need
/// more is full.
fn most_memory() -> usize {
    (mm::stats().total_bytes / 4) as usize
}

/// How much the tree of a volume may take that is about to be mounted. The
/// others may have grown to what [`most_memory`] says, and so may this one
/// have on this machine, when no others were there.
pub(super) fn memory_to_mount() -> usize {
    (2 * most_memory()).saturating_sub(TREES.load(Ordering::Relaxed))
}

pub(super) struct Shelf {
    volume: RwLock<Volume<Disk>>,
    /// What this volume has of [`TREES`].
    tree: AtomicUsize,
    available: AtomicU64,
    held: AtomicUsize,
    unsent: AtomicUsize,
    /// Whether the volume takes no more changes.
    failed: AtomicBool,
    /// The room promised to dirty pages that have no blocks yet, so that a
    /// write that would not find it at writeback fails at once with `ENOSPC`.
    /// It grows only while somebody has the volume to read.
    promised: SpinLock<Promise>,
}

impl Shelf {
    pub(super) fn new(volume: Volume<Disk>) -> Self {
        let tree = volume.memory();
        TREES.fetch_add(tree, Ordering::Relaxed);
        Self {
            tree: AtomicUsize::new(tree),
            available: AtomicU64::new(volume.usage().available as u64),
            held: AtomicUsize::new(volume.held()),
            unsent: AtomicUsize::new(volume.unsent()),
            failed: AtomicBool::new(volume.has_failed()),
            volume: RwLock::new(volume),
            promised: SpinLock::new(Promise::default()),
        }
    }

    /// The volume to read. What needs the tree goes through
    /// [`look`](Self::look), as not all of it is in memory.
    pub(super) fn read(&self) -> ReadGuard<'_, Volume<Disk>> {
        self.volume.read()
    }

    /// Does what only reads, together with others, and reads the leaves of
    /// the tree that it needs. `look` starts again after each time that some
    /// were not there. Fails with `EAGAIN` if the caller must not wait for
    /// them.
    pub(super) fn look<T>(
        &self,
        mut look: impl FnMut(&Volume<Disk>) -> cairn::Result<T>,
    ) -> Result<T, Errno> {
        loop {
            let looked = look(&self.volume.read());
            match looked {
                Err(Error::Absent(absent)) => self.fetch(&absent)?,
                result => return result.map_err(report),
            }
        }
    }

    /// Reads the leaves of the tree that somebody found `absent`. The caller
    /// does not hold the volume.
    pub(super) fn fetch(&self, absent: &Absent) -> Result<(), Errno> {
        if !sched::may_wait() {
            return Err(Errno::EAGAIN);
        }
        self.write_anyway().fetch(absent).map_err(report)
    }

    /// The volume to write, at the present time, even while it becomes
    /// read-only: for commits, writebacks and trims. What a program changes
    /// goes through [`Shared::to_change`](super::Shared::to_change).
    pub(super) fn write_anyway(&self) -> Writer<'_> {
        let mut volume = self.volume.write();
        volume.now = super::now();
        volume.promised = self.promised();
        let others = TREES
            .load(Ordering::Relaxed)
            .saturating_sub(self.tree.load(Ordering::Relaxed));
        volume.most_memory = most_memory().saturating_sub(others);
        Writer {
            shelf: self,
            volume,
        }
    }

    pub(super) fn promised(&self) -> Promise {
        *self.promised.lock()
    }

    /// Promises room for `more`, if `volume` has it beside everything that
    /// was promised before and a change of names. Returns whether it did.
    pub(super) fn promise(&self, volume: &Volume<Disk>, more: Promise) -> bool {
        let mut promised = self.promised.lock();
        let all = promised.and(more);
        let fits = volume.fits(all);
        if fits {
            *promised = all;
        }
        fits
    }

    /// Replaces a part of what was promised by another.
    pub(super) fn promise_instead(&self, old: Promise, new: Promise) {
        let mut promised = self.promised.lock();
        promised.blocks = promised.blocks + new.blocks - old.blocks;
        promised.rows = promised.rows + new.rows - old.rows;
    }

    /// Blocks that data can have, as the last change left it.
    pub(super) fn available(&self) -> u64 {
        self.available.load(Ordering::Acquire)
    }

    /// Whether the volume takes no more changes until it is mounted anew.
    pub(super) fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Bytes that a checkpoint would have to send to blocks of files.
    pub(super) fn unsent(&self) -> usize {
        self.unsent.load(Ordering::Acquire)
    }

    /// Whether the volume holds more in memory than a sixty-fourth of it.
    pub(super) fn holds_much(&self) -> bool {
        let share = (mm::stats().total_bytes / 64) as usize;
        self.held.load(Ordering::Acquire) > share.clamp(LEAST_HELD, MOST_HELD)
    }
}

impl Drop for Shelf {
    fn drop(&mut self) {
        TREES.fetch_sub(self.tree.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}

pub(super) struct Writer<'a> {
    shelf: &'a Shelf,
    volume: WriteGuard<'a, Volume<Disk>>,
}

impl Deref for Writer<'_> {
    type Target = Volume<Disk>;

    fn deref(&self) -> &Self::Target {
        &self.volume
    }
}

impl DerefMut for Writer<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.volume
    }
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        let available = self.volume.usage().available as u64;
        self.shelf.available.store(available, Ordering::Release);
        self.shelf.held.store(self.volume.held(), Ordering::Release);
        let unsent = self.volume.unsent();
        self.shelf.unsent.store(unsent, Ordering::Release);
        // Nobody else has the lock, so the two agree.
        let tree = self.volume.memory();
        TREES.fetch_add(tree, Ordering::Relaxed);
        let before = self.shelf.tree.swap(tree, Ordering::Relaxed);
        TREES.fetch_sub(before, Ordering::Relaxed);
        if self.volume.has_failed() {
            self.shelf.failed.store(true, Ordering::Release);
        }
    }
}

const _: () = assert!(cairn::BLOCK as u64 == PAGE);
