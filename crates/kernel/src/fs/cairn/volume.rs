//! The lock of a volume.
//!
//! Who changes a volume publishes how full it is as it lets go of the lock,
//! so that others can ask without it.

use core::{
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use cairn::{Promise, Volume};

use super::{disk::Disk, PAGE};
use crate::{
    mm,
    sync::{ReadGuard, RwLock, SpinLock, WriteGuard},
};

/// The least and the most bytes of changes that a volume holds in memory
/// before a checkpoint, whatever memory there is.
const LEAST_HELD: usize = 4 << 20;
const MOST_HELD: usize = 64 << 20;

pub(super) struct Shelf {
    volume: RwLock<Volume<Disk>>,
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
        Self {
            available: AtomicU64::new(volume.usage().available as u64),
            held: AtomicUsize::new(volume.held()),
            unsent: AtomicUsize::new(volume.unsent()),
            failed: AtomicBool::new(volume.has_failed()),
            volume: RwLock::new(volume),
            promised: SpinLock::new(Promise::default()),
        }
    }

    pub(super) fn read(&self) -> ReadGuard<'_, Volume<Disk>> {
        self.volume.read()
    }

    /// The volume to write, at the present time, even while it becomes
    /// read-only: for commits, writebacks and trims. What a program changes
    /// goes through [`Shared::to_change`](super::Shared::to_change).
    pub(super) fn write_anyway(&self) -> Writer<'_> {
        let mut volume = self.volume.write();
        volume.now = super::now();
        volume.promised = self.promised();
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
        if self.volume.has_failed() {
            self.shelf.failed.store(true, Ordering::Release);
        }
    }
}

const _: () = assert!(cairn::BLOCK as u64 == PAGE);
