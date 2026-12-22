//! The lock of a volume.
//!
//! Who changes a volume publishes how full it is as it lets go of the lock,
//! so that others can ask without it.

use core::{
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

use cairn::Volume;

use super::{disk::Disk, PAGE};
use crate::{
    mm,
    sync::{ReadGuard, RwLock, WriteGuard},
};

/// The least and the most bytes of changes that a volume holds in memory
/// before a checkpoint, whatever memory there is.
const LEAST_HELD: usize = 4 << 20;
const MOST_HELD: usize = 64 << 20;

pub(super) struct Shelf {
    volume: RwLock<Volume<Disk>>,
    available: AtomicU64,
    held: AtomicUsize,
}

impl Shelf {
    pub(super) fn new(volume: Volume<Disk>) -> Self {
        Self {
            available: AtomicU64::new(volume.usage().available as u64),
            held: AtomicUsize::new(volume.held()),
            volume: RwLock::new(volume),
        }
    }

    pub(super) fn read(&self) -> ReadGuard<'_, Volume<Disk>> {
        self.volume.read()
    }

    /// The volume to change, at the present time.
    pub(super) fn write(&self) -> Writer<'_> {
        let mut volume = self.volume.write();
        volume.now = super::now();
        Writer {
            shelf: self,
            volume,
        }
    }

    /// Blocks that data can have, as the last change left it.
    pub(super) fn available(&self) -> u64 {
        self.available.load(Ordering::Acquire)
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
    }
}

const _: () = assert!(cairn::BLOCK as u64 == PAGE);
