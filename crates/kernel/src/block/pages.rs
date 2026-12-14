//! A map of pages by index whose pages arrive from a disk: the building
//! block of the block device cache and of a disk filesystem's file pages.
//!
//! A page being read sits in its slot with the completion of its read, so
//! a second reader waits for that read instead of starting another. The
//! first reader to see the read finished makes the page ready, or drops
//! the slot if the read failed, so a later reader tries again.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::ops::Range;

use abi::Errno;
use vfs::Page;

use super::Completion;
use crate::sync::IrqSpinLock;

enum Slot {
    /// Being read: ready once `done` is, if the read succeeded.
    Loading(Arc<Page>, Arc<Completion>),
    Ready(Arc<Page>),
}

/// What a slot holds, as a reader finds it.
pub enum Lookup {
    Ready(Arc<Page>),
    Loading(Arc<Page>, Arc<Completion>),
    Absent,
}

pub struct Pages {
    slots: IrqSpinLock<BTreeMap<u64, Slot>>,
}

impl Default for Pages {
    fn default() -> Self {
        Self::new()
    }
}

impl Pages {
    pub const fn new() -> Pages {
        Pages {
            slots: IrqSpinLock::new(BTreeMap::new()),
        }
    }

    /// What the slot at `index` holds. A finished read settles first.
    pub fn get(&self, index: u64) -> Lookup {
        let mut slots = self.slots.lock();
        match settled(&mut slots, index) {
            Some(Slot::Ready(page)) => Lookup::Ready(page.clone()),
            Some(Slot::Loading(page, done)) => Lookup::Loading(page.clone(), done.clone()),
            None => Lookup::Absent,
        }
    }

    /// Hands `visit` the ready page at `index`, or `None`, under the lock:
    /// no one drops the page while `visit` holds it.
    pub fn with_ready<R>(&self, index: u64, visit: impl FnOnce(Option<&Page>) -> R) -> R {
        let mut slots = self.slots.lock();
        match settled(&mut slots, index) {
            Some(Slot::Ready(page)) => visit(Some(page)),
            _ => visit(None),
        }
    }

    /// Hands `visit` every ready page in `range`, in order, under the lock.
    pub fn each_ready(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) {
        let slots = self.slots.lock();
        for (&index, slot) in slots.range(range) {
            match slot {
                Slot::Ready(page) => visit(index, page),
                Slot::Loading(page, done) if done.succeeded() => visit(index, page),
                Slot::Loading(..) => {}
            }
        }
    }

    /// Claims the empty slot at `index` for `page`, which `done` reads;
    /// `false` if the slot is taken.
    pub fn begin(&self, index: u64, page: &Arc<Page>, done: &Arc<Completion>) -> bool {
        let mut slots = self.slots.lock();
        if slots.contains_key(&index) {
            return false;
        }
        slots.insert(index, Slot::Loading(page.clone(), done.clone()));
        true
    }

    /// Puts `page`, which needs no read, in the empty slot at `index`;
    /// `false` if the slot is taken.
    pub fn insert(&self, index: u64, page: Arc<Page>) -> bool {
        let mut slots = self.slots.lock();
        if slots.contains_key(&index) {
            return false;
        }
        slots.insert(index, Slot::Ready(page));
        true
    }

    /// Gives up a slot [`Pages::begin`] claimed but no read stands behind.
    pub fn abandon(&self, index: u64, done: &Arc<Completion>) {
        let mut slots = self.slots.lock();
        if let Some(Slot::Loading(_, loading)) = slots.get(&index) {
            if Arc::ptr_eq(loading, done) {
                slots.remove(&index);
            }
        }
    }

    /// Waits for the read of `page` at `index` and returns it, or `EIO`.
    pub fn wait(
        &self,
        index: u64,
        page: Arc<Page>,
        done: &Arc<Completion>,
    ) -> Result<Arc<Page>, Errno> {
        let result = done.wait();
        settled(&mut self.slots.lock(), index);
        result.map(|()| page)
    }

    /// Drops the ready pages no one else holds, and returns how many.
    pub fn drop_unused(&self) -> usize {
        let mut dropped = 0;
        self.slots.lock().retain(|_, slot| {
            let unused = match slot {
                Slot::Ready(page) => Arc::strong_count(page) == 1,
                // A page read ahead that no one asked for: once its read
                // finished, the device no longer writes into it.
                Slot::Loading(page, done) => done.is_done() && Arc::strong_count(page) == 1,
            };
            dropped += usize::from(unused);
            !unused
        });
        dropped
    }

    /// Drops the ready pages in `range`, so the next read goes to the disk.
    pub fn forget(&self, range: Range<u64>) {
        let mut slots = self.slots.lock();
        let ready: Vec<u64> = slots
            .range(range)
            .filter(|(_, slot)| matches!(slot, Slot::Ready(_)))
            .map(|(&index, _)| index)
            .collect();
        for index in ready {
            slots.remove(&index);
        }
    }

    pub fn len(&self) -> usize {
        self.slots.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The slot at `index` once a finished read in it has settled: ready, or
/// gone if the read failed.
fn settled(slots: &mut BTreeMap<u64, Slot>, index: u64) -> Option<&Slot> {
    if let Some(Slot::Loading(page, done)) = slots.get(&index) {
        if done.is_done() {
            match done.succeeded() {
                true => {
                    let page = page.clone();
                    slots.insert(index, Slot::Ready(page));
                }
                false => {
                    slots.remove(&index);
                }
            }
        }
    }
    slots.get(&index)
}
