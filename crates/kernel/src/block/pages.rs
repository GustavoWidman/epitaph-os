//! A map of pages by index whose pages arrive from a disk: the building
//! block of the block device cache and of a disk filesystem's file pages.
//!
//! A page being read sits in its slot with the completion of its read, so
//! a second reader waits for that read instead of starting another. The
//! first reader to see the read finished makes the page ready, or drops
//! the slot if the read failed, so a later reader tries again.
//!
//! Reclaim sweeps the ready pages like a clock: a page used since the hand
//! last passed it is spared once, and a page nobody else holds or maps is
//! dropped.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    ops::Range,
    sync::atomic::{AtomicU64, Ordering},
};

use abi::Errno;
use vfs::{Page, PAGE_SIZE};

use super::{cache::page_address, Completion};
use crate::{
    mm::{frame, PhysAddr},
    sync::IrqSpinLock,
};

enum Slot {
    /// Being read: ready once `done` is, if the read succeeded.
    Loading(Arc<Page>, Arc<Completion>),
    /// In memory, and whether it was used since reclaim's hand passed.
    Ready(Arc<Page>, bool),
}

/// What a slot holds, as a reader finds it.
pub enum Lookup {
    Ready(Arc<Page>),
    Loading(Arc<Page>, Arc<Completion>),
    Absent,
}

pub struct Pages {
    slots: IrqSpinLock<BTreeMap<u64, Slot>>,
    /// Where reclaim's sweep goes on from.
    hand: AtomicU64,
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
            hand: AtomicU64::new(0),
        }
    }

    /// What the slot at `index` holds. A finished read settles first.
    pub fn get(&self, index: u64) -> Lookup {
        let mut slots = self.slots.lock();
        match settled(&mut slots, index) {
            Some(Slot::Ready(page, used)) => {
                *used = true;
                Lookup::Ready(page.clone())
            }
            Some(Slot::Loading(page, done)) => Lookup::Loading(page.clone(), done.clone()),
            None => Lookup::Absent,
        }
    }

    /// Hands `visit` the ready page at `index`, or `None`, under the lock:
    /// no one drops the page while `visit` holds it.
    pub fn with_ready<R>(&self, index: u64, visit: impl FnOnce(Option<&Page>) -> R) -> R {
        let mut slots = self.slots.lock();
        match settled(&mut slots, index) {
            Some(Slot::Ready(page, used)) => {
                *used = true;
                visit(Some(page))
            }
            _ => visit(None),
        }
    }

    /// Hands `visit` every ready page in `range`, in order, under the lock.
    pub fn each_ready(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) {
        let slots = self.slots.lock();
        for (&index, slot) in slots.range(range) {
            match slot {
                Slot::Ready(page, _) => visit(index, page),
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
        slots.insert(index, Slot::Ready(page, true));
        true
    }

    /// A new page holding `bytes` put in the empty slot at `index`; `None`
    /// when the slot is taken. The page is filled before
    /// anyone can see it, so a writer that overwrites a whole page needs
    /// no zeroed page first.
    pub fn insert_filled(
        &self,
        index: u64,
        bytes: &[u8; PAGE_SIZE],
    ) -> Result<Option<Arc<Page>>, Errno> {
        if !matches!(self.get(index), Lookup::Absent) {
            return Ok(None);
        }
        let page = Arc::new(Page::uninit()?);
        // SAFETY: the page is new and no one else sees it yet.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), page.as_ptr(), PAGE_SIZE);
        }
        Ok(self.insert(index, page.clone()).then_some(page))
    }

    /// The page at `index`: the one the cache holds, once any read of it
    /// finished, or a new zeroed one put in the empty slot, for a writer
    /// that overwrites it or a page past the end of a file. Fails with
    /// `EIO` if a read of it failed.
    pub fn get_or_zero(&self, index: u64) -> Result<Arc<Page>, Errno> {
        loop {
            match self.get(index) {
                Lookup::Ready(page) => return Ok(page),
                Lookup::Loading(page, done) => return self.wait(index, page, &done),
                Lookup::Absent => {
                    let page = Arc::new(Page::new()?);
                    if self.insert(index, page.clone()) {
                        return Ok(page);
                    }
                }
            }
        }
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
                Slot::Ready(page, _) => Arc::strong_count(page) == 1,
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
            .filter(|(_, slot)| matches!(slot, Slot::Ready(..)))
            .map(|(&index, _)| index)
            .collect();
        for index in ready {
            slots.remove(&index);
        }
    }

    /// Drops every page in `range`, ready or being read, whoever else
    /// holds them: what a truncate or a hole punch cut from a file. A page
    /// being read is dropped once the disk is done with its memory.
    pub fn remove(&self, range: Range<u64>) {
        loop {
            let loading = {
                let mut slots = self.slots.lock();
                let loading = slots.range(range.clone()).find_map(|(_, slot)| match slot {
                    Slot::Loading(_, done) if !done.is_done() => Some(done.clone()),
                    _ => None,
                });
                if loading.is_none() {
                    let doomed: Vec<u64> = slots.range(range.clone()).map(|(&i, _)| i).collect();
                    for index in doomed {
                        slots.remove(&index);
                    }
                    return;
                }
                loading
            };
            if let Some(done) = loading {
                let _ = done.wait();
            }
        }
    }

    /// Drops up to `want` ready pages, sweeping from where the last sweep
    /// stopped, at most twice around: pages used since the hand last
    /// passed get a second chance, and pages no one else holds or maps and
    /// that `keep` does not claim, such as pages changed since the disk
    /// last had them, go. Gives up at once if the map is locked, since it
    /// may run under the lock of an allocation that failed. Returns how
    /// many it dropped.
    pub fn reclaim(&self, want: usize, keep: &dyn Fn(u64) -> bool) -> usize {
        let Some(mut slots) = self.slots.try_lock() else {
            return 0;
        };
        // Twice around at most, one slot at a time, so that it allocates
        // nothing: it may run because an allocation failed.
        let mut cursor = self.hand.load(Ordering::Relaxed);
        let mut visits = 2 * slots.len();
        let mut dropped = 0;
        while dropped < want && visits > 0 {
            visits -= 1;
            let Some(index) = slots
                .range(cursor..)
                .next()
                .or_else(|| slots.iter().next())
                .map(|(&index, _)| index)
            else {
                break;
            };
            cursor = index + 1;
            let Some(Slot::Ready(page, used)) = slots.get_mut(&index) else {
                continue;
            };
            if core::mem::take(used) {
                continue;
            }
            if Arc::strong_count(page) == 1 && !mapped(page) && !keep(index) {
                slots.remove(&index);
                dropped += 1;
            }
        }
        self.hand.store(cursor, Ordering::Relaxed);
        dropped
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
fn settled(slots: &mut BTreeMap<u64, Slot>, index: u64) -> Option<&mut Slot> {
    if let Some(Slot::Loading(page, done)) = slots.get(&index) {
        if done.is_done() {
            match done.succeeded() {
                true => {
                    let page = page.clone();
                    slots.insert(index, Slot::Ready(page, true));
                }
                false => {
                    slots.remove(&index);
                }
            }
        }
    }
    slots.get_mut(&index)
}

/// Whether a user mapping holds the frame of `page` besides the cache.
fn mapped(page: &Page) -> bool {
    let frame = PhysAddr::new(page_address(page, 0));
    frame::page_info(frame).refcount() > 1
}
