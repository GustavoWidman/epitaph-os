//! What each slot of an area holds: how many page table entries name it,
//! the frame that has its page while that is in memory, what is under way
//! between the two, and whom it is charged to.
//!
//! A slot is free, or given out for the page of a frame. It is dirty from
//! then until a write of it starts, and while the one it was given to may
//! still have CPUs that store to the page through entries their TLBs keep,
//! it is held as well: until that one says they flushed them, nobody writes
//! it. A write that starts only takes the frame its caller names, so that a
//! slot that was freed and given to another page meanwhile is not written
//! from an old list. A read or a write of a slot makes it busy, and a write
//! that failed keeps the frame for as long as entries name the slot, and
//! the slot from being given out again. An area in memory may decline a write,
//! after which the slot is as before.

use alloc::{collections::TryReserveError, vec::Vec};
use core::ops::Range;

/// The most entries that can name one slot.
pub const MAX_COUNT: u32 = (1 << 24) - 1;

const FRAME_MASK: u64 = 0xffff_ffff;
const COUNT_SHIFT: u32 = 32;
const COUNT_MASK: u64 = (MAX_COUNT as u64) << COUNT_SHIFT;
/// Never holds a page: the header's slot and those `mkswap` found bad.
const BAD: u64 = 1 << 56;
/// Its frame holds what the slot does not yet.
const DIRTY: u64 = 1 << 57;
const READING: u64 = 1 << 58;
const WRITING: u64 = 1 << 59;
/// A write of it failed, so its frame stays for as long as it is named.
const FAILED: u64 = 1 << 60;
/// Given out to one whose CPUs may still store to its page: not written
/// until it [`Slots::flushed`] them.
const HELD: u64 = 1 << 61;

/// What one slot holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Slot(u64);

impl Slot {
    /// How many page table entries name it.
    pub fn count(self) -> u32 {
        ((self.0 & COUNT_MASK) >> COUNT_SHIFT) as u32
    }

    /// The number of the frame that has its page, which is in the cache.
    pub fn frame(self) -> Option<u32> {
        match (self.0 & FRAME_MASK) as u32 {
            0 => None,
            pfn => Some(pfn - 1),
        }
    }

    pub fn is_bad(self) -> bool {
        self.0 & BAD != 0
    }

    pub fn is_dirty(self) -> bool {
        self.0 & DIRTY != 0
    }

    pub fn is_reading(self) -> bool {
        self.0 & READING != 0
    }

    pub fn is_writing(self) -> bool {
        self.0 & WRITING != 0
    }

    /// A read or a write of it is under way.
    pub fn is_busy(self) -> bool {
        self.0 & (READING | WRITING) != 0
    }

    pub fn has_failed(self) -> bool {
        self.0 & FAILED != 0
    }

    /// Whether the one it was given out to has yet to flush its TLBs.
    pub fn is_held(self) -> bool {
        self.0 & HELD != 0
    }

    /// Whether it holds nothing, and can be given out.
    pub fn is_free(self) -> bool {
        self.0 == 0
    }

    /// Whether its frame may be freed: the page is on the disk and no read
    /// or write of it is under way.
    pub fn is_clean(self) -> bool {
        self.0 & (DIRTY | READING | WRITING | FAILED | HELD) == 0
    }

    /// Whether its page is only in its frame and may be written.
    pub fn is_ready(self) -> bool {
        self.0 & (DIRTY | READING | WRITING | FAILED | HELD) == DIRTY
    }

    /// Whether its frame is of no use to anyone but those that map it:
    /// nothing names the slot and no read or write of it is under way.
    /// Whatever the slot holds, the frame may then leave the cache.
    pub fn is_unnamed(self) -> bool {
        self.count() == 0 && !self.is_busy() && !self.is_held()
    }
}

/// The slots of one area, and which are free.
pub struct Slots {
    slots: Vec<Slot>,
    /// The account each slot is charged to, or 0.
    owners: Vec<u32>,
    /// A bit for each free slot.
    free: Vec<u64>,
    /// Where the search for a free slot starts.
    next: u32,
    /// The slots that hold something.
    used: u32,
    /// The slots that can hold something.
    good: u32,
    /// The slots that entries name.
    named: u32,
    /// The slots that a read or a write is under way of.
    busy: u32,
    /// The entries that name slots.
    entries: u64,
    /// The slots whose write failed, whether or not they are named still.
    lost: u32,
}

impl Slots {
    /// The slots of an area of `pages` pages, of which the first and those
    /// of `bad` never hold one.
    pub fn new(pages: u32, bad: &[u32]) -> Result<Slots, TryReserveError> {
        let pages = pages as usize;
        let mut slots = Vec::new();
        slots.try_reserve_exact(pages)?;
        slots.resize(pages, Slot(0));
        let mut owners = Vec::new();
        owners.try_reserve_exact(pages)?;
        owners.resize(pages, 0);
        let mut free = Vec::new();
        free.try_reserve_exact(pages.div_ceil(64))?;
        free.resize(pages.div_ceil(64), 0);
        let mut made = Slots {
            slots,
            owners,
            free,
            next: 1,
            used: 0,
            good: 0,
            named: 0,
            busy: 0,
            entries: 0,
            lost: 0,
        };
        for slot in 0..pages as u32 {
            if slot == 0 || bad.binary_search(&slot).is_ok() {
                made.slots[slot as usize] = Slot(BAD);
            } else {
                made.set_free(slot, true);
                made.good += 1;
            }
        }
        Ok(made)
    }

    /// The slots there are, the bad ones and the header's among them.
    pub fn len(&self) -> u32 {
        self.slots.len() as u32
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// The slots that can hold a page.
    pub fn good(&self) -> u32 {
        self.good
    }

    /// The slots that hold one, or are given out for one.
    pub fn used(&self) -> u32 {
        self.used
    }

    /// The slots that page table entries name.
    pub fn named(&self) -> u32 {
        self.named
    }

    /// The slots that a read or a write is under way of.
    pub fn busy(&self) -> u32 {
        self.busy
    }

    /// The entries that name slots, all together.
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// The slots of `range` whose write failed, given those that were `bad`
    /// before, in rising order.
    pub fn lost<'a>(&'a self, range: Range<u32>, bad: &'a [u32]) -> impl Iterator<Item = u32> + 'a {
        let end = range.end.min(self.len());
        // Hardly any area has one, and to look for them takes long.
        let start = match self.lost {
            0 => end,
            _ => range.start.min(end),
        };
        let looked = &self.slots[start as usize..end as usize];
        let failed = (start..).zip(looked).filter(move |&(slot, state)| {
            let is_new = || slot != 0 && bad.binary_search(&slot).is_err();
            state.has_failed() || state.is_bad() && is_new()
        });
        failed.map(|(slot, _)| slot)
    }

    /// Never gives out `slot`, whose write failed before the area was on.
    /// `false` if there is no such slot, or it holds something.
    #[must_use]
    pub fn lose(&mut self, slot: u32) -> bool {
        if slot >= self.len() || !self.is_free_slot(slot) {
            return false;
        }
        self.set_free(slot, false);
        self.slots[slot as usize] = Slot(BAD);
        self.good -= 1;
        self.lost += 1;
        true
    }

    /// Counts one more entry that names `slot`, whose page has been on the disk
    /// since before the area was on. The first one has the slot charged to
    /// `owner`, and returns `true`. `None` if the slot cannot hold a page or
    /// has as many entries as it can count.
    pub fn go_on(&mut self, slot: u32, owner: u32) -> Option<bool> {
        let is_first = !self.get(slot).is_bad() && self.is_free_slot(slot);
        if is_first {
            self.set_free(slot, false);
            self.owners[slot as usize] = owner;
            self.used += 1;
        }
        (!self.get(slot).is_bad() && self.add(slot)).then_some(is_first)
    }

    pub fn get(&self, slot: u32) -> Slot {
        self.slots.get(slot as usize).copied().unwrap_or(Slot(BAD))
    }

    pub fn owner(&self, slot: u32) -> u32 {
        self.owners[slot as usize]
    }

    fn is_free_slot(&self, slot: u32) -> bool {
        self.free[slot as usize / 64] & (1u64 << (slot % 64)) != 0
    }

    fn set_free(&mut self, slot: u32, free: bool) {
        let (word, bit) = (slot as usize / 64, 1u64 << (slot % 64));
        match free {
            true => self.free[word] |= bit,
            false => self.free[word] &= !bit,
        }
    }

    /// Gives out a free slot for the page in frame `pfn`, charged to
    /// `owner`: in the cache, not yet written, and held until the caller
    /// [`Slots::flushed`] what its CPUs keep of the page. The search goes on
    /// from the last one given out, so that pages given slots one after
    /// another lie together.
    pub fn take(&mut self, pfn: u32, owner: u32) -> Option<u32> {
        if self.used == self.good {
            return None;
        }
        let words = self.free.len();
        let first = self.next as usize / 64;
        for step in 0..=words {
            let word = (first + step) % words;
            let mut bits = self.free[word];
            if step == 0 {
                // Not before the cursor, on the first pass.
                bits &= !0u64 << (self.next % 64);
            }
            if bits == 0 {
                continue;
            }
            let slot = (word * 64) as u32 + bits.trailing_zeros();
            self.set_free(slot, false);
            self.slots[slot as usize] = Slot((u64::from(pfn) + 1) | DIRTY | HELD);
            self.owners[slot as usize] = owner;
            self.used += 1;
            self.next = (slot + 1) % self.len();
            return Some(slot);
        }
        None
    }

    /// Counts one more entry that names `slot`. `false` if it has as many as
    /// it can count.
    #[must_use]
    pub fn add(&mut self, slot: u32) -> bool {
        let state = &mut self.slots[slot as usize];
        match state.count() {
            MAX_COUNT => return false,
            0 => self.named += 1,
            _ => {}
        }
        state.0 += 1 << COUNT_SHIFT;
        self.entries += 1;
        true
    }

    /// Notes that whom `slot` was given out to flushed its TLBs, so that no
    /// CPU stores to the page any longer: it may be written from now on.
    pub fn flushed(&mut self, slot: u32) {
        self.slots[slot as usize].0 &= !HELD;
    }

    /// Counts one entry less, and returns what the slot holds then. A slot
    /// that nothing names and that has no frame is free afterwards, and its
    /// owner is returned too.
    pub fn remove(&mut self, slot: u32) -> (Slot, Option<u32>) {
        let state = &mut self.slots[slot as usize];
        assert!(state.count() > 0, "a swap slot named less than it was");
        state.0 -= 1 << COUNT_SHIFT;
        self.entries -= 1;
        let state = *state;
        if state.count() == 0 {
            self.named -= 1;
        }
        (state, self.release_if_unused(slot))
    }

    /// Frees `slot` if nothing names it and no frame has its page; returns
    /// whom it was charged to then.
    fn release_if_unused(&mut self, slot: u32) -> Option<u32> {
        let state = self.slots[slot as usize];
        let given_out = !self.is_free_slot(slot) && !state.is_bad();
        if !given_out || state.count() > 0 || state.frame().is_some() || state.is_busy() {
            return None;
        }
        // A slot whose write failed is not given out again.
        self.slots[slot as usize] = match state.has_failed() {
            true => Slot(BAD),
            false => {
                self.set_free(slot, true);
                Slot(0)
            }
        };
        self.used -= 1;
        if state.has_failed() {
            self.good -= 1;
        }
        Some(core::mem::take(&mut self.owners[slot as usize]))
    }

    /// Puts frame `pfn` in the cache for `slot`, for a read of the slot
    /// into it.
    pub fn start_read(&mut self, slot: u32, pfn: u32) {
        let state = &mut self.slots[slot as usize];
        debug_assert!(state.frame().is_none() && state.count() > 0 && !state.is_busy());
        state.0 = (state.0 & !FRAME_MASK) | (u64::from(pfn) + 1) | READING;
        self.busy += 1;
    }

    /// The read of `slot` ended, well or not. A frame that could not be
    /// read leaves the cache, and its number is returned, with whom the
    /// slot was charged to if nothing names it any longer and it is free.
    pub fn end_read(&mut self, slot: u32, ok: bool) -> (Option<u32>, Option<u32>) {
        let state = &mut self.slots[slot as usize];
        debug_assert!(state.is_reading());
        state.0 &= !READING;
        self.busy -= 1;
        match ok {
            true => (None, None),
            false => {
                let pfn = state.frame();
                state.0 &= !FRAME_MASK;
                (pfn, self.release_if_unused(slot))
            }
        }
    }

    /// Marks `slot` as being written from frame `pfn`. `false` unless the
    /// slot has that frame and it is dirty, nobody holds it, and no read
    /// or write of it is under way.
    pub fn start_write(&mut self, slot: u32, pfn: u32) -> bool {
        let state = &mut self.slots[slot as usize];
        let ready = state.is_dirty() && !state.is_held() && !state.is_busy();
        if !ready || state.frame() != Some(pfn) {
            return false;
        }
        state.0 = state.0 & !DIRTY | WRITING;
        self.busy += 1;
        true
    }

    /// The write of `slot` ended. One that failed keeps its frame for good.
    pub fn end_write(&mut self, slot: u32, ok: bool) {
        let state = &mut self.slots[slot as usize];
        debug_assert!(state.is_writing());
        state.0 &= !WRITING;
        self.busy -= 1;
        if !ok && !state.has_failed() {
            state.0 |= FAILED;
            self.lost += 1;
        }
    }

    /// The write of `slot` did not happen, and may do so another time.
    pub fn declined(&mut self, slot: u32) {
        let state = &mut self.slots[slot as usize];
        debug_assert!(state.is_writing());
        state.0 = state.0 & !WRITING | DIRTY;
        self.busy -= 1;
    }

    /// Notes that only the frame of `slot`, which is in the cache, has its page
    /// from now on.
    pub fn is_only_in_frame(&mut self, slot: u32) {
        let state = &mut self.slots[slot as usize];
        debug_assert!(state.frame().is_some() && !state.is_busy());
        state.0 |= DIRTY;
    }

    /// Takes the frame of `slot` out of the cache. Returns whom the slot
    /// was charged to if it is free now. Not while a read or a write of it
    /// is under way, which goes to or from the frame.
    pub fn forget(&mut self, slot: u32) -> Option<u32> {
        let state = &mut self.slots[slot as usize];
        assert!(!state.is_busy(), "a frame left the swap cache during I/O");
        state.0 &= !(FRAME_MASK | DIRTY | HELD);
        self.release_if_unused(slot)
    }

    /// The slots from `start` on, up to `end`, that are named, have no frame
    /// and are not bad: what a read may bring in with the slot before them.
    pub fn absent(&self, start: u32, end: u32) -> impl Iterator<Item = u32> + '_ {
        let end = end.min(self.len());
        (start.min(end)..end).take_while(move |&slot| {
            let state = self.slots[slot as usize];
            !state.is_bad() && state.count() > 0 && state.frame().is_none()
        })
    }

    /// The slots of `range` that are named or hold a frame, with what they
    /// hold.
    pub fn in_use(&self, range: Range<u32>) -> impl Iterator<Item = (u32, Slot)> + '_ {
        let end = range.end.min(self.len());
        let start = range.start.min(end);
        let slots = self.slots[start as usize..end as usize].iter();
        slots
            .zip(start..)
            .filter(|(state, _)| !state.is_bad() && !state.is_free())
            .map(|(&state, slot)| (slot, state))
    }
}
