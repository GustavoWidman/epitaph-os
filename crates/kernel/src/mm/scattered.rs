//! Large buffers of the kernel made of single frames, which are mapped next
//! to each other. The heap makes one when memory is in pieces too small for
//! a block of the size, so an allocation fails only for want of frames.
//!
//! Each buffer gets slots of addresses, each twice the largest block, and no
//! more of them than the buffer is mapped, so a write past the end faults.
//! A device reaches such a buffer page by page: [`super::physical_runs`].

use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    frame::{self, Purpose, MAX_ORDER},
    paging::{self, kernel_root, PageFlags},
    tlb::{Batch, Scope},
    PhysAddr, VirtAddr, PAGE_SIZE, SCATTERED_END, SCATTERED_START,
};
use crate::cgroup::memory::{self, Kind};

const SLOT: u64 = 2 * (PAGE_SIZE << MAX_ORDER) as u64;
const SLOTS: usize = ((SCATTERED_END - SCATTERED_START) / SLOT) as usize;

const SLOT_PAGES: usize = SLOT as usize / PAGE_SIZE;

/// The most pages a buffer has: its slots are in one word of [`TAKEN`].
pub(super) const MAX_PAGES: usize = 64 * SLOT_PAGES - 1;

/// A bit for each slot, set while it is in use. A slot is free again only
/// once no CPU translates its addresses any more.
static TAKEN: [AtomicU64; SLOTS / 64] = [const { AtomicU64::new(0) }; SLOTS / 64];

/// Frames that a buffer gives back with one flush.
const FLUSHED: usize = 64;

/// Whether `address` is in one of these buffers.
#[inline]
pub(super) fn contains(address: u64) -> bool {
    (SCATTERED_START..SCATTERED_END).contains(&address)
}

/// A buffer of `pages` pages, at most [`MAX_PAGES`], unless only those are
/// left that are not for `purpose`. One that does not fit takes no page. Where
/// others take the pages it was to have, it gives back those it got. Reclaims,
/// so the caller must not hold the heap.
pub(super) fn alloc(pages: usize, purpose: Purpose) -> Option<VirtAddr> {
    if kernel_root().as_u64() == 0 || !frame::has_frames(pages, purpose) {
        return None;
    }
    let start = VirtAddr::new(SCATTERED_START + take_slots(slots_of(pages))? as u64 * SLOT);
    let mut first = None;
    for mapped in 0..pages {
        let page = page_of(start, mapped);
        let frame = frame::alloc_frame(purpose).filter(|&frame| {
            paging::map(kernel_root(), page, frame, PageFlags::WRITE)
                .inspect_err(|_| frame::free_frames(frame, 0))
                .is_ok()
        });
        if frame.is_none() {
            free(start, mapped);
            return None;
        }
        first = first.or(frame);
    }
    memory::charge_block(first?, Kind::Buffer, pages as u32);
    Some(start)
}

/// Gives the buffer of `pages` pages at `start` back, which nobody uses any
/// more.
pub(super) fn free(start: VirtAddr, pages: usize) {
    let mut frames = [PhysAddr::new(0); FLUSHED];
    for first in (0..pages).step_by(FLUSHED) {
        let count = FLUSHED.min(pages - first);
        let mut batch = Batch::new(Scope::Kernel);
        for (at, frame) in frames[..count].iter_mut().enumerate() {
            let page = page_of(start, first + at);
            *frame = paging::unmap(kernel_root(), page).expect("a buffer's page went missing");
            batch.page(page);
        }
        if first == 0 && count > 0 {
            // The first page has the note for all of them.
            memory::uncharge_block(frames[0], pages as u32);
        }
        batch.flush();
        for &frame in &frames[..count] {
            frame::put_frames(frame);
        }
    }
    let slot = ((start.as_u64() - SCATTERED_START) / SLOT) as usize;
    let bits = run_of(slots_of(pages)) << (slot % 64);
    TAKEN[slot / 64].fetch_and(!bits, Ordering::Release);
}

/// How many slots a buffer of `pages` pages takes, with one to spare behind
/// it.
fn slots_of(pages: usize) -> usize {
    (pages + 1).div_ceil(SLOT_PAGES)
}

/// The bits of the first `count` slots of a word.
fn run_of(count: usize) -> u64 {
    u64::MAX >> (64 - count)
}

/// The lowest `count` free slots in a row, so that the tables of the first
/// ones serve again.
fn take_slots(count: usize) -> Option<usize> {
    let run = run_of(count);
    let place = |taken: u64| (0..=64 - count).find(|&at| taken & (run << at) == 0);
    TAKEN.iter().enumerate().find_map(|(index, word)| {
        let take = |taken: u64| place(taken).map(|at| taken | run << at);
        let before = word.try_update(Ordering::Acquire, Ordering::Relaxed, take);
        Some(index * 64 + place(before.ok()?)?)
    })
}

fn page_of(start: VirtAddr, page: usize) -> VirtAddr {
    VirtAddr::new(start.as_u64() + (page * PAGE_SIZE) as u64)
}
