//! Large buffers of the kernel made of single frames, which are mapped next
//! to each other. The heap makes one when memory is in pieces too small for
//! a block of the size, so an allocation fails only for want of frames.
//!
//! Each buffer gets a slot of addresses that is twice the largest block, and
//! no more of it than the buffer is mapped, so a write past the end faults.
//! A device reaches such a buffer page by page: [`super::physical_runs`].

use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    frame::{self, MAX_ORDER},
    paging::{self, kernel_root, PageFlags},
    tlb::{Batch, Scope},
    PhysAddr, VirtAddr, PAGE_SIZE, SCATTERED_END, SCATTERED_START,
};

const SLOT: u64 = 2 * (PAGE_SIZE << MAX_ORDER) as u64;
const SLOTS: usize = ((SCATTERED_END - SCATTERED_START) / SLOT) as usize;

/// The most pages a buffer has.
pub(super) const MAX_PAGES: usize = SLOT as usize / PAGE_SIZE - 1;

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

/// A buffer of `pages` pages, at most [`MAX_PAGES`]. Reclaims for a frame,
/// so the caller must not hold the heap.
pub(super) fn alloc(pages: usize) -> Option<VirtAddr> {
    if kernel_root().as_u64() == 0 {
        return None;
    }
    let start = VirtAddr::new(SCATTERED_START + take_slot()? as u64 * SLOT);
    for mapped in 0..pages {
        let page = page_of(start, mapped);
        let frame = frame::alloc_frames(0).filter(|&frame| {
            paging::map(kernel_root(), page, frame, PageFlags::WRITE)
                .inspect_err(|_| frame::free_frames(frame, 0))
                .is_ok()
        });
        if frame.is_none() {
            free(start, mapped);
            return None;
        }
    }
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
        batch.flush();
        for &frame in &frames[..count] {
            frame::put_frames(frame);
        }
    }
    let slot = ((start.as_u64() - SCATTERED_START) / SLOT) as usize;
    TAKEN[slot / 64].fetch_and(!(1 << (slot % 64)), Ordering::Release);
}

/// The lowest free slot, so that the tables of the first ones serve again.
fn take_slot() -> Option<usize> {
    TAKEN.iter().enumerate().find_map(|(index, word)| {
        let take = |taken: u64| (taken != u64::MAX).then(|| taken | (taken + 1));
        let before = word.fetch_update(Ordering::Acquire, Ordering::Relaxed, take);
        Some(index * 64 + before.ok()?.trailing_ones() as usize)
    })
}

fn page_of(start: VirtAddr, page: usize) -> VirtAddr {
    VirtAddr::new(start.as_u64() + (page * PAGE_SIZE) as u64)
}
