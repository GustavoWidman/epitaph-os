//! Physical frames: one `PageInfo` per frame and a buddy allocator over
//! every usable frame.

use core::{
    ptr, slice,
    sync::atomic::{AtomicU32, AtomicU8, Ordering},
};

use epitaph_boot::{
    memory_type_is_ram, memory_type_is_usable, EfiMemoryDescriptor,
    UEFI_MEMORY_TYPE_BOOT_SERVICES_CODE, UEFI_MEMORY_TYPE_LOADER_CODE,
};

use super::{InitError, MemoryStats, PhysAddr, PAGE_SIZE};
use crate::sync::IrqSpinLock;

/// Largest block is `2^MAX_ORDER` frames (4 MiB).
pub const MAX_ORDER: usize = 10;

const NO_PFN: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameState {
    /// Not managed by the allocator: a hole, firmware memory, the kernel
    /// image, boot data or a live page table.
    Reserved = 0,
    /// First frame of a block on a free list.
    Free = 1,
    /// First frame of an allocated block.
    Allocated = 2,
    /// Any other frame of a free or allocated block.
    Tail = 3,
}

/// Per-frame metadata, indexed by physical frame number.
///
/// `state`, `order` and the free-list links change only under the allocator
/// lock. `refcount` counts owners of an allocated block and is touched
/// without the lock.
#[repr(C)]
pub struct PageInfo {
    refcount: AtomicU32,
    state: AtomicU8,
    order: AtomicU8,
    next: AtomicU32,
    prev: AtomicU32,
}

impl PageInfo {
    const fn new() -> Self {
        Self {
            refcount: AtomicU32::new(0),
            state: AtomicU8::new(FrameState::Reserved as u8),
            order: AtomicU8::new(0),
            next: AtomicU32::new(NO_PFN),
            prev: AtomicU32::new(NO_PFN),
        }
    }

    pub fn state(&self) -> FrameState {
        match self.state.load(Ordering::Relaxed) {
            1 => FrameState::Free,
            2 => FrameState::Allocated,
            3 => FrameState::Tail,
            _ => FrameState::Reserved,
        }
    }

    /// The block order; meaningful for the first frame of a block.
    pub fn order(&self) -> usize {
        usize::from(self.order.load(Ordering::Relaxed))
    }

    pub fn refcount(&self) -> u32 {
        self.refcount.load(Ordering::Acquire)
    }

    /// Adds an owner to an allocated block.
    pub fn get(&self) {
        let previous = self.refcount.fetch_add(1, Ordering::Relaxed);
        assert!(previous != 0, "reference to a frame nobody owns");
    }

    fn set(&self, state: FrameState, order: usize) {
        self.state.store(state as u8, Ordering::Relaxed);
        self.order.store(order as u8, Ordering::Relaxed);
    }
}

struct FreeLists {
    pages: &'static [PageInfo],
    base_pfn: usize,
    heads: [u32; MAX_ORDER + 1],
    total_pages: usize,
    free_pages: usize,
}

static FRAMES: IrqSpinLock<FreeLists> = IrqSpinLock::new(FreeLists {
    pages: &[],
    base_pfn: 0,
    heads: [NO_PFN; MAX_ORDER + 1],
    total_pages: 0,
    free_pages: 0,
});

/// Read-only after `init`, so `page_info` needs no lock.
static mut PAGES: &[PageInfo] = &[];
static mut BASE_PFN: usize = 0;

pub(super) fn init(
    memory_map: impl Iterator<Item = EfiMemoryDescriptor> + Clone,
) -> Result<(), InitError> {
    let ram = memory_map
        .clone()
        .filter(|descriptor| memory_type_is_ram(descriptor.memory_type));
    let base_pfn = ram
        .clone()
        .map(|descriptor| PhysAddr::new(descriptor.physical_start).pfn())
        .min()
        .ok_or(InitError::BadBootInfo)?;
    let end_pfn = ram
        .map(|descriptor| PhysAddr::new(descriptor.end()).pfn())
        .max()
        .ok_or(InitError::BadBootInfo)?;

    let frame_count = end_pfn - base_pfn;
    let array_pages = (frame_count * size_of::<PageInfo>()).div_ceil(PAGE_SIZE);
    let usable = memory_map.filter(|descriptor| memory_type_is_usable(descriptor.memory_type));
    for descriptor in usable.clone() {
        if matches!(
            descriptor.memory_type,
            UEFI_MEMORY_TYPE_LOADER_CODE | UEFI_MEMORY_TYPE_BOOT_SERVICES_CODE
        ) {
            clear_firmware_code(&descriptor);
        }
    }
    let array_start = usable
        .clone()
        .find(|descriptor| descriptor.page_count as usize >= array_pages)
        .ok_or(InitError::NoMemoryForPageInfo)?
        .physical_start;
    let array_pfns =
        PhysAddr::new(array_start).pfn()..PhysAddr::new(array_start).pfn() + array_pages;

    let array = PhysAddr::new(array_start).to_virt().as_ptr::<PageInfo>();
    for index in 0..frame_count {
        unsafe { ptr::write(array.add(index), PageInfo::new()) };
    }
    let pages: &'static [PageInfo] = unsafe { slice::from_raw_parts(array, frame_count) };

    let mut frames = FRAMES.lock();
    frames.pages = pages;
    frames.base_pfn = base_pfn;
    for descriptor in usable {
        let start = PhysAddr::new(descriptor.physical_start).pfn();
        let end = PhysAddr::new(descriptor.end()).pfn();
        frames.add_range(start.max(array_pfns.end).min(end), end);
        frames.add_range(start, end.min(array_pfns.start));
    }
    unsafe {
        PAGES = pages;
        BASE_PFN = base_pfn;
    }
    Ok(())
}

/// Zeroes frames the firmware or the loader ran code from, before they
/// become free. An emulator such as QEMU keeps its translations of the
/// code a frame last held, and while any remain, every store to the page
/// takes its self-modifying-code path: a kernel stack on such a frame runs
/// tens of times slower. Overwriting the whole page drops them all.
fn clear_firmware_code(descriptor: &EfiMemoryDescriptor) {
    let start = PhysAddr::new(descriptor.physical_start).to_virt();
    let len = descriptor.page_count as usize * PAGE_SIZE;
    // SAFETY: the range is RAM the firmware no longer uses, reached
    // through the direct map, and nothing has been placed in it yet.
    unsafe { ptr::write_bytes(start.as_ptr::<u8>(), 0, len) };
}

/// Allocates `2^order` contiguous frames with a reference count of one.
pub fn alloc_frames(order: usize) -> Option<PhysAddr> {
    let pfn = FRAMES.lock().allocate(order)?;
    Some(PhysAddr::from_pfn(pfn))
}

/// Like `alloc_frames`, with the frames filled with zeroes.
pub fn alloc_zeroed_frames(order: usize) -> Option<PhysAddr> {
    let frames = alloc_frames(order)?;
    unsafe { ptr::write_bytes(frames.to_virt().as_ptr::<u8>(), 0, PAGE_SIZE << order) };
    Some(frames)
}

/// Returns a block from `alloc_frames` regardless of its reference count.
pub fn free_frames(frames: PhysAddr, order: usize) {
    page_info(frames).refcount.store(0, Ordering::Release);
    FRAMES.lock().free(frames.pfn(), order);
}

/// Drops one owner of an allocated block and frees it when none remain.
pub fn put_frames(frames: PhysAddr) {
    let info = page_info(frames);
    let previous = info.refcount.fetch_sub(1, Ordering::AcqRel);
    assert!(previous != 0, "reference count underflow");
    if previous == 1 {
        FRAMES.lock().free(frames.pfn(), info.order());
    }
}

/// Hands a frame the loader reserved, such as a table of the identity map,
/// to the allocator once nothing uses it.
pub fn release_boot_frame(frame: PhysAddr) {
    let info = page_info(frame);
    assert!(
        info.state() == FrameState::Reserved,
        "releasing a managed frame"
    );
    let pfn = frame.pfn();
    FRAMES.lock().add_range(pfn, pfn + 1);
}

pub fn page_info(frame: PhysAddr) -> &'static PageInfo {
    let (pages, base_pfn) = unsafe { (PAGES, BASE_PFN) };
    &pages[frame.pfn() - base_pfn]
}

pub fn stats() -> MemoryStats {
    let frames = FRAMES.lock();
    MemoryStats {
        total_bytes: (frames.total_pages * PAGE_SIZE) as u64,
        free_bytes: (frames.free_pages * PAGE_SIZE) as u64,
    }
}

impl FreeLists {
    fn info(&self, pfn: usize) -> Option<&'static PageInfo> {
        let pages: &'static [PageInfo] = self.pages;
        pages.get(pfn.checked_sub(self.base_pfn)?)
    }

    fn add_range(&mut self, mut start: usize, end: usize) {
        while start < end {
            let order = (0..=MAX_ORDER)
                .rev()
                .find(|&order| start.is_multiple_of(1 << order) && start + (1 << order) <= end)
                .unwrap_or(0);
            self.total_pages += 1 << order;
            self.release(start, order);
            start += 1 << order;
        }
    }

    fn allocate(&mut self, order: usize) -> Option<usize> {
        let mut current = (order..=MAX_ORDER).find(|&order| self.heads[order] != NO_PFN)?;
        let pfn = self.heads[current] as usize;
        self.unlink(pfn, current);
        while current > order {
            current -= 1;
            let half = pfn + (1 << current);
            self.info(half).unwrap().set(FrameState::Free, current);
            self.push(half, current);
        }
        let info = self.info(pfn).unwrap();
        info.set(FrameState::Allocated, order);
        info.refcount.store(1, Ordering::Release);
        self.free_pages -= 1 << order;
        Some(pfn)
    }

    fn free(&mut self, pfn: usize, order: usize) {
        let info = self.info(pfn).expect("freeing a frame outside RAM");
        assert!(
            info.state() == FrameState::Allocated && info.order() == order,
            "freeing a frame that is not an allocated block of this order"
        );
        self.release(pfn, order);
    }

    /// Puts a block on the free lists, merging it with free buddies.
    fn release(&mut self, mut pfn: usize, mut order: usize) {
        self.free_pages += 1 << order;
        while order < MAX_ORDER {
            let buddy = pfn ^ (1 << order);
            match self.info(buddy) {
                Some(buddy_info)
                    if buddy_info.state() == FrameState::Free && buddy_info.order() == order =>
                {
                    self.unlink(buddy, order);
                    buddy_info.set(FrameState::Tail, 0);
                    self.info(pfn).unwrap().set(FrameState::Tail, 0);
                    pfn = pfn.min(buddy);
                    order += 1;
                }
                _ => break,
            }
        }
        self.info(pfn).unwrap().set(FrameState::Free, order);
        self.push(pfn, order);
    }

    fn push(&mut self, pfn: usize, order: usize) {
        let info = self.info(pfn).unwrap();
        let head = self.heads[order];
        info.prev.store(NO_PFN, Ordering::Relaxed);
        info.next.store(head, Ordering::Relaxed);
        if head != NO_PFN {
            self.info(head as usize)
                .unwrap()
                .prev
                .store(pfn as u32, Ordering::Relaxed);
        }
        self.heads[order] = pfn as u32;
    }

    fn unlink(&mut self, pfn: usize, order: usize) {
        let info = self.info(pfn).unwrap();
        let next = info.next.load(Ordering::Relaxed);
        let prev = info.prev.load(Ordering::Relaxed);
        if prev == NO_PFN {
            self.heads[order] = next;
        } else {
            self.info(prev as usize)
                .unwrap()
                .next
                .store(next, Ordering::Relaxed);
        }
        if next != NO_PFN {
            self.info(next as usize)
                .unwrap()
                .prev
                .store(prev, Ordering::Relaxed);
        }
    }
}
