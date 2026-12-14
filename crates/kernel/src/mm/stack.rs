//! Kernel stacks in the kernel dynamic region, with an unmapped guard page
//! on each side so an overflow faults instead of corrupting a neighbour.

use super::{
    frame,
    paging::{self, kernel_root, MapError, PageFlags},
    VirtAddr, PAGE_SIZE,
};

pub struct KernelStack {
    bottom: VirtAddr,
    pages: usize,
}

impl KernelStack {
    pub fn new(pages: usize) -> Result<Self, MapError> {
        // `reserve_kernel_pages` leaves the guard above; the first reserved
        // page stays unmapped as the guard below.
        let reserved = paging::reserve_kernel_pages(pages + 1)?;
        // Drop unmaps the pages mapped so far if a later page fails.
        let mut stack = Self {
            bottom: VirtAddr::new(reserved.as_u64() + PAGE_SIZE as u64),
            pages: 0,
        };
        while stack.pages < pages {
            let frame = frame::alloc_frames(0).ok_or(MapError::OutOfMemory)?;
            let page = VirtAddr::new(stack.bottom.as_u64() + (stack.pages * PAGE_SIZE) as u64);
            if let Err(err) = paging::map(kernel_root(), page, frame, PageFlags::WRITE) {
                frame::free_frames(frame, 0);
                return Err(err);
            }
            stack.pages += 1;
        }
        Ok(stack)
    }

    /// The address just past the highest byte; the first push lands below.
    pub fn top(&self) -> usize {
        (self.bottom.as_u64() + (self.pages * PAGE_SIZE) as u64) as usize
    }
}

impl Drop for KernelStack {
    fn drop(&mut self) {
        for page in 0..self.pages {
            let virt = VirtAddr::new(self.bottom.as_u64() + (page * PAGE_SIZE) as u64);
            let frame = paging::unmap(kernel_root(), virt).expect("kernel stack page went missing");
            frame::free_frames(frame, 0);
        }
    }
}
