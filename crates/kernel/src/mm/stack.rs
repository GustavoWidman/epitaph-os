//! Kernel stacks in the kernel dynamic region, with an unmapped guard page
//! on each side so an overflow faults instead of corrupting a neighbour.
//!
//! A freed stack of the common size stays mapped in a small cache for the
//! next task, so starting and ending threads costs no page-table change and
//! no TLB shootdown. Past the cache, a stack is unmapped, flushed from
//! every CPU, and its frames and addresses go back for reuse.

use alloc::vec::Vec;

use super::{
    frame::{self, Purpose},
    paging::{self, kernel_root, MapError, PageFlags},
    tally::{self, Use},
    tlb::{Batch, Scope},
    VirtAddr, PAGE_SIZE,
};
use crate::{
    cgroup::memory::{Charge, Kind},
    sync::IrqSpinLock,
};

/// The size of every task's kernel stack, in pages: 20 KiB. The deepest that
/// the tests bring one is 15 KiB, where `io_uring` starts requests on ext4;
/// nearly all stay below 10 KiB. An interrupt adds the registers it saves and
/// no more.
pub const TASK_STACK_PAGES: usize = 5;
/// The size of the stacks of which there are few: the one each CPU serves
/// interrupts on, and that of the thread that finishes the boot.
pub const LARGE_STACK_PAGES: usize = 8;
/// Freed task stacks kept mapped for reuse.
const CACHED_STACKS: usize = 4;

const _: () = assert!(TASK_STACK_PAGES < LARGE_STACK_PAGES);

static CACHE: IrqSpinLock<Vec<VirtAddr>> = IrqSpinLock::new(Vec::new());

pub struct KernelStack {
    bottom: VirtAddr,
    pages: usize,
    /// A stack in the cache is nobody's.
    _charge: Charge,
}

impl KernelStack {
    pub fn new(pages: usize, purpose: Purpose) -> Result<Self, MapError> {
        if pages == TASK_STACK_PAGES {
            if let Some(bottom) = CACHE.lock().pop() {
                return Ok(Self::at(bottom, pages));
            }
        }
        // `reserve_kernel_pages` leaves the guard above; the first reserved
        // page stays unmapped as the guard below.
        let reserved = paging::reserve_kernel_pages(pages + 1)?;
        let bottom = VirtAddr::new(reserved.as_u64() + PAGE_SIZE as u64);
        for mapped in 0..pages {
            let page = VirtAddr::new(bottom.as_u64() + (mapped * PAGE_SIZE) as u64);
            let result = frame::alloc_frame(purpose)
                .ok_or(MapError::OutOfMemory)
                .and_then(|frame| {
                    paging::map(kernel_root(), page, frame, PageFlags::WRITE)
                        .inspect_err(|_| frame::free_frames(frame, 0))
                });
            tally::add(Use::Stacks, i64::from(result.is_ok()));
            if let Err(err) = result {
                // The addresses are not reused: they were never all mapped.
                unmap(bottom, mapped);
                return Err(err);
            }
        }
        Ok(Self::at(bottom, pages))
    }

    fn at(bottom: VirtAddr, pages: usize) -> Self {
        Self {
            bottom,
            pages,
            _charge: Charge::new(Kind::Stack, pages),
        }
    }

    /// The address just past the highest byte; the first push lands below.
    pub fn top(&self) -> usize {
        (self.bottom.as_u64() + (self.pages * PAGE_SIZE) as u64) as usize
    }

    /// Whether `address` lies on the stack.
    pub fn holds(&self, address: usize) -> bool {
        (self.bottom.as_u64() as usize..self.top()).contains(&address)
    }
}

impl Drop for KernelStack {
    fn drop(&mut self) {
        if self.pages == TASK_STACK_PAGES {
            let mut cache = CACHE.lock();
            if cache.len() < CACHED_STACKS {
                cache.push(self.bottom);
                return;
            }
        }
        unmap(self.bottom, self.pages);
        let reserved = VirtAddr::new(self.bottom.as_u64() - PAGE_SIZE as u64);
        paging::free_kernel_pages(reserved, self.pages + 1);
    }
}

/// Unmaps `pages` pages from `bottom`, flushes them from every CPU and
/// frees their frames.
fn unmap(bottom: VirtAddr, pages: usize) {
    let mut batch = Batch::new(Scope::Kernel);
    tally::add(Use::Stacks, -(pages as i64));
    for page in 0..pages {
        let virt = VirtAddr::new(bottom.as_u64() + (page * PAGE_SIZE) as u64);
        let frame = paging::unmap(kernel_root(), virt).expect("kernel stack page went missing");
        batch.page(virt);
        batch.release(frame);
    }
}
