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
    log, percpu,
    sync::IrqSpinLock,
};

/// The size of every task's kernel stack, in pages: 20 KiB. The tests that start
/// the next kernel fail if the thread that does so leaves less than 8 KiB. An
/// interrupt adds the registers it saves and the few frames before it changes to
/// a stack of its own.
pub const TASK_STACK_PAGES: usize = 5;
/// The size of the stacks of the few kernel threads that go deepest, such as
/// the one that finishes the boot.
pub const LARGE_STACK_PAGES: usize = 8;
/// The size of the stack that each CPU serves interrupts on, on which frames
/// also go from one network interface to the next: 64 KiB.
pub const INTERRUPT_STACK_PAGES: usize = 16;
/// Freed task stacks kept mapped for reuse.
const CACHED_STACKS: usize = 4;

const _: () = assert!(TASK_STACK_PAGES < LARGE_STACK_PAGES);
const _: () = assert!(LARGE_STACK_PAGES < INTERRUPT_STACK_PAGES);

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
                unmap(bottom, mapped);
                paging::free_kernel_pages(reserved, pages + 1);
                return Err(err);
            }
        }
        Ok(Self::at(bottom, pages))
    }

    fn at(bottom: VirtAddr, pages: usize) -> Self {
        let stack = Self {
            bottom,
            pages,
            _charge: Charge::new(Kind::Stack, pages),
        };
        room::begin(&stack);
        stack
    }

    /// The address just past the highest byte; the first push lands below.
    pub fn top(&self) -> usize {
        (self.bottom.as_u64() + (self.pages * PAGE_SIZE) as u64) as usize
    }

    /// Whether `address` lies on the stack.
    pub fn holds(&self, address: usize) -> bool {
        (self.bottom.as_u64() as usize..self.top()).contains(&address)
    }

    /// The bytes between `address`, which it holds, and its end.
    pub fn below(&self, address: usize) -> usize {
        address - self.bottom.as_u64() as usize
    }
}

impl Drop for KernelStack {
    fn drop(&mut self) {
        room::end(self);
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

/// Says what the stack of each CPU for interrupts has left so far, if the
/// kernel has debug assertions.
pub fn tell_of_interrupts() {
    if cfg!(debug_assertions) {
        for cpu in percpu::all() {
            let left = room::left(&cpu.interrupt_stack);
            log!(Info, "Epitaph interrupt stack bytes left={left}");
        }
    }
}

/// What `stack` has left so far, if the kernel has debug assertions.
pub fn left_of(stack: &KernelStack) -> Option<usize> {
    cfg!(debug_assertions).then(|| room::left(stack))
}

/// What is left of a stack. The kernel looks at that of a thread once the
/// thread is gone, as Linux does with `DEBUG_STACK_USAGE`: at that of the few
/// threads with a large stack, and at that of a task with debug assertions
/// alone, as there are many.
mod room {
    use core::slice;

    use super::{KernelStack, LARGE_STACK_PAGES, PAGE_SIZE};
    use crate::log;

    /// What a stack holds where its thread never was.
    const UNTOUCHED: u64 = 0x7374_6163_6b20_6f6b;

    /// A task that leaves less is close to the end of its stack: a compiler
    /// that lays the frames of the same code out otherwise may use it up.
    #[cfg(debug_assertions)]
    const SPARE: usize = PAGE_SIZE;

    fn looks_at(stack: &KernelStack) -> bool {
        stack.pages == LARGE_STACK_PAGES || cfg!(debug_assertions)
    }

    pub fn begin(stack: &KernelStack) {
        if looks_at(stack) {
            let words = stack.pages * PAGE_SIZE / 8;
            // SAFETY: the stack is mapped, and no thread has it yet.
            unsafe { slice::from_raw_parts_mut(stack.bottom.as_ptr::<u64>(), words) }
                .fill(UNTOUCHED);
        }
    }

    /// The bytes that nobody has written to, up to the first that somebody
    /// has.
    pub fn left(stack: &KernelStack) -> usize {
        let words = stack.bottom.as_ptr::<u64>();
        // SAFETY: the stack is mapped, and a word that its user writes
        // meanwhile is read before or after.
        let is_untouched = |&at: &usize| unsafe { words.add(at).read_volatile() } == UNTOUCHED;
        let count = stack.pages * PAGE_SIZE / 8;
        8 * (0..count).take_while(is_untouched).count()
    }

    pub fn end(stack: &KernelStack) {
        if !looks_at(stack) {
            return;
        }
        let left = left(stack);
        if stack.pages == LARGE_STACK_PAGES {
            log!(Info, "Epitaph large stack bytes left={left}");
            return;
        }
        #[cfg(debug_assertions)]
        if left < SPARE {
            log!(Debug, "Epitaph task stack bytes left={left}");
        }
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
