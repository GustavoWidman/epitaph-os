//! Free lists for the short-lived vectors of a translation. Each list
//! takes fresh pages only on demand. Large buffers go back to the kernel,
//! but not the ones that a translation needs: an unmapping has to reach
//! every CPU that runs a thread of the program.
use crate::{
    lock::Lock,
    system::{self, number, PAGE, READ, WRITE},
};
use abi::Sysno;
use core::alloc::{GlobalAlloc, Layout};

struct Heap;
#[global_allocator]
static HEAP: Heap = Heap;

/// The largest block that a list keeps.
const LARGEST: usize = 64 << 10;
const CLASSES: usize = LARGEST.trailing_zeros() as usize + 1;
struct Free {
    heads: [usize; CLASSES],
    page: usize,
    end: usize,
}
static FREE: Lock<Free> = Lock::new(Free {
    heads: [0; CLASSES],
    page: 0,
    end: 0,
});

fn size(layout: Layout) -> usize {
    layout
        .size()
        .max(layout.align())
        .max(size_of::<usize>())
        .next_power_of_two()
}

/// Whether a list serves it. Blocks are aligned to their size or a page.
fn listed(layout: Layout) -> bool {
    size(layout) <= LARGEST && layout.align() <= PAGE
}

// SAFETY: pages are disjoint, and the lock transfers ownership of one
// aligned block at a time between the lists and callers.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let size = size(layout);
        if !listed(layout) {
            let extra = if layout.align() > PAGE {
                layout.align()
            } else {
                0
            };
            let Some(len) = size.checked_add(extra) else {
                return core::ptr::null_mut();
            };
            let Ok(base) = system::map(len, READ | WRITE) else {
                return core::ptr::null_mut();
            };
            let start = base.next_multiple_of(layout.align());
            unmap(base, start - base);
            unmap(start + size, len - size - (start - base));
            return start as *mut u8;
        }
        let mut lists = FREE.lock();
        let class = size.trailing_zeros() as usize;
        if lists.heads[class] == 0 {
            // Reserve pages in batches. Touch only those being assigned to
            // this size class, even for a process that exits immediately.
            let span = size.max(PAGE);
            if lists.end - lists.page < span {
                let mut len = 64 * PAGE;
                let Some(base) = system::map(len, READ | WRITE).ok().or_else(|| {
                    len = span;
                    system::map(len, READ | WRITE).ok()
                }) else {
                    return core::ptr::null_mut();
                };
                lists.page = base;
                lists.end = base + len;
            }
            let page = lists.page;
            lists.page += span;
            let head = &mut lists.heads[class];
            for block in (page..page + span).step_by(size) {
                // SAFETY: each free block fits a link and is owned by this list.
                unsafe {
                    (block as *mut usize).write(*head);
                }
                *head = block;
            }
        }
        let head = &mut lists.heads[class];
        let result = *head;
        // SAFETY: a nonempty list starts with a block containing its successor.
        *head = unsafe { (result as *const usize).read() };
        result as *mut u8
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        let size = size(layout);
        if !listed(layout) {
            unmap(p as usize, size);
        } else {
            let mut lists = FREE.lock();
            let head = &mut lists.heads[size.trailing_zeros() as usize];
            // SAFETY: the caller has given up all uses of this block.
            unsafe {
                p.cast::<usize>().write(*head);
            }
            *head = p as usize;
        }
    }
}
fn unmap(address: usize, len: usize) {
    if len != 0 {
        // SAFETY: only unused whole pages of a heap allocation are returned.
        unsafe {
            let _ = epitaph::call(
                number(Sysno::munmap),
                [address as u64, len as u64, 0, 0, 0, 0],
            );
        }
    }
}
