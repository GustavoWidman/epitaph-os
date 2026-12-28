//! Whether work that must not stop the kernel asks for all its memory in a way
//! that can fail. Tests of other crates have this as a module.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    ptr::NonNull,
};

/// Counts what a thread allocates without [`asked`].
struct Heap;

thread_local! {
    static TAKEN: Cell<usize> = const { Cell::new(0) };
    /// How many more lists come from [`source`].
    static GRANTED: Cell<usize> = const { Cell::new(usize::MAX) };
}

// SAFETY: all of it is the system's.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        TAKEN.set(TAKEN.get() + 1);
        // SAFETY: as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: as the caller's.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static HEAP: Heap = Heap;

fn source(layout: Layout) -> Option<NonNull<u8>> {
    GRANTED.set(GRANTED.get().checked_sub(1)?);
    // SAFETY: the layout has a size.
    NonNull::new(unsafe { System.alloc(layout) })
}

/// Has each request of `work` for memory fail in turn, and returns how many it
/// has. `is_refused` says whether it ended for want of memory.
pub fn each_request_fails<T>(work: impl Fn() -> T, is_refused: impl Fn(&T) -> bool) -> usize {
    // SAFETY: `source` returns what `HEAP` takes back.
    unsafe { asked::set_source(source) };
    for granted in 0.. {
        let before = TAKEN.get();
        GRANTED.set(granted);
        let result = work();
        let left = GRANTED.replace(usize::MAX);
        assert_eq!(TAKEN.get(), before, "a request that cannot fail");
        if !is_refused(&result) {
            assert_eq!(left, 0, "it needs all that it asks for");
            return granted;
        }
    }
    unreachable!()
}
