//! Memory at a size that a program chooses: what it hands to a call, such as a
//! message, the value of an attribute or a list of vectors, and what the
//! kernel makes from that or fills for it.
//!
//! Most of what the kernel allocates cannot fail, as it is small and the last
//! of the pages that a machine short of memory has left are there for it
//! alone. One call with a size of the program's choice could take those. So
//! whatever has more than a page at such a size comes from here: it leaves as
//! much as the memory of a program does ([`Purpose::Program`]), with which
//! others can still start programs, and fails with `ENOMEM` instead. Up to a
//! page it is as any allocation.
//!
//! A caller asks for all that it needs before it takes, wakes or changes
//! anything, so that a program that gets `ENOMEM` finds everything as it was.
//! A call that can start again, because it holds nothing and has done nothing
//! yet, may first wait with [`wait_for_room`](crate::cgroup::memory::wait_for_room).

use core::{alloc::Layout, ptr::NonNull};

pub use ::asked::{filled, grow, list, room};

use super::{
    frame::{self, Purpose},
    heap, PAGE_SIZE,
};

/// Has [`asked`](::asked) take its memory here, now that there is a heap.
pub(super) fn init() {
    let source = |layout: Layout| match layout.size() <= PAGE_SIZE {
        // SAFETY: the layout has a size.
        true => NonNull::new(unsafe { alloc::alloc::alloc(layout) }),
        false => heap::alloc_pages(layout, Purpose::Program),
    };
    // SAFETY: the memory is new, and the heap's for the layout.
    unsafe { ::asked::set_source(source) }
}

/// Whether there is room for `bytes` bytes, for who allocates that much in
/// pieces of up to a page. As much as a page there is. Up to [`PROMISED`] bytes
/// stay at hand until the caller waits, and more may be gone by then. Anything
/// longer in one piece comes from [`room`], which takes what it finds.
pub fn has_room(bytes: usize) -> bool {
    bytes <= PAGE_SIZE || frame::set_aside(bytes.div_ceil(PAGE_SIZE), Purpose::Program)
}

/// 128 KiB.
pub const PROMISED: usize = frame::PROMISED * PAGE_SIZE;
