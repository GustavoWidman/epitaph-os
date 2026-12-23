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

use alloc::vec::Vec;
use core::alloc::Layout;

use abi::Errno;

use super::{
    frame::{self, Purpose},
    heap, PAGE_SIZE,
};

/// An empty list with room for `count` values. It does not grow for as many.
pub fn room<T>(count: usize) -> Result<Vec<T>, Errno> {
    let layout = Layout::array::<T>(count).map_err(|_| Errno::ENOMEM)?;
    if layout.size() <= PAGE_SIZE {
        let mut list = Vec::new();
        list.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)?;
        return Ok(list);
    }
    let start = heap::alloc_pages(layout, Purpose::Program).ok_or(Errno::ENOMEM)?;
    // SAFETY: the memory is the heap's, for this layout, and nobody else has
    // it. None of the values is there yet.
    Ok(unsafe { Vec::from_raw_parts(start.cast().as_ptr(), 0, count) })
}

/// Whether there is room for `bytes` bytes. Up to a page there is, as in
/// [`room`]. For who allocates that much in pieces of less than a page, up to
/// [`PROMISED`] bytes stay at hand until it waits. More may be gone by then.
pub fn has_room(bytes: usize) -> bool {
    bytes <= PAGE_SIZE || frame::set_aside(bytes.div_ceil(PAGE_SIZE), Purpose::Program)
}

/// 128 KiB.
pub const PROMISED: usize = frame::PROMISED * PAGE_SIZE;

/// Makes room for `more` values behind those of `list`, for which it moves
/// them to twice the room if there is none.
pub fn grow<T>(list: &mut Vec<T>, more: usize) -> Result<(), Errno> {
    let count = list.len().checked_add(more).ok_or(Errno::ENOMEM)?;
    if count > list.capacity() {
        let mut longer = room(count.max(2 * list.capacity()))?;
        longer.append(list);
        *list = longer;
    }
    Ok(())
}

/// `count` times `value`.
pub fn filled<T: Clone>(value: T, count: usize) -> Result<Vec<T>, Errno> {
    let mut list = room(count)?;
    list.resize(count, value);
    Ok(list)
}

/// The `count` values that `values` gives, or fewer if it ends before.
pub fn list<T>(count: usize, values: impl IntoIterator<Item = T>) -> Result<Vec<T>, Errno> {
    let mut list = room(count)?;
    list.extend(values.into_iter().take(count));
    Ok(list)
}
