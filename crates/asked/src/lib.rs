//! Lists in one piece at a length that programs decide. What makes one fails
//! with `ENOMEM` where there is no room, before anything has changed.
//!
//! Their memory comes from a [`Source`], which is the kernel's to choose: what
//! it allocates for itself may take the last pages of the machine, and these may
//! not. The source looks for room and takes it in one step. A caller that asked
//! first and allocated later could find others there in between.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::{boxed::Box, vec::Vec};
use core::{
    alloc::Layout,
    ptr::{self, NonNull},
};

use abi::Errno;

/// Memory for a layout that has a size, or `None` if a program may not have that
/// much.
pub type Source = fn(Layout) -> Option<NonNull<u8>>;

static SOURCE: spin::Once<Source> = spin::Once::new();

/// Sets where the memory comes from, once. Without that it is the global
/// allocator.
///
/// # Safety
///
/// What `source` returns is new memory for the layout it was given, which the
/// global allocator takes back with that layout.
pub unsafe fn set_source(source: Source) {
    SOURCE.call_once(|| source);
}

/// Memory for `layout`, or null if there is none that a program may have.
///
/// # Safety
///
/// As for [`alloc::alloc::alloc`], which it replaces.
pub unsafe fn alloc(layout: Layout) -> *mut u8 {
    match SOURCE.get() {
        Some(source) => source(layout).map_or(ptr::null_mut(), NonNull::as_ptr),
        // SAFETY: the caller's promise.
        None => unsafe { alloc::alloc::alloc(layout) },
    }
}

/// An empty list with room for `count` values. It does not grow for as many.
pub fn room<T>(count: usize) -> Result<Vec<T>, Errno> {
    let layout = Layout::array::<T>(count).map_err(|_| Errno::ENOMEM)?;
    if layout.size() == 0 {
        return Ok(Vec::new());
    }
    // SAFETY: the size is not zero.
    let start = NonNull::new(unsafe { alloc(layout) }).ok_or(Errno::ENOMEM)?;
    // SAFETY: the memory is new, for this layout, and the global allocator
    // takes it back. None of the values is there yet.
    Ok(unsafe { Vec::from_raw_parts(start.cast().as_ptr(), 0, count) })
}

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

/// Adds `value` at the end of `list`.
pub fn push<T>(list: &mut Vec<T>, value: T) -> Result<(), Errno> {
    if list.len() == list.capacity() {
        grow(list, if list.is_empty() { 4 } else { 1 })?;
    }
    list.push(value);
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

/// `list` for good. One with more room than values moves to a place without.
pub fn boxed<T>(mut list: Vec<T>) -> Result<Box<[T]>, Errno> {
    if list.len() < list.capacity() {
        let mut exact = room(list.len())?;
        exact.append(&mut list);
        list = exact;
    }
    Ok(list.into_boxed_slice())
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use std::thread_local;

    use super::*;

    thread_local! {
        static LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
    }

    /// Gives as many bytes as the thread has left.
    fn source(layout: Layout) -> Option<NonNull<u8>> {
        let left = LEFT.get().checked_sub(layout.size())?;
        LEFT.set(left);
        // SAFETY: the layout has a size.
        NonNull::new(unsafe { alloc::alloc::alloc(layout) })
    }

    fn with_left<T>(bytes: usize, work: impl FnOnce() -> T) -> (T, usize) {
        // SAFETY: the memory is the global allocator's.
        unsafe { set_source(source) };
        LEFT.set(bytes);
        let done = work();
        (done, bytes - LEFT.get())
    }

    #[test]
    fn every_list_comes_from_the_source() {
        assert_eq!(with_left(7, || room::<u8>(8).err()).0, Some(Errno::ENOMEM));
        assert_eq!(
            with_left(0, || room::<u8>(0).map(|list| list.len())).0,
            Ok(0)
        );
        assert_eq!(
            with_left(8, || filled(7u8, 8).unwrap()),
            (Vec::from([7; 8]), 8)
        );
        let (all, taken) = with_left(1 << 20, || list(5000, 0u64..).unwrap());
        assert!(all.iter().copied().eq(0..5000));
        assert_eq!((all.capacity(), taken), (5000, 40000));
    }

    #[test]
    fn nothing_is_too_long_to_refuse() {
        assert_eq!(room::<u64>(usize::MAX).err(), Some(Errno::ENOMEM));
        assert_eq!(room::<()>(usize::MAX).map(|list| list.len()), Ok(0));
        assert_eq!(grow(&mut Vec::from([1u8]), usize::MAX), Err(Errno::ENOMEM));
    }

    #[test]
    fn a_list_that_cannot_grow_stays() {
        let mut all = Vec::new();
        // Room for 4, for 8 and for 16, and not for 32.
        let (refused, taken) = with_left(400, || {
            (0u64..).find_map(|value| push(&mut all, value).err())
        });
        assert_eq!((refused, taken), (Some(Errno::ENOMEM), 224));
        assert!(all.iter().copied().eq(0..16));
        with_left(usize::MAX, || push(&mut all, 16)).0.unwrap();
        assert!(all.iter().copied().eq(0..17));
    }

    #[test]
    fn a_list_for_good_has_no_more_room() {
        let mut long = room(3000).unwrap();
        long.extend(0u64..2000);
        let (kept, taken) = with_left(1 << 20, || boxed(long).unwrap());
        assert!(kept.iter().copied().eq(0..2000));
        assert_eq!(taken, 16000);
        // One that fits is where it was.
        let (_, taken) = with_left(1 << 20, || boxed(kept.into_vec()).unwrap());
        assert_eq!(taken, 0);
    }
}
