//! What the heap checks of small objects in a kernel built with the
//! `check-heap` feature, for `cargo xtask test --check-heap`: that nobody
//! frees an object twice or in the layout of a larger one, and that nobody
//! writes to one that is free.
//!
//! A free object is filled with a word that hardly anything else holds. One
//! that waits in its slab has the link to the next free one in the first
//! word, which the heap looks at as it takes the object out.

use core::{ptr, slice};

const FREE: u64 = 0xdbdb_dbdb_dbdb_dbdb;
/// What an object holds when its owner gets it, so that one who frees it
/// without having written to it does not seem to do so twice.
const NEW: u8 = 0xcd;

/// Checks and fills `object` of `size` bytes, `offset` bytes into its slab,
/// which its owner gives back.
///
/// # Safety
///
/// The object is in memory of the heap, and the caller's.
pub(super) unsafe fn free(object: *mut u8, size: usize, offset: usize) {
    if !offset.is_multiple_of(size) {
        panic!("heap: {object:p} is freed as {size} bytes, {offset} bytes into its slab");
    }
    // SAFETY: the caller's promise.
    let words = unsafe { slice::from_raw_parts_mut(object.cast::<u64>(), size / 8) };
    if words[1..].iter().all(|&word| word == FREE) {
        panic!("heap: {object:p} of {size} bytes is freed twice");
    }
    words.fill(FREE);
}

/// Checks `object` of `size` bytes, which was free, and fills it for its new
/// owner.
///
/// # Safety
///
/// As for [`free`].
pub(super) unsafe fn take(object: *mut u8, size: usize) {
    // SAFETY: the caller's promise.
    let words = unsafe { slice::from_raw_parts(object.cast::<u64>(), size / 8) };
    if let Some(at) = words.iter().position(|&word| word != FREE) {
        let shown = &words[at..words.len().min(at + 8)];
        panic!(
            "heap: {object:p} of {size} bytes was written to while it was free, at {}: {shown:x?}",
            at * 8
        );
    }
    // SAFETY: as above.
    unsafe { ptr::write_bytes(object, NEW, size) };
}

/// Fills an object that is new in its slab, but for its link.
///
/// # Safety
///
/// As for [`free`].
pub(super) unsafe fn fill(object: *mut u8, size: usize) {
    // SAFETY: the caller's promise.
    let words = unsafe { slice::from_raw_parts_mut(object.cast::<u64>(), size / 8) };
    words[1..].fill(FREE);
}

/// Checks the link of `object` to the free one `next` bytes into the slab of
/// `len` bytes, if there is one, and fills it as the object leaves the slab.
///
/// # Safety
///
/// As for [`free`].
pub(super) unsafe fn leave_slab(object: *mut u8, next: Option<usize>, size: usize, len: usize) {
    if next.is_some_and(|next| next >= len || !next.is_multiple_of(size)) {
        panic!("heap: the start of {object:p} of {size} bytes was written to while it was free");
    }
    // SAFETY: the caller's promise.
    unsafe { object.cast::<u64>().write(FREE) };
}
