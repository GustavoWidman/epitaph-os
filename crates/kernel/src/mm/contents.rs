//! The bytes of the pages of files, for the kernel to read and write.
//!
//! Programs may store to the same bytes meanwhile, through mappings or with
//! `write`. Who reads them sees the old ones or the new, as on Linux.

use core::ops::Range;

use vfs::Page;

use super::{code, PAGE_SIZE};

/// The bytes of `range` in `page`.
///
/// # Panics
///
/// If the range leaves the page.
#[inline]
pub fn bytes(page: &Page, range: Range<usize>) -> &[u8] {
    assert!(range.start <= range.end && range.end <= PAGE_SIZE);
    // SAFETY: the range lies inside the page, which outlives the result.
    unsafe { core::slice::from_raw_parts(page.as_ptr().add(range.start), range.len()) }
}

/// Has `fill` write the bytes of `range` in `page`, and returns what it does.
///
/// # Panics
///
/// If the range leaves the page.
#[inline]
pub fn fill<R>(page: &Page, range: Range<usize>, fill: impl FnOnce(&mut [u8]) -> R) -> R {
    assert!(range.start <= range.end && range.end <= PAGE_SIZE);
    // SAFETY: the range lies inside the page. The kernel writes to a page of a
    // file under a lock of the file, or before anybody else has the page.
    let filled = fill(unsafe {
        core::slice::from_raw_parts_mut(page.as_ptr().add(range.start), range.len())
    });
    code::written(page, range);
    filled
}
