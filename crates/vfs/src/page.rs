use alloc::alloc::{alloc, alloc_zeroed, dealloc};
use core::alloc::Layout;
use core::ptr::NonNull;

use crate::{Errno, Result};

pub const PAGE_SIZE: usize = 4096;

const LAYOUT: Layout = match Layout::from_size_align(PAGE_SIZE, PAGE_SIZE) {
    Ok(layout) => layout,
    Err(_) => panic!("page layout"),
};

/// One page of file data: `PAGE_SIZE` bytes, `PAGE_SIZE`-aligned, from the
/// global allocator.
///
/// In the kernel the heap hands out a whole frame for it, at its direct-map
/// address, so [`Page::as_ptr`] names a frame the kernel can map into user
/// space. The page is the file's reference to that frame: a mapping counts a
/// reference of its own in the frame's `PageInfo`, and the heap frees the
/// frame only when the last one goes, so a page a truncate drops lives on
/// in the mappings that still hold it.
pub struct Page {
    ptr: NonNull<u8>,
}

// SAFETY: the page owns its allocation. Its bytes are only reached through raw
// copies, which the file serializes under its own lock, or through user
// mappings, which Rust's aliasing rules do not cover.
unsafe impl Send for Page {}
// SAFETY: as above.
unsafe impl Sync for Page {}

impl Page {
    pub fn new() -> Result<Page> {
        // SAFETY: the layout has a non-zero size.
        let ptr = NonNull::new(unsafe { alloc_zeroed(LAYOUT) }).ok_or(Errno::ENOMEM)?;
        Ok(Page { ptr })
    }

    /// A page whose bytes are whatever its memory last held, for a caller
    /// that fills every byte before anyone reads them, such as a page a
    /// disk reads into.
    pub fn uninit() -> Result<Page> {
        // SAFETY: the layout has a non-zero size.
        let ptr = NonNull::new(unsafe { alloc(LAYOUT) }).ok_or(Errno::ENOMEM)?;
        Ok(Page { ptr })
    }

    /// A page with `data` at `offset` and zeroes around it.
    ///
    /// # Panics
    ///
    /// If the range leaves the page.
    pub(crate) fn holding(offset: usize, data: &[u8]) -> Result<Page> {
        let page = match data.len() {
            PAGE_SIZE => Page::uninit()?,
            _ => Page::new()?,
        };
        page.write(offset, data);
        Ok(page)
    }

    /// The page at `ptr`, with the bytes it holds.
    ///
    /// # Safety
    ///
    /// The global allocator can free `ptr` with the layout of a page, and
    /// nobody else does.
    pub unsafe fn from_raw(ptr: NonNull<u8>) -> Page {
        Page { ptr }
    }

    /// The address of the first byte.
    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    /// # Panics
    ///
    /// If the range leaves the page.
    pub(crate) fn read(&self, offset: usize, out: &mut [u8]) {
        assert!(offset + out.len() <= PAGE_SIZE);
        // SAFETY: the range is inside the allocation and `out` is a separate buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(self.as_ptr().add(offset), out.as_mut_ptr(), out.len())
        }
    }

    /// # Panics
    ///
    /// If the range leaves the page.
    pub(crate) fn write(&self, offset: usize, data: &[u8]) {
        assert!(offset + data.len() <= PAGE_SIZE);
        // SAFETY: the range is inside the allocation and `data` is a separate buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), self.as_ptr().add(offset), data.len())
        }
    }

    /// Whether every byte is zero.
    pub(crate) fn is_zero(&self) -> bool {
        // SAFETY: the words are inside the allocation, which is aligned for
        // them.
        (0..PAGE_SIZE / 8)
            .all(|word| unsafe { self.as_ptr().cast::<u64>().add(word).read_volatile() } == 0)
    }

    /// Zeroes from `offset` to the end of the page.
    pub(crate) fn zero_from(&self, offset: usize) {
        assert!(offset <= PAGE_SIZE);
        // SAFETY: the range is inside the allocation.
        unsafe { core::ptr::write_bytes(self.as_ptr().add(offset), 0, PAGE_SIZE - offset) }
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from the global allocator with the same layout,
        // or from a caller of `from_raw` that vouched for it.
        unsafe { dealloc(self.ptr.as_ptr(), LAYOUT) }
    }
}
