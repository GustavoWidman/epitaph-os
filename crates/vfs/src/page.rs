use alloc::alloc::{alloc_zeroed, dealloc};
use alloc::sync::Arc;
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
/// In the kernel the heap hands out direct-map addresses, so [`Page::as_ptr`]
/// is a physical page the kernel can map into user space. A mapping holds an
/// `Arc<Page>`, which keeps the page alive after a truncate drops it from its
/// file.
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
    pub fn new() -> Result<Arc<Page>> {
        // SAFETY: the layout has a non-zero size.
        let ptr = NonNull::new(unsafe { alloc_zeroed(LAYOUT) }).ok_or(Errno::ENOMEM)?;
        Ok(Arc::new(Page { ptr }))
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

    /// Zeroes from `offset` to the end of the page.
    pub(crate) fn zero_from(&self, offset: usize) {
        assert!(offset <= PAGE_SIZE);
        // SAFETY: the range is inside the allocation.
        unsafe { core::ptr::write_bytes(self.as_ptr().add(offset), 0, PAGE_SIZE - offset) }
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from `alloc_zeroed` with the same layout.
        unsafe { dealloc(self.ptr.as_ptr(), LAYOUT) }
    }
}
