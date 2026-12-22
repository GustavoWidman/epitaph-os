//! Pages for a file that lie next to each other in memory, so that a request
//! to the disk for many of them takes few pieces.

use core::ptr::NonNull;

use abi::Errno;
use vfs::Page;

use super::{
    frame::{self, Purpose},
    PhysAddr, PAGE_SIZE,
};

/// A row is `2^ORDER` pages, 64 KiB.
const ORDER: usize = 4;
const PAGES: u64 = 1 << ORDER;

/// Where the pages that a file gets one after the other come from.
#[derive(Default)]
pub struct Row {
    /// The next page of a row taken for the file, and how many are left.
    rest: Option<(PhysAddr, u64)>,
}

impl Row {
    /// A page for `index` of a file that gets those up to `end` next, which
    /// holds whatever its memory last held.
    pub fn page(&mut self, index: u64, end: u64) -> Result<Page, Errno> {
        if self.rest.is_none() && index.is_multiple_of(PAGES) && end - index >= PAGES {
            failing::may_fail!(return Page::uninit());
            self.rest = frame::alloc_row(ORDER, Purpose::Contents).map(|first| (first, PAGES));
        }
        let Some((frame, left)) = self.rest else {
            return Page::uninit();
        };
        let next = PhysAddr::new(frame.as_u64() + PAGE_SIZE as u64);
        self.rest = (left > 1).then_some((next, left - 1));
        // SAFETY: each frame of a row is a block of its own with one
        // reference, and this one is given away only here.
        Ok(unsafe { page_of(frame) })
    }
}

impl Drop for Row {
    fn drop(&mut self) {
        let Some((first, left)) = self.rest else {
            return;
        };
        for page in 0..left {
            frame::put_frames(PhysAddr::from_pfn(first.pfn() + page as usize));
        }
    }
}

/// A page of zeroes from the memory kept for the kernel, for what has to go
/// on when there is none left for the contents of files.
pub fn kept_page() -> Result<Page, Errno> {
    let frame = frame::alloc_zeroed_frame(Purpose::Kernel).ok_or(Errno::ENOMEM)?;
    // SAFETY: the frame was allocated for this page.
    Ok(unsafe { page_of(frame) })
}

/// The page that owns `frame`.
///
/// # Safety
///
/// `frame` is a block of its own with one reference, as the heap hands out
/// for a page, and the caller gives that reference away.
unsafe fn page_of(frame: PhysAddr) -> Page {
    let bytes = NonNull::new(frame.to_virt().as_ptr()).expect("a frame is in the direct map");
    // SAFETY: the caller's promise.
    unsafe { Page::from_raw(bytes) }
}
