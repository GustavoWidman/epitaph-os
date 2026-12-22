//! Code in memory.
//!
//! The instruction caches of some CPUs keep what a page held before, until
//! they are told that it has changed. Programs do that for the code that they
//! write through mappings of their own. For what the kernel puts in a page
//! the kernel does it: for the whole page when it first maps it for a program
//! to run, and for what it writes to the page after that.

use core::{
    ops::Range,
    slice,
    sync::atomic::{fence, AtomicU16, Ordering},
};

use vfs::Page;

use super::{
    frame::{self, FrameState},
    PhysAddr, PAGE_SIZE,
};
use crate::arch::{CurrentArch, Paging};

// What `PageInfo` has of a page. A new one is not known to be in step with the
// instruction caches.
const UNKNOWN: u16 = 0;
/// It is about to be, so that writes have to keep it so.
const AWAITED: u16 = 1;
const IN_STEP: u16 = 2;

/// The kernel has written `bytes`, which programs may have mapped to run.
pub(super) fn sync(bytes: &[u8]) {
    CurrentArch::sync_code(bytes);
    #[cfg(feature = "ktest")]
    seen::look(bytes);
}

/// What was in memory at the last calls of [`sync`], for a test to see that
/// one came after a write.
#[cfg(feature = "ktest")]
pub mod seen {
    use core::sync::atomic::{AtomicU64, Ordering};

    /// The first bytes to look for, or 0.
    pub static WANTED: AtomicU64 = AtomicU64::new(0);
    /// How often [`super::sync`] had bytes that start with them.
    pub static TIMES: AtomicU64 = AtomicU64::new(0);

    pub(super) fn look(bytes: &[u8]) {
        let first = bytes.first_chunk().map(|&first| u64::from_le_bytes(first));
        let wanted = WANTED.load(Ordering::Relaxed);
        if wanted != 0 && first == Some(wanted) {
            TIMES.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The page in `frame` is about to be mapped for programs to run.
#[inline]
pub(super) fn will_run(frame: PhysAddr) {
    if CurrentArch::code_follows_writes() {
        return;
    }
    let info = frame::page_info(frame);
    // Only these are asked again whether they are in step when they are freed.
    let is_page = matches!(info.state(), FrameState::Allocated | FrameState::Kept);
    let state = (is_page && info.order() == 0).then(|| info.code());
    if state.is_none_or(|state| state.load(Ordering::Acquire) != IN_STEP) {
        put_in_step(frame, state);
    }
}

#[cold]
fn put_in_step(frame: PhysAddr, state: Option<&AtomicU16>) {
    if let Some(state) = state {
        state.store(AWAITED, Ordering::Relaxed);
    }
    // A write that finds the old state comes before the fence, and so before
    // the caches look at the page.
    fence(Ordering::SeqCst);
    let page = frame.to_virt().as_ptr::<u8>();
    // SAFETY: the frame is RAM that the caller has a reference to. Nobody looks
    // at the bytes.
    CurrentArch::sync_code(unsafe { slice::from_raw_parts(page, PAGE_SIZE) });
    if let Some(state) = state {
        state.store(IN_STEP, Ordering::Release);
    }
}

/// The kernel has written the bytes of `range` in a page that a file had
/// already, so that programs may run what is there.
#[inline]
pub fn written(page: &Page, range: Range<usize>) {
    if CurrentArch::code_follows_writes() {
        return;
    }
    assert!(range.start <= range.end && range.end <= PAGE_SIZE);
    fence(Ordering::SeqCst);
    let frame = PhysAddr::from_direct(page.as_ptr().addr() as u64);
    if frame::page_info(frame).code().load(Ordering::Relaxed) != UNKNOWN {
        // SAFETY: the range is inside the page. Nobody looks at the bytes.
        let bytes = unsafe { slice::from_raw_parts(page.as_ptr().add(range.start), range.len()) };
        CurrentArch::sync_code(bytes);
    }
}
