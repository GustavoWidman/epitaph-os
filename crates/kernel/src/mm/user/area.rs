//! Memory that a program and the kernel share: the rings of an `io_uring`,
//! their entries and the rings of provided buffers.
//!
//! The kernel reaches it through its own mapping, so it neither faults nor
//! sleeps there, and may touch it under a lock and from an interrupt handler.
//! The program writes to it at any time: whatever is read here is read once
//! and believed no further than it is checked.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU16, AtomicU32};

use abi::{Errno, Pod};

use super::KernelPages;
use crate::{
    mm::{VirtAddr, PAGE_SIZE},
    process::current,
    uaccess,
};

pub struct Area(Arc<KernelPages>);

impl Area {
    /// `pages` zeroed pages.
    pub fn new(pages: usize) -> Result<Area, Errno> {
        let pages = KernelPages::new_ring(pages).ok_or(Errno::ENOMEM)?;
        Ok(Area(Arc::new(pages)))
    }

    /// The `pages` pages of the calling program at `address`, with what they
    /// hold.
    pub fn of_user(address: u64, pages: usize) -> Result<Area, Errno> {
        let page = PAGE_SIZE as u64;
        if address == 0 || !address.is_multiple_of(page) {
            return Err(Errno::EINVAL);
        }
        // Files bring their pages in here, where that may sleep.
        for at in 0..pages as u64 {
            uaccess::read::<u8>(address.wrapping_add(at * page))?;
        }
        let mut spare = Some(KernelPages::new_ring(pages).ok_or(Errno::ENOMEM)?);
        let mm = current().thread().mm();
        // Pages may go to swap again after the reads above.
        mm.with_faults(|space| space.share(VirtAddr::new(address), &mut spare))
            .map(Area)
    }

    /// The one whose `pages` the last kernel left.
    pub fn arrived(pages: Arc<KernelPages>) -> Area {
        Area(pages)
    }

    pub fn pages(&self) -> &Arc<KernelPages> {
        &self.0
    }

    /// Where a `T` lies `offset` bytes in.
    fn at<T>(&self, offset: u64) -> *mut T {
        let (page, within) = (offset as usize / PAGE_SIZE, offset as usize % PAGE_SIZE);
        assert!(within + size_of::<T>() <= PAGE_SIZE && within.is_multiple_of(align_of::<T>()));
        let page = self.0.frame(page).to_virt().as_ptr::<u8>();
        // SAFETY: `within` stays in the page.
        unsafe { page.add(within).cast() }
    }

    /// The index or the flags `offset` bytes in.
    pub fn word(&self, offset: u64) -> &AtomicU32 {
        // SAFETY: the pages live as long as `self`, and any bits are an
        // integer.
        unsafe { &*self.at::<AtomicU32>(offset) }
    }

    pub fn half(&self, offset: u64) -> &AtomicU16 {
        // SAFETY: as in `word`.
        unsafe { &*self.at::<AtomicU16>(offset) }
    }

    pub fn read<T: Pod>(&self, offset: u64) -> T {
        // SAFETY: `at` checks that the value lies in a page, aligned, and any
        // bytes are a `Pod` value.
        unsafe { self.at::<T>(offset).read_volatile() }
    }

    pub fn write<T: Pod>(&self, offset: u64, value: T) {
        // SAFETY: as in `read`.
        unsafe { self.at::<T>(offset).write_volatile(value) };
    }
}
