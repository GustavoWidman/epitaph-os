//! The frames of the page tables, which the firmware hands out.

use core::ptr;

use epitaph_boot::{tables::Frames, MEMORY_TYPE_PAGE_TABLES, PAGE_SIZE, RAM_END};
use uefi::{
    boot::{self, AllocateType, MemoryType},
    Status,
};

/// Where the loader puts what the kernel reads. The firmware would rather take
/// the last RAM there is, which may lie past what the kernel reaches.
pub(crate) const IN_REACH: AllocateType = AllocateType::MaxAddress(RAM_END - 1);

/// Frames typed `MEMORY_TYPE_PAGE_TABLES`, so the kernel knows to keep them.
/// The firmware maps memory one to one.
pub(crate) struct FirmwareFrames;

impl Frames for FirmwareFrames {
    fn allocate(&mut self) -> Option<u64> {
        allocate_table().ok()
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        // SAFETY: `allocate_table` returned the table, and `index` is below 512.
        unsafe { (table as *const u64).add(index).read() }
    }

    fn write(&mut self, table: u64, index: usize, entry: u64) {
        // SAFETY: as above.
        unsafe { (table as *mut u64).add(index).write(entry) }
    }
}

pub(crate) fn allocate_table() -> Result<u64, Status> {
    let page = boot::allocate_pages(IN_REACH, MemoryType(MEMORY_TYPE_PAGE_TABLES), 1)
        .map_err(|err| err.status())?;
    unsafe { ptr::write_bytes(page.as_ptr(), 0, PAGE_SIZE as usize) };
    Ok(page.as_ptr() as u64)
}
