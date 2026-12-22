//! What the firmware says of the machine. Its table may be in memory that
//! the kernel takes for its own, so the kernel gets a copy.

use core::slice;

use epitaph_boot::{MEMORY_TYPE_BOOT_DATA, SMBIOS_TABLE};
use smbios::{Entry, ENTRY_MAX};
use uefi::boot::{self, MemoryType};
use uefi::mem::memory_map::MemoryMap;
use uefi::table::cfg::{SMBIOS3_GUID, SMBIOS_GUID};
use uefi::Status;

use crate::paging::PAGE_SIZE;

/// Copies the entry point and the table behind it. Empty if there is none.
pub(super) fn copy() -> Result<&'static [u8], Status> {
    const { assert!(ENTRY_MAX <= SMBIOS_TABLE) }
    let map = boot::memory_map(MemoryType::LOADER_DATA).map_err(|err| err.status())?;
    // Where there are both, the first has all that the second has.
    let found = [SMBIOS3_GUID, SMBIOS_GUID].into_iter().find_map(|guid| {
        let bytes = memory(&map, super::find_table(guid)?, ENTRY_MAX);
        let entry = Entry::parse(bytes)?;
        let table = entry.table(memory(&map, entry.address, entry.len)).bytes;
        (!table.is_empty()).then(|| (&bytes[..entry.size], table))
    });
    let Some((entry_point, table)) = found else {
        return Ok(&[]);
    };
    let copy = super::allocate_bytes(
        MemoryType(MEMORY_TYPE_BOOT_DATA),
        SMBIOS_TABLE + table.len(),
    )?;
    copy[..SMBIOS_TABLE].fill(0);
    copy[..entry_point.len()].copy_from_slice(entry_point);
    copy[SMBIOS_TABLE..].copy_from_slice(table);
    Ok(copy)
}

/// Up to `len` bytes that the firmware has at `address`, as far as the region
/// of the memory map goes that `address` is in.
fn memory(map: &impl MemoryMap, address: u64, len: usize) -> &'static [u8] {
    let regions = map.entries().filter(|region| {
        !matches!(
            region.ty,
            MemoryType::UNUSABLE
                | MemoryType::MMIO
                | MemoryType::MMIO_PORT_SPACE
                | MemoryType::PAL_CODE
        )
    });
    let regions = regions.map(|region| {
        let len = region.page_count.saturating_mul(PAGE_SIZE);
        (region.phys_start, region.phys_start.saturating_add(len))
    });
    match smbios::readable(address, len, regions) {
        0 => &[],
        // No reference is made to address 0.
        _ if address == 0 => &[],
        // SAFETY: the bytes are in one region of memory, which the firmware
        // maps, and nothing writes to its tables while the loader runs.
        len => unsafe { slice::from_raw_parts(address as *const u8, len) },
    }
}
