//! What the kernel needs to call the firmware's runtime services, of which
//! some is in memory that the kernel takes for itself.

use core::{ptr, slice};

use efi::{memory::Attributes, smbios};
use epitaph_boot::{MEMORY_TYPE_BOOT_DATA, UEFI_MEMORY_RUNTIME};
use uefi::{
    boot::MemoryType,
    guid,
    mem::memory_map::{MemoryAttribute, MemoryDescriptor, MemoryMap},
    table::{
        cfg::{SMBIOS3_GUID, SMBIOS_GUID},
        system_table_raw,
    },
    Guid, Status,
};

use super::{allocate, allocate_bytes};
use crate::paging::PAGE_SIZE;

const PROPERTIES_TABLE: Guid = guid!("eb66918a-7eef-402a-842e-931d21c38ae9");
const ATTRIBUTES_TABLE: Guid = guid!("dcfa911d-26eb-469f-a220-38b7dc461220");

pub(super) struct Firmware {
    pub system_table: u64,
    /// The mask of the services that work once the kernel runs.
    pub supported: u32,
    /// A copy of the memory attributes table, empty if there is none.
    pub attributes: &'static [u8],
    /// Room for the ranges to tell the firmware of, on a machine whose
    /// firmware needs to be told.
    ranges: Option<&'static mut [MemoryDescriptor]>,
}

pub(super) fn find() -> Result<Firmware, Status> {
    let needs_map = cfg!(target_arch = "aarch64") && needs_address_map();
    Ok(Firmware {
        system_table: system_table_raw().map_or(0, |table| table.as_ptr() as u64),
        supported: supported(),
        attributes: copy_attributes()?,
        ranges: needs_map.then(room_for_ranges).transpose()?,
    })
}

impl Firmware {
    /// Tells the firmware that its ranges are at virtual addresses, which are
    /// the physical ones, if it needs to be told. Any other firmware is only
    /// ever called at the addresses that it knows, as the kernel maps the
    /// ranges there.
    ///
    /// # Safety
    ///
    /// Boot services have ended, and memory is mapped as they left it.
    pub(super) unsafe fn tell_addresses(self, map: &impl MemoryMap) {
        let Some(ranges) = self.ranges else {
            return;
        };
        let runtime = map
            .entries()
            .filter(|range| range.att.contains(MemoryAttribute::RUNTIME));
        let mut count = 0;
        for (place, range) in ranges.iter_mut().zip(runtime) {
            *place = MemoryDescriptor {
                virt_start: range.phys_start,
                ..*range
            };
            count += 1;
        }
        let table = self.system_table as *const _;
        // SAFETY: the caller's, and nothing moves. Whatever comes of it, the
        // addresses stay as they are.
        let _ = unsafe { uefi::runtime::set_virtual_address_map(&mut ranges[..count], table) };
    }
}

const _: () = assert!(MemoryAttribute::RUNTIME.bits() == UEFI_MEMORY_RUNTIME);

/// Room for more ranges than any firmware has.
fn room_for_ranges() -> Result<&'static mut [MemoryDescriptor], Status> {
    const PAGES: u64 = 4;
    let start = allocate(MemoryType::LOADER_DATA, PAGES)? as *mut MemoryDescriptor;
    let count = (PAGES * PAGE_SIZE) as usize / size_of::<MemoryDescriptor>();
    // SAFETY: the pages are this slice's alone, and zeros are descriptors.
    unsafe {
        ptr::write_bytes(start, 0, count);
        Ok(slice::from_raw_parts_mut(start, count))
    }
}

/// Where the configuration table `guid` is.
fn table(guid: Guid) -> Option<*const u8> {
    uefi::system::with_config_table(|entries| {
        let entry = entries.iter().find(|entry| entry.guid == guid)?;
        (!entry.address.is_null()).then_some(entry.address.cast())
    })
}

/// The services that the firmware says it has at runtime, all if it says
/// nothing.
fn supported() -> u32 {
    /// A version and a length of two bytes each come first.
    const MASK: usize = 4;
    match table(PROPERTIES_TABLE) {
        // SAFETY: that is the table's layout.
        Some(table) => unsafe { table.add(MASK).cast::<u32>().read_unaligned() },
        None => u32::MAX,
    }
}

fn copy_attributes() -> Result<&'static [u8], Status> {
    let Some(table) = table(ATTRIBUTES_TABLE) else {
        return Ok(&[]);
    };
    // SAFETY: a table starts with its header, which tells its length.
    let bytes = unsafe {
        let header = table.cast::<[u8; 16]>().read_unaligned();
        slice::from_raw_parts(table, Attributes::length(&header).unwrap_or(0))
    };
    if bytes.is_empty() {
        return Ok(&[]);
    }
    let copy = allocate_bytes(MemoryType(MEMORY_TYPE_BOOT_DATA), bytes.len())?;
    copy.copy_from_slice(bytes);
    Ok(copy)
}

fn needs_address_map() -> bool {
    let Some(entry_point) = table(SMBIOS3_GUID).or_else(|| table(SMBIOS_GUID)) else {
        return false;
    };
    // SAFETY: the firmware's tables are where it says, and both kinds of
    // entry point lie in a page with nothing after them that could not be
    // read.
    let structures = unsafe {
        let entry_point = slice::from_raw_parts(entry_point, smbios::ENTRY_POINT);
        smbios::structures(entry_point)
            .map(|(start, len)| slice::from_raw_parts(start as *const u8, len))
    };
    structures.is_some_and(smbios::needs_address_map)
}
