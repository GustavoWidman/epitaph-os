use crate::{
    arch::contract::page_table as contract,
    memory::{
        page_table::{MapError, MapFlags, UnmapError},
        physical::PhysicalAddress,
        pmm::PhysicalMemory,
        vm::{PageTableRoot, VirtualPage},
    },
};

pub struct PageTable;

const ENTRIES_PER_TABLE: usize = 512;
const DESCRIPTOR_VALID_BIT: u64 = 1 << 0;
const DESCRIPTOR_TABLE_OR_PAGE_BIT: u64 = 1 << 1;
const DESCRIPTOR_ATTR_INDEX_SHIFT: u64 = 2;
const DESCRIPTOR_AP_READ_ONLY_BIT: u64 = 1 << 7;
const DESCRIPTOR_SH_INNER_SHAREABLE: u64 = 0b11 << 8;
const DESCRIPTOR_AF_BIT: u64 = 1 << 10;
const DESCRIPTOR_UXN_BIT: u64 = 1 << 54;
const DESCRIPTOR_PXN_BIT: u64 = 1 << 53;
const PAGE_TABLE_ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
const TCR_TG0_MASK: u64 = 0b11 << 14;
const TCR_TG0_4KIB: u64 = 0b00 << 14;
const TCR_T0SZ_MASK: u64 = 0b11_1111;

impl contract::PageTable for PageTable {
    unsafe fn map_page(
        self,
        root: PageTableRoot,
        page: VirtualPage,
        frame: PhysicalAddress,
        flags: MapFlags,
        physical_memory: PhysicalMemory,
    ) -> Result<(), MapError> {
        let address = page.start().as_u64();
        let tcr_el1 = read_tcr_el1();
        let va_bits = ttbr0_va_bits(tcr_el1).ok_or(MapError::UnsupportedPageSize)?;
        if !uses_ttbr0(address, va_bits) {
            return Err(MapError::UnsupportedAddress);
        }
        let root_level = root_level(tcr_el1).ok_or(MapError::UnsupportedPageSize)?;
        let mut table = root.address().as_u64();

        for level in root_level..3 {
            let entry = &mut table_entries_mut(table)[index_for_level(address, level)];
            if !descriptor_valid(*entry) {
                let child = allocate_table_page(physical_memory)?;
                *entry = table_descriptor(child);
            } else if !is_table_descriptor(*entry, level) {
                return Err(MapError::AlreadyMapped);
            }
            table = descriptor_address(*entry);
        }

        let entry = &mut table_entries_mut(table)[index_for_level(address, 3)];
        if descriptor_valid(*entry) {
            return Err(MapError::AlreadyMapped);
        }

        *entry = page_descriptor(frame, flags);
        Ok(())
    }

    unsafe fn unmap_page(
        self,
        root: PageTableRoot,
        page: VirtualPage,
    ) -> Result<PhysicalAddress, UnmapError> {
        let address = page.start().as_u64();
        let tcr_el1 = read_tcr_el1();
        let va_bits = ttbr0_va_bits(tcr_el1).ok_or(UnmapError::UnsupportedPageSize)?;
        if !uses_ttbr0(address, va_bits) {
            return Err(UnmapError::UnsupportedAddress);
        }
        let root_level = root_level(tcr_el1).ok_or(UnmapError::UnsupportedPageSize)?;
        unmap_4k_leaf(root.address().as_u64(), address, root_level)
    }

    fn flush_page(self, page: VirtualPage) {
        let operand = page.start().as_u64() >> 12;
        unsafe {
            core::arch::asm!(
                "dsb ishst",
                "tlbi vaae1, {operand}",
                "dsb ish",
                "isb",
                operand = in(reg) operand,
                options(nostack, preserves_flags)
            );
        }
    }
}

fn allocate_table_page(physical_memory: PhysicalMemory) -> Result<u64, MapError> {
    let page = physical_memory
        .allocate_one()
        .ok_or(MapError::OutOfMemory)?;
    unsafe {
        core::ptr::write_bytes(page.as_u64() as *mut u8, 0, 4096);
    }
    Ok(page.as_u64())
}

fn table_entries_mut(table: u64) -> &'static mut [u64] {
    unsafe { core::slice::from_raw_parts_mut(table as *mut u64, ENTRIES_PER_TABLE) }
}

fn read_tcr_el1() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mrs {}, tcr_el1", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn root_level(tcr_el1: u64) -> Option<usize> {
    let va_bits = ttbr0_va_bits(tcr_el1)?;
    let index_bits = va_bits.checked_sub(12)?;
    let levels = index_bits.div_ceil(9);
    Some(4usize.checked_sub(levels)?)
}

fn ttbr0_va_bits(tcr_el1: u64) -> Option<usize> {
    if tcr_el1 & TCR_TG0_MASK != TCR_TG0_4KIB {
        return None;
    }

    let t0sz = (tcr_el1 & TCR_T0SZ_MASK) as usize;
    let va_bits = 64usize.checked_sub(t0sz)?;
    (25..=48).contains(&va_bits).then_some(va_bits)
}

fn uses_ttbr0(address: u64, va_bits: usize) -> bool {
    address < (1u64 << va_bits)
}

const fn index_for_level(address: u64, level: usize) -> usize {
    ((address >> (39 - level * 9)) & 0x1ff) as usize
}

const fn descriptor_valid(descriptor: u64) -> bool {
    descriptor & DESCRIPTOR_VALID_BIT != 0
}

const fn is_table_descriptor(descriptor: u64, level: usize) -> bool {
    level < 3 && descriptor & DESCRIPTOR_TABLE_OR_PAGE_BIT != 0
}

const fn descriptor_address(descriptor: u64) -> u64 {
    descriptor & PAGE_TABLE_ADDRESS_MASK
}

const fn table_descriptor(address: u64) -> u64 {
    address | DESCRIPTOR_VALID_BIT | DESCRIPTOR_TABLE_OR_PAGE_BIT
}

fn walk_to_leaf_table(mut table: u64, address: u64, root_level: usize) -> Result<u64, UnmapError> {
    for level in root_level..3 {
        let entry = table_entries_mut(table)[index_for_level(address, level)];
        if !descriptor_valid(entry) {
            return Err(UnmapError::NotMapped);
        }
        if !is_table_descriptor(entry, level) {
            return Err(UnmapError::NotLeaf);
        }
        table = descriptor_address(entry);
    }

    Ok(table)
}

fn unmap_4k_leaf(
    table: u64,
    address: u64,
    root_level: usize,
) -> Result<PhysicalAddress, UnmapError> {
    let table = walk_to_leaf_table(table, address, root_level)?;
    let entry = &mut table_entries_mut(table)[index_for_level(address, 3)];
    if !descriptor_valid(*entry) {
        return Err(UnmapError::NotMapped);
    }
    if !is_page_descriptor(*entry) {
        return Err(UnmapError::NotLeaf);
    }

    let frame = PhysicalAddress::new(descriptor_address(*entry));
    *entry = 0;
    Ok(frame)
}

const fn is_page_descriptor(descriptor: u64) -> bool {
    descriptor_valid(descriptor) && descriptor & DESCRIPTOR_TABLE_OR_PAGE_BIT != 0
}

const fn page_descriptor(frame: PhysicalAddress, flags: MapFlags) -> u64 {
    let mut descriptor = frame.as_u64()
        | DESCRIPTOR_VALID_BIT
        | DESCRIPTOR_TABLE_OR_PAGE_BIT
        | (0 << DESCRIPTOR_ATTR_INDEX_SHIFT)
        | DESCRIPTOR_SH_INNER_SHAREABLE
        | DESCRIPTOR_AF_BIT;
    if !flags.writable() {
        descriptor |= DESCRIPTOR_AP_READ_ONLY_BIT;
    }
    if !flags.executable() {
        descriptor |= DESCRIPTOR_UXN_BIT | DESCRIPTOR_PXN_BIT;
    }
    descriptor
}

#[cfg(test)]
mod tests {
    use super::{
        descriptor_address, descriptor_valid, index_for_level, is_page_descriptor,
        is_table_descriptor, page_descriptor, root_level, table_descriptor, ttbr0_va_bits,
        unmap_4k_leaf, uses_ttbr0, DESCRIPTOR_AF_BIT, DESCRIPTOR_AP_READ_ONLY_BIT,
        DESCRIPTOR_PXN_BIT, DESCRIPTOR_SH_INNER_SHAREABLE, DESCRIPTOR_TABLE_OR_PAGE_BIT,
        DESCRIPTOR_UXN_BIT, DESCRIPTOR_VALID_BIT, ENTRIES_PER_TABLE, TCR_TG0_4KIB,
    };
    use crate::memory::{
        page_table::{MapFlags, UnmapError},
        physical::PhysicalAddress,
    };

    #[repr(align(4096))]
    struct TestTable([u64; ENTRIES_PER_TABLE]);

    impl TestTable {
        fn new() -> Self {
            Self([0; ENTRIES_PER_TABLE])
        }
    }

    #[test]
    fn root_level_accepts_supported_4kib_tcr_values() {
        assert_eq!(root_level(TCR_TG0_4KIB | 16), Some(0));
        assert_eq!(root_level(TCR_TG0_4KIB | 25), Some(1));
        assert_eq!(root_level(TCR_TG0_4KIB | 34), Some(2));
    }

    #[test]
    fn derives_ttbr0_va_bits_from_tcr() {
        assert_eq!(ttbr0_va_bits(TCR_TG0_4KIB | 25), Some(39));
        assert_eq!(ttbr0_va_bits(TCR_TG0_4KIB | 16), Some(48));
        assert_eq!(ttbr0_va_bits((0b10 << 14) | 25), None);
    }

    #[test]
    fn computes_indices_from_virtual_address() {
        let address = 0x0000_0123_4567_8000_u64;

        assert_eq!(index_for_level(address, 0), 2);
        assert_eq!(index_for_level(address, 1), 141);
        assert_eq!(index_for_level(address, 2), 43);
        assert_eq!(index_for_level(address, 3), 120);
    }

    #[test]
    fn ttbr0_range_respects_configured_va_bits() {
        assert!(uses_ttbr0(0x0000_007f_ffff_f000, 39));
        assert!(!uses_ttbr0(0x0000_0080_0000_0000, 39));
        assert!(uses_ttbr0(0x0000_ffff_ffff_f000, 48));
        assert!(!uses_ttbr0(0xffff_0000_0000_0000, 48));
    }

    #[test]
    fn classifies_table_descriptors() {
        let table = table_descriptor(0x1234_5000);
        let block = DESCRIPTOR_VALID_BIT | 0x1234_5000;

        assert!(descriptor_valid(table));
        assert!(is_table_descriptor(table, 0));
        assert!(is_table_descriptor(table, 2));
        assert!(!is_table_descriptor(block, 1));
        assert!(!is_table_descriptor(table, 3));
        assert_eq!(descriptor_address(table), 0x0000_0000_1234_5000);
    }

    #[test]
    fn encodes_page_flags() {
        let readonly = page_descriptor(PhysicalAddress::new(0x1234_5000), MapFlags::empty());
        let writable = page_descriptor(
            PhysicalAddress::new(0x1234_5000),
            MapFlags::WRITABLE | MapFlags::EXECUTABLE,
        );

        assert_eq!(
            readonly,
            0x1234_5000
                | DESCRIPTOR_VALID_BIT
                | DESCRIPTOR_TABLE_OR_PAGE_BIT
                | DESCRIPTOR_SH_INNER_SHAREABLE
                | DESCRIPTOR_AF_BIT
                | DESCRIPTOR_AP_READ_ONLY_BIT
                | DESCRIPTOR_UXN_BIT
                | DESCRIPTOR_PXN_BIT
        );
        assert_eq!(
            writable,
            0x1234_5000
                | DESCRIPTOR_VALID_BIT
                | DESCRIPTOR_TABLE_OR_PAGE_BIT
                | DESCRIPTOR_SH_INNER_SHAREABLE
                | DESCRIPTOR_AF_BIT
        );
    }

    #[test]
    fn unmaps_leaf_and_returns_frame() {
        let mut level0 = TestTable::new();
        let mut level1 = TestTable::new();
        let mut level2 = TestTable::new();
        let mut level3 = TestTable::new();
        let address = 0x0000_0123_4567_8000_u64;
        let frame = PhysicalAddress::new(0x1234_5000);

        level0.0[index_for_level(address, 0)] = table_descriptor(level1.0.as_ptr() as u64);
        level1.0[index_for_level(address, 1)] = table_descriptor(level2.0.as_ptr() as u64);
        level2.0[index_for_level(address, 2)] = table_descriptor(level3.0.as_ptr() as u64);
        level3.0[index_for_level(address, 3)] = page_descriptor(frame, MapFlags::WRITABLE);

        let unmapped = unmap_4k_leaf(level0.0.as_ptr() as u64, address, 0).unwrap();

        assert_eq!(unmapped, frame);
        assert_eq!(level3.0[index_for_level(address, 3)], 0);
    }

    #[test]
    fn unmap_reports_missing_leaf() {
        let root = TestTable::new();
        let address = 0x0000_0123_4567_8000_u64;

        assert_eq!(
            unmap_4k_leaf(root.0.as_ptr() as u64, address, 0),
            Err(UnmapError::NotMapped)
        );
    }

    #[test]
    fn unmap_reports_block_mapping_as_not_leaf() {
        let mut level0 = TestTable::new();
        let mut level1 = TestTable::new();
        let address = 0x0000_0123_4567_8000_u64;

        level0.0[index_for_level(address, 0)] = table_descriptor(level1.0.as_ptr() as u64);
        level1.0[index_for_level(address, 1)] = DESCRIPTOR_VALID_BIT | 0x2000_0000;

        assert_eq!(
            unmap_4k_leaf(level0.0.as_ptr() as u64, address, 0),
            Err(UnmapError::NotLeaf)
        );
    }
}
