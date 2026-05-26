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
const ENTRY_PRESENT_BIT: u64 = 1 << 0;
const ENTRY_WRITABLE_BIT: u64 = 1 << 1;
const ENTRY_PS_BIT: u64 = 1 << 7;
const ENTRY_NO_EXECUTE_BIT: u64 = 1 << 63;
const CR4_LA57_BIT: u64 = 1 << 12;
const PAGE_TABLE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;

impl contract::PageTable for PageTable {
    unsafe fn map_page(
        self,
        root: PageTableRoot,
        page: VirtualPage,
        frame: PhysicalAddress,
        flags: MapFlags,
        physical_memory: PhysicalMemory,
    ) -> Result<(), MapError> {
        let root_level = root_level(read_cr4());
        let mut table = root.address().as_u64();
        let address = page.start().as_u64();

        for level in (2..=root_level).rev() {
            let entry = &mut table_entries_mut(table)[index_for_level(address, level)];
            if !entry_present(*entry) {
                let child = allocate_table_page(physical_memory)?;
                *entry = table_entry(child);
            } else if is_leaf_entry(*entry, level) {
                return Err(MapError::AlreadyMapped);
            } else {
                widen_table_entry(entry);
            }
            table = entry_address(*entry);
        }

        let entry = &mut table_entries_mut(table)[index_for_level(address, 1)];
        if entry_present(*entry) {
            return Err(MapError::AlreadyMapped);
        }

        *entry = leaf_entry(frame, flags);
        Ok(())
    }

    unsafe fn unmap_page(
        self,
        root: PageTableRoot,
        page: VirtualPage,
    ) -> Result<PhysicalAddress, UnmapError> {
        let root_level = root_level(read_cr4());
        let address = page.start().as_u64();
        if !is_canonical_address(address, root_level) {
            return Err(UnmapError::UnsupportedAddress);
        }
        unmap_4k_leaf(root.address().as_u64(), address, root_level)
    }

    fn flush_page(self, page: VirtualPage) {
        unsafe {
            core::arch::asm!(
                "invlpg [{addr}]",
                addr = in(reg) page.start().as_u64(),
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

fn read_cr4() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

const fn root_level(cr4: u64) -> usize {
    if cr4 & CR4_LA57_BIT == 0 {
        4
    } else {
        5
    }
}

const fn index_for_level(address: u64, level: usize) -> usize {
    ((address >> (12 + (level - 1) * 9)) & 0x1ff) as usize
}

const fn is_canonical_address(address: u64, root_level: usize) -> bool {
    let sign_bit = if root_level == 5 { 56 } else { 47 };
    let upper_bits = 63 - sign_bit;
    let upper = address >> (sign_bit + 1);
    let sign = (address >> sign_bit) & 1;
    let upper_mask = (1u64 << upper_bits) - 1;

    if sign == 0 {
        upper == 0
    } else {
        upper == upper_mask
    }
}

const fn entry_present(entry: u64) -> bool {
    entry & ENTRY_PRESENT_BIT != 0
}

const fn is_leaf_entry(entry: u64, level: usize) -> bool {
    (level == 2 || level == 3) && entry & ENTRY_PS_BIT != 0
}

const fn entry_address(entry: u64) -> u64 {
    entry & PAGE_TABLE_ADDRESS_MASK
}

const fn table_entry(child: u64) -> u64 {
    child | ENTRY_PRESENT_BIT | ENTRY_WRITABLE_BIT
}

fn widen_table_entry(entry: &mut u64) {
    *entry |= ENTRY_WRITABLE_BIT;
    *entry &= !ENTRY_NO_EXECUTE_BIT;
}

fn walk_to_leaf_table(mut table: u64, address: u64, root_level: usize) -> Result<u64, UnmapError> {
    for level in (2..=root_level).rev() {
        let entry = table_entries_mut(table)[index_for_level(address, level)];
        if !entry_present(entry) {
            return Err(UnmapError::NotMapped);
        }
        if is_leaf_entry(entry, level) {
            return Err(UnmapError::NotLeaf);
        }
        table = entry_address(entry);
    }

    Ok(table)
}

fn unmap_4k_leaf(
    table: u64,
    address: u64,
    root_level: usize,
) -> Result<PhysicalAddress, UnmapError> {
    let table = walk_to_leaf_table(table, address, root_level)?;
    let entry = &mut table_entries_mut(table)[index_for_level(address, 1)];
    if !entry_present(*entry) {
        return Err(UnmapError::NotMapped);
    }

    let frame = PhysicalAddress::new(entry_address(*entry));
    *entry = 0;
    Ok(frame)
}

const fn leaf_entry(frame: PhysicalAddress, flags: MapFlags) -> u64 {
    let mut entry = frame.as_u64() | ENTRY_PRESENT_BIT;
    if flags.writable() {
        entry |= ENTRY_WRITABLE_BIT;
    }
    if !flags.executable() {
        entry |= ENTRY_NO_EXECUTE_BIT;
    }
    entry
}

#[cfg(test)]
mod tests {
    use super::{
        entry_address, index_for_level, is_canonical_address, is_leaf_entry, leaf_entry,
        root_level, table_entry, unmap_4k_leaf, widen_table_entry, CR4_LA57_BIT, ENTRIES_PER_TABLE,
        ENTRY_NO_EXECUTE_BIT, ENTRY_PRESENT_BIT, ENTRY_PS_BIT, ENTRY_WRITABLE_BIT,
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
    fn root_level_follows_la57() {
        assert_eq!(root_level(0), 4);
        assert_eq!(root_level(CR4_LA57_BIT), 5);
    }

    #[test]
    fn computes_indices_from_virtual_address() {
        let address = 0xffff_8123_4567_8000_u64;

        assert_eq!(index_for_level(address, 4), 258);
        assert_eq!(index_for_level(address, 3), 141);
        assert_eq!(index_for_level(address, 2), 43);
        assert_eq!(index_for_level(address, 1), 120);
    }

    #[test]
    fn accepts_canonical_high_half_addresses() {
        assert!(is_canonical_address(0xffff_8123_4567_8000, 4));
        assert!(is_canonical_address(0xff80_0123_4567_8000, 5));
    }

    #[test]
    fn rejects_non_canonical_addresses() {
        assert!(!is_canonical_address(0x0000_8123_4567_8000, 4));
        assert!(!is_canonical_address(0x0100_0123_4567_8000, 5));
    }

    #[test]
    fn classifies_large_leaf_entries() {
        let huge = ENTRY_PRESENT_BIT | ENTRY_PS_BIT | 0x1234_5000;

        assert!(is_leaf_entry(huge, 3));
        assert!(is_leaf_entry(huge, 2));
        assert!(!is_leaf_entry(huge, 4));
        assert_eq!(entry_address(huge), 0x1234_5000);
    }

    #[test]
    fn encodes_new_table_entry_as_permissive() {
        assert_eq!(
            table_entry(0xabcd_e000),
            0xabcd_e000 | ENTRY_PRESENT_BIT | ENTRY_WRITABLE_BIT
        );
    }

    #[test]
    fn widens_existing_table_entries() {
        let mut entry = 0xabcd_e000 | ENTRY_PRESENT_BIT | ENTRY_NO_EXECUTE_BIT;

        widen_table_entry(&mut entry);

        assert_eq!(entry, 0xabcd_e000 | ENTRY_PRESENT_BIT | ENTRY_WRITABLE_BIT);
    }

    #[test]
    fn encodes_leaf_flags() {
        let writable = leaf_entry(
            PhysicalAddress::new(0x1234_5000),
            MapFlags::WRITABLE | MapFlags::EXECUTABLE,
        );
        let readonly = leaf_entry(PhysicalAddress::new(0x1234_5000), MapFlags::empty());

        assert_eq!(
            writable,
            0x1234_5000 | ENTRY_PRESENT_BIT | ENTRY_WRITABLE_BIT
        );
        assert_eq!(
            readonly,
            0x1234_5000 | ENTRY_PRESENT_BIT | ENTRY_NO_EXECUTE_BIT
        );
    }

    #[test]
    fn unmaps_leaf_and_returns_frame() {
        let mut root = TestTable::new();
        let mut level3 = TestTable::new();
        let mut level2 = TestTable::new();
        let mut level1 = TestTable::new();
        let address = 0xffff_8123_4567_8000_u64;
        let frame = PhysicalAddress::new(0x1234_5000);

        let root_index = index_for_level(address, 4);
        let level3_index = index_for_level(address, 3);
        let level2_index = index_for_level(address, 2);
        let level1_index = index_for_level(address, 1);

        root.0[root_index] = table_entry(level3.0.as_ptr() as u64);
        level3.0[level3_index] = table_entry(level2.0.as_ptr() as u64);
        level2.0[level2_index] = table_entry(level1.0.as_ptr() as u64);
        level1.0[level1_index] = leaf_entry(frame, MapFlags::WRITABLE);

        assert_eq!(
            entry_address(level3.0[level3_index]),
            level2.0.as_ptr() as u64
        );
        assert_eq!(
            entry_address(level2.0[level2_index]),
            level1.0.as_ptr() as u64
        );

        let unmapped = unmap_4k_leaf(root.0.as_ptr() as u64, address, 4).unwrap();

        assert_eq!(unmapped, frame);
        assert_eq!(level1.0[index_for_level(address, 1)], 0);
    }

    #[test]
    fn unmap_reports_missing_leaf() {
        let root = TestTable::new();
        let address = 0xffff_8123_4567_8000_u64;

        assert_eq!(
            unmap_4k_leaf(root.0.as_ptr() as u64, address, 4),
            Err(UnmapError::NotMapped)
        );
    }

    #[test]
    fn canonicality_guard_rejects_non_canonical_unmap_address() {
        let root = TestTable::new();
        let address = 0x0000_8123_4567_8000_u64;
        let root_level = 4;

        assert!(!is_canonical_address(address, root_level));
        assert_eq!(
            if !is_canonical_address(address, root_level) {
                Err(UnmapError::UnsupportedAddress)
            } else {
                unmap_4k_leaf(root.0.as_ptr() as u64, address, root_level)
            },
            Err(UnmapError::UnsupportedAddress)
        );
    }

    #[test]
    fn unmap_reports_huge_mapping_as_not_leaf() {
        let mut root = TestTable::new();
        let mut level3 = TestTable::new();
        let address = 0xffff_8123_4567_8000_u64;

        let root_index = index_for_level(address, 4);
        let level3_index = index_for_level(address, 3);

        root.0[root_index] = table_entry(level3.0.as_ptr() as u64);
        level3.0[level3_index] = ENTRY_PRESENT_BIT | ENTRY_PS_BIT | 0x2000_0000;

        assert!(is_leaf_entry(level3.0[level3_index], 3));
        assert_eq!(
            unmap_4k_leaf(root.0.as_ptr() as u64, address, 4),
            Err(UnmapError::NotLeaf)
        );
    }
}
