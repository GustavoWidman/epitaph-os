use crate::{
    arch::contract::page_table as contract,
    memory::{
        page_table::{MapError, MapFlags},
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
        .allocate_one()?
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
        entry_address, index_for_level, is_leaf_entry, leaf_entry, root_level, table_entry,
        widen_table_entry, CR4_LA57_BIT, ENTRY_NO_EXECUTE_BIT, ENTRY_PRESENT_BIT, ENTRY_PS_BIT,
        ENTRY_WRITABLE_BIT,
    };
    use crate::memory::{page_table::MapFlags, physical::PhysicalAddress};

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
}
