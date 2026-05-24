use core::{arch::asm, slice};

use epitaph_boot::{BootInfo, PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED};
use uefi::cstr16;

use super::{BootImage, KernelEntry, PageTablePageInsert, PageTableReport, PageTableReporting};

const PAGE_SIZE_4K: u64 = 4096;
const ENTRIES_PER_TABLE: usize = 512;
const ENTRY_PRESENT_BIT: u64 = 1 << 0;
const ENTRY_PS_BIT: u64 = 1 << 7;
const CR4_LA57_BIT: u64 = 1 << 12;
const PAGE_TABLE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;

pub(crate) struct X86_64;

impl BootImage for X86_64 {
    fn file_buffer_max_address() -> u64 {
        0x0200_0000 - 1
    }

    fn kernel_path() -> &'static uefi::CStr16 {
        cstr16!(r"\EFI\epitaph\kernel-x86_64.elf")
    }
}

impl PageTableReporting for X86_64 {
    fn page_table_report() -> PageTableReport {
        let root = active_root_page();
        if root == 0 {
            return PageTableReport::unknown();
        }

        let mut report = PageTableReport::new(
            root,
            PAGE_SIZE_4K,
            PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
        );
        walk_page_tables(root, active_root_level(), &mut report);
        report
    }
}

impl KernelEntry for X86_64 {
    fn enter_kernel(entry: u64, boot_info: *const BootInfo) -> ! {
        let entry_fn: unsafe extern "sysv64" fn(*const BootInfo) -> ! =
            unsafe { core::mem::transmute(entry as usize) };
        unsafe { entry_fn(boot_info) }
    }
}

impl super::Arch for X86_64 {}

fn walk_page_tables(table: u64, level: usize, report: &mut PageTableReport) {
    if level <= 1 || report.root == 0 {
        return;
    }

    for entry in table_entries(table) {
        if !entry_present(*entry) || is_leaf_entry(*entry, level) {
            continue;
        }

        let child = entry_address(*entry);
        match report.push_page(child) {
            PageTablePageInsert::Inserted => walk_page_tables(child, level - 1, report),
            PageTablePageInsert::AlreadyPresent => continue,
            PageTablePageInsert::Failed => {
                report.fail();
                return;
            }
        }
        if report.root == 0 {
            return;
        }
    }
}

fn table_entries(table: u64) -> &'static [u64] {
    unsafe { slice::from_raw_parts(table as *const u64, ENTRIES_PER_TABLE) }
}

fn active_root_page() -> u64 {
    mask_cr3_root(read_cr3())
}

fn read_cr3() -> u64 {
    let cr3: u64;
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3
}

fn read_cr4() -> u64 {
    let cr4: u64;
    unsafe {
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    }
    cr4
}

fn active_root_level() -> usize {
    root_level(read_cr4())
}

const fn root_level(cr4: u64) -> usize {
    if cr4 & CR4_LA57_BIT == 0 {
        4
    } else {
        5
    }
}

const fn mask_cr3_root(cr3: u64) -> u64 {
    cr3 & PAGE_TABLE_ADDRESS_MASK
}

const fn entry_present(entry: u64) -> bool {
    entry & ENTRY_PRESENT_BIT != 0
}

const fn is_leaf_entry(entry: u64, level: usize) -> bool {
    (level == 3 || level == 2) && entry & ENTRY_PS_BIT != 0
}

const fn entry_address(entry: u64) -> u64 {
    entry & PAGE_TABLE_ADDRESS_MASK
}

#[cfg(test)]
mod tests {
    use super::{
        entry_address, entry_present, is_leaf_entry, mask_cr3_root, root_level, CR4_LA57_BIT,
        ENTRY_PRESENT_BIT, ENTRY_PS_BIT,
    };

    #[test]
    fn mask_cr3_root_clears_metadata_bits() {
        assert_eq!(mask_cr3_root(0x1234_5000), 0x1234_5000);
        assert_eq!(mask_cr3_root(0x1234_5abc), 0x1234_5000);
    }

    #[test]
    fn root_level_follows_la57() {
        assert_eq!(root_level(0), 4);
        assert_eq!(root_level(CR4_LA57_BIT), 5);
    }

    #[test]
    fn classifies_non_leaf_entries() {
        let table = ENTRY_PRESENT_BIT | 0x1234_5000;
        let huge = ENTRY_PRESENT_BIT | ENTRY_PS_BIT | 0x1234_5000;

        assert!(entry_present(table));
        assert!(!is_leaf_entry(table, 4));
        assert!(!is_leaf_entry(table, 3));
        assert!(!is_leaf_entry(table, 2));
        assert!(is_leaf_entry(huge, 3));
        assert_eq!(entry_address(huge), 0x1234_5000);
    }
}
