use core::{arch::asm, slice};

use epitaph_boot::{BootInfo, PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED};
use uefi::cstr16;

use super::{BootImage, KernelEntry, PageTablePageInsert, PageTableReport, PageTableReporting};

const PAGE_SIZE_4K: u64 = 4096;
const ENTRIES_PER_TABLE: usize = 512;
const TTBR0_EL1_BADDR_MASK: u64 = 0x0000_ffff_ffff_f000;
const PAGE_TABLE_ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
const DESCRIPTOR_VALID_BIT: u64 = 1 << 0;
const DESCRIPTOR_TABLE_OR_PAGE_BIT: u64 = 1 << 1;
const TCR_TG0_MASK: u64 = 0b11 << 14;
const TCR_TG0_4KIB: u64 = 0b00 << 14;
const TCR_T0SZ_MASK: u64 = 0b11_1111;

pub(crate) struct Aarch64;

impl BootImage for Aarch64 {
    fn file_buffer_max_address() -> u64 {
        0x4800_0000 - 1
    }

    fn kernel_path() -> &'static uefi::CStr16 {
        cstr16!(r"\EFI\epitaph\kernel-aarch64.elf")
    }
}

impl PageTableReporting for Aarch64 {
    fn page_table_report() -> PageTableReport {
        let root = active_root_page();
        let Some(root_level) = root_level(read_tcr_el1()) else {
            return PageTableReport::unknown();
        };
        if root == 0 {
            return PageTableReport::unknown();
        }

        let mut report = PageTableReport::new(
            root,
            PAGE_SIZE_4K,
            PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
        );
        walk_page_tables(root, root_level, &mut report);
        report
    }
}

fn walk_page_tables(table: u64, level: usize, report: &mut PageTableReport) {
    if level == 3 || report.root == 0 {
        return;
    }

    for entry in table_entries(table) {
        if !descriptor_valid(*entry) || !is_table_descriptor(*entry, level) {
            continue;
        }

        let child = descriptor_address(*entry);
        match report.push_page(child) {
            PageTablePageInsert::Inserted => walk_page_tables(child, level + 1, report),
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
    mask_ttbr0_root(read_ttbr0_el1())
}

fn read_ttbr0_el1() -> u64 {
    let ttbr0_el1: u64;
    unsafe {
        asm!(
            "mrs {}, ttbr0_el1",
            out(reg) ttbr0_el1,
            options(nomem, nostack, preserves_flags)
        );
    }
    ttbr0_el1
}

fn read_tcr_el1() -> u64 {
    let tcr_el1: u64;
    unsafe {
        asm!(
            "mrs {}, tcr_el1",
            out(reg) tcr_el1,
            options(nomem, nostack, preserves_flags)
        );
    }
    tcr_el1
}

const fn mask_ttbr0_root(ttbr0_el1: u64) -> u64 {
    ttbr0_el1 & TTBR0_EL1_BADDR_MASK
}

fn root_level(tcr_el1: u64) -> Option<usize> {
    if tcr_el1 & TCR_TG0_MASK != TCR_TG0_4KIB {
        return None;
    }

    let t0sz = (tcr_el1 & TCR_T0SZ_MASK) as usize;
    let va_bits = 64usize.checked_sub(t0sz)?;
    if !(25..=48).contains(&va_bits) {
        return None;
    }

    let index_bits = va_bits.checked_sub(12)?;
    let levels = index_bits.div_ceil(9);
    Some(4usize.checked_sub(levels)?)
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

#[cfg(test)]
mod tests {
    use super::{
        descriptor_address, descriptor_valid, is_table_descriptor, mask_ttbr0_root, root_level,
        DESCRIPTOR_TABLE_OR_PAGE_BIT, DESCRIPTOR_VALID_BIT, TCR_TG0_4KIB,
    };

    #[test]
    fn mask_ttbr0_root_clears_metadata_bits() {
        assert_eq!(
            mask_ttbr0_root(0xabcd_1234_5678_9fff),
            0x0000_1234_5678_9000
        );
    }

    #[test]
    fn root_level_accepts_supported_4kib_tcr_values() {
        assert_eq!(root_level(TCR_TG0_4KIB | 16), Some(0));
        assert_eq!(root_level(TCR_TG0_4KIB | 25), Some(1));
        assert_eq!(root_level(TCR_TG0_4KIB | 34), Some(2));
    }

    #[test]
    fn root_level_rejects_unsupported_tcr_values() {
        assert_eq!(root_level((0b10 << 14) | 16), None);
        assert_eq!(root_level(TCR_TG0_4KIB | 39), None);
    }

    #[test]
    fn classifies_table_descriptors() {
        let table = DESCRIPTOR_VALID_BIT | DESCRIPTOR_TABLE_OR_PAGE_BIT | 0x1234_5000;
        let block = DESCRIPTOR_VALID_BIT | 0x1234_5000;

        assert!(descriptor_valid(table));
        assert!(is_table_descriptor(table, 0));
        assert!(is_table_descriptor(table, 2));
        assert!(!is_table_descriptor(block, 1));
        assert!(!is_table_descriptor(table, 3));
        assert_eq!(descriptor_address(table), 0x0000_0000_1234_5000);
    }
}

impl KernelEntry for Aarch64 {
    fn enter_kernel(entry: u64, boot_info: *const BootInfo) -> ! {
        let entry_fn: unsafe extern "C" fn(*const BootInfo) -> ! =
            unsafe { core::mem::transmute(entry as usize) };
        unsafe { entry_fn(boot_info) }
    }
}

impl super::Arch for Aarch64 {}
