use core::{arch::asm, ptr, slice};

use epitaph_boot::{BootInfo, PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED};
use uefi::{
    boot::{self, AllocateType, MemoryType},
    cstr16, Status,
};

use super::{BootImage, KernelEntry, LoaderPageTables, PageTablePageInsert, PageTableReport};

const PAGE_SIZE_4K: u64 = 4096;
const ENTRIES_PER_TABLE: usize = 512;
const TTBR0_EL1_BADDR_MASK: u64 = 0x0000_ffff_ffff_f000;
const TTBR0_EL1_ASID_MASK: u64 = 0xffff_0000_0000_0000;
const TTBR0_EL1_CNP_BIT: u64 = 1 << 0;
const TTBR0_EL1_METADATA_MASK: u64 = TTBR0_EL1_ASID_MASK | TTBR0_EL1_CNP_BIT;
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

impl LoaderPageTables for Aarch64 {
    fn build_kernel_page_tables<'a>(
        max_physical_address: u64,
        page_storage: &'a mut [u64],
    ) -> Result<PageTableReport<'a>, Status> {
        let root = active_root_page();
        let Some(root_level) = root_level(read_tcr_el1()) else {
            return Err(Status::UNSUPPORTED);
        };
        if root == 0 {
            return Err(Status::LOAD_ERROR);
        }

        let new_root = allocate_table_page(max_physical_address)?;
        let mut report = PageTableReport::new(
            new_root,
            PAGE_SIZE_4K,
            PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
            page_storage,
        );
        clone_table(
            new_root,
            root,
            root_level,
            max_physical_address,
            &mut report,
        )?;
        if report.failed() {
            return Err(Status::LOAD_ERROR);
        }
        Ok(report)
    }
}

fn clone_table(
    dst_table: u64,
    src_table: u64,
    level: usize,
    max_physical_address: u64,
    report: &mut PageTableReport,
) -> Result<(), Status> {
    if level > 3 {
        report.fail();
        return Err(Status::LOAD_ERROR);
    }

    let src_entries = table_entries(src_table);
    let dst_entries = table_entries_mut(dst_table);
    dst_entries.copy_from_slice(src_entries);

    if level == 3 {
        return Ok(());
    }

    for entry in dst_entries.iter_mut() {
        if !descriptor_valid(*entry) || !is_table_descriptor(*entry, level) {
            continue;
        }

        let src_child = descriptor_address(*entry);
        let dst_child = allocate_table_page(max_physical_address)?;
        match report.push_page(dst_child) {
            PageTablePageInsert::Inserted => {}
            PageTablePageInsert::AlreadyPresent => {
                report.fail();
                return Err(Status::LOAD_ERROR);
            }
            PageTablePageInsert::Failed => return Err(Status::LOAD_ERROR),
        }
        clone_table(
            dst_child,
            src_child,
            level + 1,
            max_physical_address,
            report,
        )?;
        *entry = descriptor_with_address(*entry, dst_child);
    }

    Ok(())
}

fn allocate_table_page(max_physical_address: u64) -> Result<u64, Status> {
    let page = boot::allocate_pages(
        AllocateType::MaxAddress(max_physical_address),
        MemoryType::LOADER_DATA,
        1,
    )
    .map_err(|err| err.status())?;
    let address = page.as_ptr() as u64;
    unsafe {
        ptr::write_bytes(address as *mut u8, 0, PAGE_SIZE_4K as usize);
    }
    Ok(address)
}

fn table_entries(table: u64) -> &'static [u64] {
    unsafe { slice::from_raw_parts(table as *const u64, ENTRIES_PER_TABLE) }
}

fn table_entries_mut(table: u64) -> &'static mut [u64] {
    unsafe { slice::from_raw_parts_mut(table as *mut u64, ENTRIES_PER_TABLE) }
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

const fn descriptor_with_address(descriptor: u64, address: u64) -> u64 {
    address | (descriptor & !PAGE_TABLE_ADDRESS_MASK) | DESCRIPTOR_VALID_BIT
}

#[cfg(test)]
mod tests {
    use super::{
        descriptor_address, descriptor_valid, descriptor_with_address, is_table_descriptor,
        mask_ttbr0_root, root_level, DESCRIPTOR_TABLE_OR_PAGE_BIT, DESCRIPTOR_VALID_BIT,
        TCR_TG0_4KIB,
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

    #[test]
    fn rewrites_descriptor_address_and_keeps_flags() {
        let descriptor = DESCRIPTOR_VALID_BIT | DESCRIPTOR_TABLE_OR_PAGE_BIT | 0x1234_5000;

        assert_eq!(
            descriptor_with_address(descriptor, 0xabcd_e000),
            DESCRIPTOR_VALID_BIT | DESCRIPTOR_TABLE_OR_PAGE_BIT | 0x0000_0000_abcd_e000
        );
    }
}

impl KernelEntry for Aarch64 {
    fn enter_kernel(entry: u64, boot_info: *const BootInfo, page_tables: &PageTableReport) -> ! {
        if page_tables.root == 0 {
            loop {
                core::hint::spin_loop();
            }
        }
        let ttbr0 = page_tables.root | (read_ttbr0_el1() & TTBR0_EL1_METADATA_MASK);
        unsafe {
            asm!(
                "dsb ishst",
                "msr ttbr0_el1, {ttbr0}",
                "isb",
                "tlbi vmalle1",
                "dsb ish",
                "isb",
                "br {entry}",
                entry = in(reg) entry,
                ttbr0 = in(reg) ttbr0,
                in("x0") boot_info,
                options(noreturn, nostack)
            );
        }
    }
}

impl super::Arch for Aarch64 {}
