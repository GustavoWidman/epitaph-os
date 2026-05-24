use core::{arch::asm, ptr, slice};

use epitaph_boot::{BootInfo, PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED};
use uefi::{
    boot::{self, AllocateType, MemoryType},
    cstr16, Status,
};

use super::{BootImage, KernelEntry, LoaderPageTables, PageTablePageInsert, PageTableReport};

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

impl LoaderPageTables for X86_64 {
    fn build_kernel_page_tables<'a>(
        max_physical_address: u64,
        page_storage: &'a mut [u64],
    ) -> Result<PageTableReport<'a>, Status> {
        let root = allocate_table_page(max_physical_address)?;
        let mut report = PageTableReport::new(
            root,
            PAGE_SIZE_4K,
            PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
            page_storage,
        );
        clone_table(
            root,
            active_root_page(),
            active_root_level(),
            max_physical_address,
            &mut report,
        )?;
        if report.failed() {
            return Err(Status::LOAD_ERROR);
        }
        Ok(report)
    }
}

impl KernelEntry for X86_64 {
    fn enter_kernel(entry: u64, boot_info: *const BootInfo, page_tables: &PageTableReport) -> ! {
        if page_tables.root == 0 {
            loop {
                core::hint::spin_loop();
            }
        }
        let entry_fn: unsafe extern "sysv64" fn(*const BootInfo) -> ! =
            unsafe { core::mem::transmute(entry as usize) };
        write_cr3(page_tables.root);
        unsafe { entry_fn(boot_info) }
    }
}

impl super::Arch for X86_64 {}

fn clone_table(
    dst_table: u64,
    src_table: u64,
    level: usize,
    max_physical_address: u64,
    report: &mut PageTableReport,
) -> Result<(), Status> {
    if level == 0 {
        report.fail();
        return Err(Status::LOAD_ERROR);
    }

    let src_entries = table_entries(src_table);
    let dst_entries = table_entries_mut(dst_table);
    dst_entries.copy_from_slice(src_entries);

    if level <= 1 {
        return Ok(());
    }

    for entry in dst_entries.iter_mut() {
        if !entry_present(*entry) || is_leaf_entry(*entry, level) {
            continue;
        }

        let src_child = entry_address(*entry);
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
            level - 1,
            max_physical_address,
            report,
        )?;
        *entry = table_entry_with_flags(*entry, dst_child);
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
    mask_cr3_root(read_cr3())
}

fn read_cr3() -> u64 {
    let cr3: u64;
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3
}

fn write_cr3(root: u64) {
    unsafe {
        asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
    }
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

const fn table_entry_with_flags(entry: u64, child: u64) -> u64 {
    child | (entry & !PAGE_TABLE_ADDRESS_MASK)
}

#[cfg(test)]
mod tests {
    use super::{
        entry_address, entry_present, is_leaf_entry, mask_cr3_root, root_level,
        table_entry_with_flags, CR4_LA57_BIT, ENTRY_PRESENT_BIT, ENTRY_PS_BIT,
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

    #[test]
    fn rewrites_table_entry_address_and_keeps_flags() {
        let writable_bit = 1 << 1;
        let entry = ENTRY_PRESENT_BIT | writable_bit | 0x1234_5000;
        let readonly_entry = ENTRY_PRESENT_BIT | 0x1234_5000;

        assert_eq!(
            table_entry_with_flags(entry, 0xabcd_e000),
            ENTRY_PRESENT_BIT | writable_bit | 0xabcd_e000
        );
        assert_eq!(
            table_entry_with_flags(readonly_entry, 0xabcd_e000),
            ENTRY_PRESENT_BIT | 0xabcd_e000
        );
    }
}
