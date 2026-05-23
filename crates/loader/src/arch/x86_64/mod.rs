use core::arch::asm;

use epitaph_boot::{BootInfo, PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED};
use uefi::cstr16;

use super::{BootImage, KernelEntry, PageTableReport, PageTableReporting};

const PAGE_SIZE_4K: u64 = 4096;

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

        PageTableReport::with_page(
            root,
            PAGE_SIZE_4K,
            PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
        )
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

const fn mask_cr3_root(cr3: u64) -> u64 {
    cr3 & !(PAGE_SIZE_4K - 1)
}

#[cfg(test)]
mod tests {
    use super::mask_cr3_root;

    #[test]
    fn mask_cr3_root_clears_metadata_bits() {
        assert_eq!(mask_cr3_root(0x1234_5000), 0x1234_5000);
        assert_eq!(mask_cr3_root(0x1234_5abc), 0x1234_5000);
    }
}
