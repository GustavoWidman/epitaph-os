use epitaph_boot::BootInfo;
use uefi::cstr16;

use super::{BootImage, KernelEntry, PageTableReport, PageTableReporting};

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
        PageTableReport::unknown()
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
