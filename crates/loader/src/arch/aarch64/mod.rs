use epitaph_boot::BootInfo;
use uefi::cstr16;

use super::{BootImage, KernelEntry, PageTableReport, PageTableReporting};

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
        PageTableReport::unknown()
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
