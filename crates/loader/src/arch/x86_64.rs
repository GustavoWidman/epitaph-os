use epitaph_boot::BootInfo;
use uefi::cstr16;

use super::{PageTableReport, PageTableReporter};

pub(super) fn file_buffer_max_address() -> u64 {
    0x0200_0000 - 1
}

pub(super) fn kernel_path() -> &'static uefi::CStr16 {
    cstr16!(r"\EFI\epitaph\kernel-x86_64.elf")
}

pub(super) struct PageTables;

impl PageTableReporter for PageTables {
    fn report(&self) -> PageTableReport {
        PageTableReport::unknown()
    }
}

pub(super) fn page_tables() -> PageTables {
    PageTables
}

pub(super) fn enter_kernel(entry: u64, boot_info: *const BootInfo) -> ! {
    let entry_fn: unsafe extern "sysv64" fn(*const BootInfo) -> ! =
        unsafe { core::mem::transmute(entry as usize) };
    unsafe { entry_fn(boot_info) }
}
