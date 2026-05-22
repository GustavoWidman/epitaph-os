use epitaph_boot::PAGE_TABLE_OWNERSHIP_UNKNOWN;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
use self::aarch64 as backend;
#[cfg(target_arch = "x86_64")]
use self::x86_64 as backend;

pub(crate) struct Arch;

pub(crate) struct PageTableReport {
    pub root: u64,
    pub pages_ptr: usize,
    pub pages_len: usize,
    pub page_size: u64,
    pub ownership: u32,
}

impl PageTableReport {
    const fn unknown() -> Self {
        Self {
            root: 0,
            pages_ptr: 0,
            pages_len: 0,
            page_size: 0,
            ownership: PAGE_TABLE_OWNERSHIP_UNKNOWN,
        }
    }
}

pub(crate) trait PageTableReporter {
    fn report(&self) -> PageTableReport;
}

impl Arch {
    pub(crate) fn file_buffer_max_address() -> u64 {
        backend::file_buffer_max_address()
    }

    pub(crate) fn kernel_path() -> &'static uefi::CStr16 {
        backend::kernel_path()
    }

    pub(crate) fn page_table_report() -> PageTableReport {
        backend::page_tables().report()
    }

    pub(crate) fn enter_kernel(&self, entry: u64, boot_info: *const epitaph_boot::BootInfo) -> ! {
        backend::enter_kernel(entry, boot_info)
    }
}
