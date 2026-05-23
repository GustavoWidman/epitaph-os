use epitaph_boot::{BootInfo, PAGE_TABLE_OWNERSHIP_UNKNOWN};

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
pub(crate) type CurrentArch = aarch64::Aarch64;
#[cfg(target_arch = "x86_64")]
pub(crate) type CurrentArch = x86_64::X86_64;

pub(crate) trait BootImage {
    fn file_buffer_max_address() -> u64;
    fn kernel_path() -> &'static uefi::CStr16;
}

pub(crate) trait PageTableReporting {
    fn page_table_report() -> PageTableReport;
}

pub(crate) trait KernelEntry {
    fn enter_kernel(entry: u64, boot_info: *const BootInfo) -> !;
}

pub(crate) trait Arch: BootImage + PageTableReporting + KernelEntry {
    fn file_buffer_max_address() -> u64 {
        <Self as BootImage>::file_buffer_max_address()
    }

    fn kernel_path() -> &'static uefi::CStr16 {
        <Self as BootImage>::kernel_path()
    }

    fn page_table_report() -> PageTableReport {
        <Self as PageTableReporting>::page_table_report()
    }

    fn enter_kernel(entry: u64, boot_info: *const BootInfo) -> ! {
        <Self as KernelEntry>::enter_kernel(entry, boot_info)
    }
}

pub(crate) const MAX_PAGE_TABLE_REPORT_PAGES: usize = 1;

pub(crate) struct PageTableReport {
    pub root: u64,
    pages: [u64; MAX_PAGE_TABLE_REPORT_PAGES],
    pages_len: usize,
    pub page_size: u64,
    pub ownership: u32,
}

impl PageTableReport {
    pub const fn unknown() -> Self {
        Self {
            root: 0,
            pages: [0; MAX_PAGE_TABLE_REPORT_PAGES],
            pages_len: 0,
            page_size: 0,
            ownership: PAGE_TABLE_OWNERSHIP_UNKNOWN,
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn with_page(root: u64, page_size: u64, ownership: u32) -> Self {
        let mut pages = [0; MAX_PAGE_TABLE_REPORT_PAGES];
        pages[0] = root;
        Self {
            root,
            pages,
            pages_len: 1,
            page_size,
            ownership,
        }
    }

    pub fn pages(&self) -> &[u64] {
        &self.pages[..self.pages_len]
    }
}
