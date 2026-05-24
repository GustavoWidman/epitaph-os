use epitaph_boot::{BootInfo, PAGE_TABLE_OWNERSHIP_UNKNOWN};
use uefi::Status;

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

pub(crate) trait LoaderPageTables {
    fn build_kernel_page_tables<'a>(
        max_physical_address: u64,
        page_storage: &'a mut [u64],
    ) -> Result<PageTableReport<'a>, Status>;
}

pub(crate) trait KernelEntry {
    fn enter_kernel(entry: u64, boot_info: *const BootInfo, page_tables: &PageTableReport<'_>)
        -> !;
}

pub(crate) trait Arch: BootImage + LoaderPageTables + KernelEntry {
    fn file_buffer_max_address() -> u64 {
        <Self as BootImage>::file_buffer_max_address()
    }

    fn kernel_path() -> &'static uefi::CStr16 {
        <Self as BootImage>::kernel_path()
    }

    fn build_kernel_page_tables<'a>(
        max_physical_address: u64,
        page_storage: &'a mut [u64],
    ) -> Result<PageTableReport<'a>, Status> {
        <Self as LoaderPageTables>::build_kernel_page_tables(max_physical_address, page_storage)
    }

    fn enter_kernel(
        entry: u64,
        boot_info: *const BootInfo,
        page_tables: &PageTableReport<'_>,
    ) -> ! {
        <Self as KernelEntry>::enter_kernel(entry, boot_info, page_tables)
    }
}

pub(crate) const MAX_PAGE_TABLE_REPORT_PAGES: usize = 4096;

pub(crate) enum PageTablePageInsert {
    Inserted,
    AlreadyPresent,
    Failed,
}

pub(crate) struct PageTableReport<'a> {
    pub root: u64,
    pages: &'a mut [u64],
    pages_len: usize,
    pub page_size: u64,
    pub ownership: u32,
    failed: bool,
}

impl<'a> PageTableReport<'a> {
    pub fn new(root: u64, page_size: u64, ownership: u32, pages: &'a mut [u64]) -> Self {
        let mut report = Self {
            root,
            pages,
            pages_len: 0,
            page_size,
            ownership,
            failed: false,
        };
        report.push_page(root);
        report
    }

    pub fn push_page(&mut self, page: u64) -> PageTablePageInsert {
        if self.failed || page == 0 {
            return PageTablePageInsert::Failed;
        }
        if self.pages().contains(&page) {
            return PageTablePageInsert::AlreadyPresent;
        }
        if self.pages_len == self.pages.len() {
            self.fail();
            return PageTablePageInsert::Failed;
        }

        self.pages[self.pages_len] = page;
        self.pages_len += 1;
        PageTablePageInsert::Inserted
    }

    pub fn fail(&mut self) {
        self.root = 0;
        self.pages_len = 0;
        self.page_size = 0;
        self.ownership = PAGE_TABLE_OWNERSHIP_UNKNOWN;
        self.failed = true;
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn pages(&self) -> &[u64] {
        &self.pages[..self.pages_len]
    }
}

#[cfg(test)]
mod tests {
    use super::{PageTablePageInsert, PageTableReport};

    #[test]
    fn deduplicates_pages() {
        let mut pages = [0; super::MAX_PAGE_TABLE_REPORT_PAGES];
        let mut report = PageTableReport::new(0x1000, 4096, 1, &mut pages);

        assert!(matches!(
            report.push_page(0x1000),
            PageTablePageInsert::AlreadyPresent
        ));
        assert!(matches!(
            report.push_page(0x2000),
            PageTablePageInsert::Inserted
        ));
        assert!(matches!(
            report.push_page(0x2000),
            PageTablePageInsert::AlreadyPresent
        ));
        assert_eq!(report.pages(), &[0x1000, 0x2000]);
    }

    #[test]
    fn fail_resets_to_unknown() {
        let mut pages = [0; super::MAX_PAGE_TABLE_REPORT_PAGES];
        let mut report = PageTableReport::new(0x1000, 4096, 1, &mut pages);
        report.fail();

        assert_eq!(report.root, 0);
        assert!(report.pages().is_empty());
        assert_eq!(report.page_size, 0);
        assert_eq!(report.ownership, PAGE_TABLE_OWNERSHIP_UNKNOWN);
    }

    #[test]
    fn overflow_fails_closed() {
        let mut pages = [0; super::MAX_PAGE_TABLE_REPORT_PAGES];
        let mut report = PageTableReport::new(0x1000, 4096, 1, &mut pages);
        for index in 1..super::MAX_PAGE_TABLE_REPORT_PAGES {
            assert!(matches!(
                report.push_page(((index + 1) as u64) << 12),
                PageTablePageInsert::Inserted
            ));
        }

        assert!(matches!(
            report.push_page(0xdead_0000),
            PageTablePageInsert::Failed
        ));
        assert_eq!(report.root, 0);
        assert!(report.pages().is_empty());
        assert_eq!(report.page_size, 0);
        assert_eq!(report.ownership, PAGE_TABLE_OWNERSHIP_UNKNOWN);
        assert!(report.failed());
    }
}
