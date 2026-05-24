mod state;

use epitaph_boot::{
    BootInfo, PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
    PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
};

use crate::{
    arch::contract::mmu::TranslationState,
    memory::{physical::PhysicalAddress, vm::PageSize},
};

pub use crate::memory::vm::PageTableRoot;
pub use state::{BootPageTables, PageTableMutation};
use state::{
    FirmwareReservedActiveTables, LoaderOwnedActiveTables, LoaderOwnedInactiveTables,
    UnknownPageTables,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageTableKind {
    Unknown,
    FirmwareReserved,
    KernelOwned,
}

impl PageTableKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::FirmwareReserved => "firmware-reserved",
            Self::KernelOwned => "kernel-owned",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageTableReport {
    root: Option<PageTableRoot>,
    page_count: Option<usize>,
}

impl PageTableReport {
    const fn new(root: Option<PageTableRoot>, page_count: Option<usize>) -> Self {
        Self { root, page_count }
    }

    pub const fn root(self) -> Option<PageTableRoot> {
        self.root
    }

    pub const fn page_count(self) -> Option<usize> {
        self.page_count
    }
}

impl BootPageTables {
    pub fn from_boot_info(boot_info: &BootInfo, translation_state: TranslationState) -> Self {
        classify_page_tables(boot_info, translation_state)
    }

    pub const fn root(self) -> Option<PageTableRoot> {
        self.report().root()
    }

    pub const fn page_count(self) -> Option<usize> {
        self.report().page_count()
    }
}

fn classify_page_tables(
    boot_info: &BootInfo,
    translation_state: TranslationState,
) -> BootPageTables {
    let report = PageTableReport::new(page_table_root(boot_info), page_table_page_count(boot_info));

    match boot_info.page_table_ownership {
        PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED => match report.root() {
            Some(_) => {
                BootPageTables::FirmwareReservedActive(FirmwareReservedActiveTables::new(report))
            }
            None => BootPageTables::Unknown(UnknownPageTables::new(report)),
        },
        PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED => match report.root() {
            Some(_) if translation_state.has_active_root() => {
                BootPageTables::LoaderOwnedActive(LoaderOwnedActiveTables::new(report))
            }
            Some(_) => BootPageTables::LoaderOwnedInactive(LoaderOwnedInactiveTables::new(report)),
            None => BootPageTables::Unknown(UnknownPageTables::new(report)),
        },
        _ => BootPageTables::Unknown(UnknownPageTables::new(report)),
    }
}

fn page_table_root(boot_info: &BootInfo) -> Option<PageTableRoot> {
    if boot_info.page_table_root == 0
        || boot_info.page_table_page_size != PageSize::Size4KiB.bytes()
    {
        return None;
    }

    let root = PageTableRoot::new(
        PhysicalAddress::new(boot_info.page_table_root),
        PageSize::Size4KiB,
    );
    root.is_valid().then_some(root)
}

const fn page_table_page_count(boot_info: &BootInfo) -> Option<usize> {
    if boot_info.page_table_pages_ptr == 0 || boot_info.page_table_pages_len == 0 {
        None
    } else {
        Some(boot_info.page_table_pages_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use epitaph_boot::PAGE_TABLE_OWNERSHIP_UNKNOWN;

    fn boot_info_with_ownership(ownership: u32) -> BootInfo {
        BootInfo {
            version: epitaph_boot::BOOT_INFO_VERSION,
            page_table_ownership: ownership,
            ..BootInfo::default()
        }
    }

    fn with_page_table_report(mut boot_info: BootInfo) -> BootInfo {
        static PAGE_TABLE_PAGES: [u64; 2] = [0x4000, 0x5000];

        boot_info.page_table_root = PAGE_TABLE_PAGES[0];
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PageSize::Size4KiB.bytes();
        boot_info
    }

    #[test]
    fn unknown_page_tables_refuse_mutation() {
        let tables = BootPageTables::from_boot_info(
            &boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_UNKNOWN),
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x4000))),
        );

        assert!(matches!(tables, BootPageTables::Unknown(_)));
        assert_eq!(tables.kind(), PageTableKind::Unknown);
        assert_eq!(tables.mutation(), PageTableMutation::Refused);
        assert_eq!(tables.page_count(), None);
    }

    #[test]
    fn firmware_reserved_tables_report_reserved_kind() {
        let boot_info = with_page_table_report(boot_info_with_ownership(
            PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
        ));
        let tables = BootPageTables::from_boot_info(
            &boot_info,
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x4000))),
        );

        assert!(matches!(tables, BootPageTables::FirmwareReservedActive(_)));
        assert_eq!(tables.kind(), PageTableKind::FirmwareReserved);
        assert_eq!(tables.root(), page_table_root(&boot_info));
        assert_eq!(tables.page_count(), Some(2));
        assert_eq!(tables.mutation(), PageTableMutation::Refused);
    }

    #[test]
    fn loader_owned_active_tables_refuse_mutation() {
        let boot_info = with_page_table_report(boot_info_with_ownership(
            PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
        ));
        let tables = BootPageTables::from_boot_info(
            &boot_info,
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x4000))),
        );

        assert!(matches!(tables, BootPageTables::LoaderOwnedActive(_)));
        assert_eq!(tables.kind(), PageTableKind::KernelOwned);
        assert_eq!(tables.page_count(), Some(2));
        assert_eq!(tables.mutation(), PageTableMutation::Refused);
    }

    #[test]
    fn loader_owned_inactive_tables_allow_mutation() {
        let boot_info = with_page_table_report(boot_info_with_ownership(
            PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
        ));
        let tables = BootPageTables::from_boot_info(
            &boot_info,
            TranslationState::with_root_table(false, None),
        );

        assert!(matches!(tables, BootPageTables::LoaderOwnedInactive(_)));
        assert_eq!(tables.kind(), PageTableKind::KernelOwned);
        assert_eq!(tables.mutation(), PageTableMutation::Allowed);
        assert_eq!(tables.root(), page_table_root(&boot_info));
    }
}
