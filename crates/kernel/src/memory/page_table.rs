mod controller;
mod graph;
mod mapper;
mod state;

use epitaph_boot::BootInfo;

use crate::arch::contract::mmu::TranslationState;

pub use crate::memory::vm::PageTableRoot;
pub use controller::{KernelPageTables, KernelPageTablesError};
pub use graph::{BootPageTableGraph, BootPageTableGraphError};
pub(crate) use mapper::{map_page_for_arch, unmap_page_for_arch};
pub use mapper::{MapError, MapFlags, MapFlush, UnmapError, UnmapFlush};
pub use state::{
    BootPageTables, FirmwareReservedActiveTables, LoaderOwnedActiveTables,
    LoaderOwnedInactiveTables, PageTableMutation, UnknownPageTables,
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
    const fn empty() -> Self {
        Self::new(None, None)
    }

    const fn new(root: Option<PageTableRoot>, page_count: Option<usize>) -> Self {
        Self { root, page_count }
    }

    pub const fn from_graph(graph: BootPageTableGraph) -> Self {
        Self::new(Some(graph.root()), Some(graph.page_count()))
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
    let graph = match BootPageTableGraph::from_boot_info(boot_info) {
        Ok(Some(graph)) => graph,
        Ok(None) | Err(_) => {
            return BootPageTables::Unknown(UnknownPageTables::new(PageTableReport::empty()));
        }
    };

    match graph.kind() {
        PageTableKind::FirmwareReserved => {
            BootPageTables::FirmwareReservedActive(FirmwareReservedActiveTables::new(graph))
        }
        PageTableKind::KernelOwned => {
            if translation_state.root_table == Some(graph.root()) {
                BootPageTables::LoaderOwnedActive(LoaderOwnedActiveTables::new(graph))
            } else {
                BootPageTables::LoaderOwnedInactive(LoaderOwnedInactiveTables::new(graph))
            }
        }
        PageTableKind::Unknown => {
            BootPageTables::Unknown(UnknownPageTables::new(PageTableReport::from_graph(graph)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{memory::physical::PhysicalAddress, memory::vm::PageSize};
    use epitaph_boot::{
        PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
        PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED, PAGE_TABLE_OWNERSHIP_UNKNOWN,
    };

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
        assert_eq!(tables.root().unwrap().address().as_u64(), 0x4000);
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
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x8000))),
        );

        assert!(matches!(tables, BootPageTables::LoaderOwnedInactive(_)));
        assert_eq!(tables.kind(), PageTableKind::KernelOwned);
        assert_eq!(tables.mutation(), PageTableMutation::Allowed);
        assert_eq!(tables.root().unwrap().address().as_u64(), 0x4000);
    }

    #[test]
    fn loader_owned_tables_stay_active_when_root_matches_even_if_translation_is_disabled() {
        let boot_info = with_page_table_report(boot_info_with_ownership(
            PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
        ));
        let tables = BootPageTables::from_boot_info(
            &boot_info,
            TranslationState::with_root_table(false, Some(PhysicalAddress::new(0x4000))),
        );

        assert!(matches!(tables, BootPageTables::LoaderOwnedActive(_)));
        assert_eq!(tables.mutation(), PageTableMutation::Refused);
    }

    #[test]
    fn malformed_known_handoff_reports_unknown_without_page_counts() {
        let tables = BootPageTables::from_boot_info(
            &boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED),
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x4000))),
        );

        assert!(matches!(tables, BootPageTables::Unknown(_)));
        assert_eq!(tables.kind(), PageTableKind::Unknown);
        assert_eq!(tables.root(), None);
        assert_eq!(tables.page_count(), None);
        assert_eq!(tables.mutation(), PageTableMutation::Refused);
    }
}
