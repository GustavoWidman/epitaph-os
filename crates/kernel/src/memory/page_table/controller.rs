use super::{
    map_page_for_arch, unmap_page_for_arch, BootPageTableGraph, BootPageTables,
    FirmwareReservedActiveTables, LoaderOwnedActiveTables, LoaderOwnedInactiveTables, MapError,
    MapFlags, MapFlush, PageTableKind, PageTableReport, PageTableRoot, UnknownPageTables,
    UnmapError, UnmapFlush,
};
use crate::{
    arch::{contract::Arch, CurrentArch},
    memory::{
        physical::PhysicalAddress,
        vm::{PageSize, VirtualPage},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelPageTables {
    graph: BootPageTableGraph,
}

impl KernelPageTables {
    pub const fn from_loader_owned_active(tables: LoaderOwnedActiveTables) -> Self {
        Self::from_graph(tables.graph())
    }

    pub const fn from_loader_owned_inactive(tables: LoaderOwnedInactiveTables) -> Self {
        Self::from_graph(tables.graph())
    }

    pub const fn try_from_boot(tables: BootPageTables) -> Result<Self, KernelPageTablesError> {
        match tables {
            BootPageTables::LoaderOwnedActive(tables) => Ok(Self::from_loader_owned_active(tables)),
            BootPageTables::LoaderOwnedInactive(tables) => {
                Ok(Self::from_loader_owned_inactive(tables))
            }
            BootPageTables::Unknown(tables) => Err(KernelPageTablesError::from_unknown(tables)),
            BootPageTables::FirmwareReservedActive(tables) => {
                Err(KernelPageTablesError::from_firmware_reserved(tables))
            }
        }
    }

    const fn from_graph(graph: BootPageTableGraph) -> Self {
        Self { graph }
    }

    pub const fn root(self) -> PageTableRoot {
        self.graph.root()
    }

    pub const fn page_count(self) -> usize {
        self.graph.page_count()
    }

    pub const fn page_size(self) -> PageSize {
        self.graph.page_size()
    }

    pub fn frames(self) -> &'static [u64] {
        self.graph.frames()
    }

    pub const fn kind(self) -> PageTableKind {
        self.graph.kind()
    }

    pub const fn report(self) -> PageTableReport {
        PageTableReport::from_graph(self.graph)
    }

    /// # Safety
    ///
    /// The page-table graph and any PMM-allocated table frames must be writable through their physical addresses.
    pub unsafe fn map_page_for<A: Arch>(
        &mut self,
        page: VirtualPage,
        frame: PhysicalAddress,
        flags: MapFlags,
    ) -> Result<MapFlush, MapError> {
        unsafe { map_page_for_arch::<A>(self.root(), page, frame, flags) }
    }

    /// # Safety
    ///
    /// The page-table graph and any PMM-allocated table frames must be writable through their physical addresses.
    pub unsafe fn map_page(
        &mut self,
        page: VirtualPage,
        frame: PhysicalAddress,
        flags: MapFlags,
    ) -> Result<MapFlush, MapError> {
        unsafe { self.map_page_for::<CurrentArch>(page, frame, flags) }
    }

    /// # Safety
    ///
    /// The page-table graph and any traversed table frames must be readable and writable through their physical addresses.
    pub unsafe fn unmap_page_for<A: Arch>(
        &mut self,
        page: VirtualPage,
    ) -> Result<(PhysicalAddress, UnmapFlush), UnmapError> {
        unsafe { unmap_page_for_arch::<A>(self.root(), page) }
    }

    /// # Safety
    ///
    /// The page-table graph and any traversed table frames must be readable and writable through their physical addresses.
    pub unsafe fn unmap_page(
        &mut self,
        page: VirtualPage,
    ) -> Result<(PhysicalAddress, UnmapFlush), UnmapError> {
        unsafe { self.unmap_page_for::<CurrentArch>(page) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelPageTablesError {
    kind: PageTableKind,
    report: PageTableReport,
}

impl KernelPageTablesError {
    const fn from_unknown(tables: UnknownPageTables) -> Self {
        Self {
            kind: PageTableKind::Unknown,
            report: tables.report(),
        }
    }

    const fn from_firmware_reserved(tables: FirmwareReservedActiveTables) -> Self {
        Self {
            kind: PageTableKind::FirmwareReserved,
            report: tables.report(),
        }
    }

    pub const fn kind(self) -> PageTableKind {
        self.kind
    }

    pub const fn report(self) -> PageTableReport {
        self.report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{memory::physical::PhysicalAddress, memory::vm::PageSize};
    use epitaph_boot::{
        BootInfo, PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
        PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED, PAGE_TABLE_OWNERSHIP_UNKNOWN,
    };

    use crate::arch::contract::mmu::TranslationState;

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
    fn accepts_loader_owned_active_tables() {
        let tables = BootPageTables::from_boot_info(
            &with_page_table_report(boot_info_with_ownership(
                PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
            )),
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x4000))),
        );

        let controller = KernelPageTables::try_from_boot(tables).unwrap();

        assert_eq!(controller.kind(), PageTableKind::KernelOwned);
        assert_eq!(controller.root().address().as_u64(), 0x4000);
        assert_eq!(controller.page_count(), 2);
        assert_eq!(controller.page_size(), PageSize::Size4KiB);
        assert_eq!(controller.frames(), &[0x4000, 0x5000]);
        assert_eq!(controller.report().root(), Some(controller.root()));
    }

    #[test]
    fn accepts_loader_owned_inactive_tables() {
        let tables = BootPageTables::from_boot_info(
            &with_page_table_report(boot_info_with_ownership(
                PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
            )),
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x8000))),
        );

        let controller = KernelPageTables::try_from_boot(tables).unwrap();

        assert_eq!(controller.kind(), PageTableKind::KernelOwned);
        assert_eq!(controller.page_count(), 2);
    }

    #[test]
    fn refuses_unknown_tables() {
        let tables = BootPageTables::from_boot_info(
            &boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_UNKNOWN),
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x4000))),
        );

        let error = KernelPageTables::try_from_boot(tables).unwrap_err();

        assert_eq!(error.kind(), PageTableKind::Unknown);
        assert_eq!(error.report().root(), None);
        assert_eq!(error.report().page_count(), None);
    }

    #[test]
    fn refuses_firmware_reserved_tables() {
        let tables = BootPageTables::from_boot_info(
            &with_page_table_report(boot_info_with_ownership(
                PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
            )),
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x4000))),
        );

        let error = KernelPageTables::try_from_boot(tables).unwrap_err();

        assert_eq!(error.kind(), PageTableKind::FirmwareReserved);
        assert_eq!(error.report().root().unwrap().address().as_u64(), 0x4000);
        assert_eq!(error.report().page_count(), Some(2));
    }
}
