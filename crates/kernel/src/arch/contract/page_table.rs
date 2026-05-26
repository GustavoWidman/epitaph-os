use crate::memory::{
    page_table::{MapError, MapFlags},
    physical::PhysicalAddress,
    pmm::PhysicalMemory,
    vm::{PageTableRoot, VirtualPage},
};

pub trait PageTable {
    /// # Safety
    ///
    /// The page-table root and any PMM-allocated table frames must be writable through their physical addresses.
    unsafe fn map_page(
        self,
        root: PageTableRoot,
        page: VirtualPage,
        frame: PhysicalAddress,
        flags: MapFlags,
        physical_memory: PhysicalMemory,
    ) -> Result<(), MapError>;

    fn flush_page(self, page: VirtualPage);
}
