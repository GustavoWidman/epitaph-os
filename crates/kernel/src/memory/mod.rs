use epitaph_boot::BootInfo;

pub mod allocation_context;
pub mod heap;
pub mod page_table;
pub mod physical;
pub mod pmm;
#[path = "virtual.rs"]
pub mod vm;

pub fn reserved_boot_frames(boot_info: &BootInfo) -> Result<&'static [u64], pmm::GlobalInitError> {
    match page_table::BootPageTableGraph::from_boot_info(boot_info) {
        Ok(Some(graph)) => Ok(graph.frames()),
        Ok(None) => Ok(&[]),
        Err(_) => Err(pmm::GlobalInitError::InvalidMemoryMap),
    }
}
