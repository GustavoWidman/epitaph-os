use core::mem;

use epitaph_boot::{
    BootInfo, PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
    PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
};

use crate::memory::{physical::PhysicalAddress, vm::PageSize};

use super::PageTableKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootPageTableGraphError {
    Invalid,
    AddressOverflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootPageTableGraph {
    root: super::PageTableRoot,
    frames_ptr: usize,
    frames_len: usize,
    page_size: PageSize,
    kind: PageTableKind,
}

impl BootPageTableGraph {
    pub fn from_boot_info(boot_info: &BootInfo) -> Result<Option<Self>, BootPageTableGraphError> {
        if (boot_info.page_table_pages_ptr == 0) != (boot_info.page_table_pages_len == 0) {
            return Err(BootPageTableGraphError::Invalid);
        }

        let kind = page_table_kind(boot_info.page_table_ownership);
        if boot_info.page_table_pages_ptr == 0 {
            if boot_info.page_table_root != 0 || kind != PageTableKind::Unknown {
                return Err(BootPageTableGraphError::Invalid);
            }
            return Ok(None);
        }

        if boot_info.page_table_root == 0
            || boot_info.page_table_page_size != PageSize::Size4KiB.bytes()
            || !PhysicalAddress::new(boot_info.page_table_root).is_page_aligned()
            || !boot_info
                .page_table_pages_ptr
                .is_multiple_of(mem::align_of::<u64>())
        {
            return Err(BootPageTableGraphError::Invalid);
        }

        let bytes = boot_info
            .page_table_pages_len
            .checked_mul(mem::size_of::<u64>())
            .ok_or(BootPageTableGraphError::AddressOverflow)?;
        let end = boot_info
            .page_table_pages_ptr
            .checked_add(bytes)
            .ok_or(BootPageTableGraphError::AddressOverflow)?;
        if end <= boot_info.page_table_pages_ptr {
            return Err(BootPageTableGraphError::Invalid);
        }

        let root = super::PageTableRoot::new(
            PhysicalAddress::new(boot_info.page_table_root),
            PageSize::Size4KiB,
        );
        if !root.is_valid() {
            return Err(BootPageTableGraphError::Invalid);
        }

        let graph = Self {
            root,
            frames_ptr: boot_info.page_table_pages_ptr,
            frames_len: boot_info.page_table_pages_len,
            page_size: PageSize::Size4KiB,
            kind,
        };

        let frames = graph.frames();
        if !frames.contains(&graph.root.address().as_u64()) {
            return Err(BootPageTableGraphError::Invalid);
        }
        for (index, frame) in frames.iter().enumerate() {
            if !PhysicalAddress::new(*frame).is_page_aligned() {
                return Err(BootPageTableGraphError::Invalid);
            }
            if frames[index + 1..].contains(frame) {
                return Err(BootPageTableGraphError::Invalid);
            }
        }

        Ok(Some(graph))
    }

    pub const fn root(self) -> super::PageTableRoot {
        self.root
    }

    pub fn frames(self) -> &'static [u64] {
        if self.frames_len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.frames_ptr as *const u64, self.frames_len) }
        }
    }

    pub const fn page_count(self) -> usize {
        self.frames_len
    }

    pub const fn page_size(self) -> PageSize {
        self.page_size
    }

    pub const fn kind(self) -> PageTableKind {
        self.kind
    }
}

const fn page_table_kind(ownership: u32) -> PageTableKind {
    match ownership {
        PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED => PageTableKind::FirmwareReserved,
        PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED => PageTableKind::KernelOwned,
        _ => PageTableKind::Unknown,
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

    fn with_graph(mut boot_info: BootInfo) -> BootInfo {
        static PAGE_TABLE_PAGES: [u64; 2] = [0x4000, 0x5000];

        boot_info.page_table_root = PAGE_TABLE_PAGES[0];
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PageSize::Size4KiB.bytes();
        boot_info
    }

    #[test]
    fn parses_loader_owned_graph() {
        let graph = BootPageTableGraph::from_boot_info(&with_graph(boot_info_with_ownership(
            PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
        )))
        .unwrap()
        .unwrap();

        assert_eq!(graph.root().address().as_u64(), 0x4000);
        assert_eq!(graph.page_count(), 2);
        assert_eq!(graph.page_size(), PageSize::Size4KiB);
        assert_eq!(graph.kind(), PageTableKind::KernelOwned);
    }

    #[test]
    fn returns_none_when_unknown_boot_info_has_no_graph() {
        assert_eq!(
            BootPageTableGraph::from_boot_info(&boot_info_with_ownership(
                PAGE_TABLE_OWNERSHIP_UNKNOWN,
            ))
            .unwrap(),
            None
        );
    }

    #[test]
    fn rejects_known_ownership_without_graph() {
        assert_eq!(
            BootPageTableGraph::from_boot_info(&boot_info_with_ownership(
                PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED,
            ))
            .unwrap_err(),
            BootPageTableGraphError::Invalid
        );
    }

    #[test]
    fn rejects_graph_without_root_frame() {
        let page_table_pages = [0x5000_u64];
        let mut boot_info = boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_UNKNOWN);
        boot_info.page_table_root = 0x4000;
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize;
        boot_info.page_table_pages_len = page_table_pages.len();
        boot_info.page_table_page_size = PageSize::Size4KiB.bytes();

        assert_eq!(
            BootPageTableGraph::from_boot_info(&boot_info).unwrap_err(),
            BootPageTableGraphError::Invalid
        );
    }

    #[test]
    fn rejects_unaligned_page_list_pointer() {
        static PAGE_TABLE_PAGES: [u64; 1] = [0x4000];
        let mut boot_info = boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_UNKNOWN);
        boot_info.page_table_root = PAGE_TABLE_PAGES[0];
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize + 1;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PageSize::Size4KiB.bytes();

        assert_eq!(
            BootPageTableGraph::from_boot_info(&boot_info).unwrap_err(),
            BootPageTableGraphError::Invalid
        );
    }

    #[test]
    fn rejects_wrong_page_size() {
        static PAGE_TABLE_PAGES: [u64; 1] = [0x4000];
        let mut boot_info = boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_UNKNOWN);
        boot_info.page_table_root = PAGE_TABLE_PAGES[0];
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = 0x2000;

        assert_eq!(
            BootPageTableGraph::from_boot_info(&boot_info).unwrap_err(),
            BootPageTableGraphError::Invalid
        );
    }

    #[test]
    fn rejects_unaligned_root() {
        static PAGE_TABLE_PAGES: [u64; 1] = [0x4000];
        let mut boot_info = boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_UNKNOWN);
        boot_info.page_table_root = 0x4001;
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PageSize::Size4KiB.bytes();

        assert_eq!(
            BootPageTableGraph::from_boot_info(&boot_info).unwrap_err(),
            BootPageTableGraphError::Invalid
        );
    }
}
