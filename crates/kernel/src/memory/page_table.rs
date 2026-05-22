use epitaph_boot::{
    BootInfo, PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
    PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED, PAGE_TABLE_OWNERSHIP_UNKNOWN,
};

use crate::{
    arch::contract::mmu::TranslationState,
    memory::{physical::PhysicalAddress, vm::PageSize},
};

pub use crate::memory::vm::PageTableRoot;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageTableOwnershipKind {
    Unknown,
    FirmwareActiveReserved,
    LoaderBuiltKernelOwned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageTableOwnership {
    kind: PageTableOwnershipKind,
    root: Option<PageTableRoot>,
    translation_state: TranslationState,
}

impl PageTableOwnership {
    pub fn from_boot_info(boot_info: &BootInfo, translation_state: TranslationState) -> Self {
        Self {
            kind: ownership_kind(boot_info.page_table_ownership),
            root: page_table_root(boot_info),
            translation_state,
        }
    }

    pub const fn kind(self) -> PageTableOwnershipKind {
        self.kind
    }

    pub const fn root(self) -> Option<PageTableRoot> {
        self.root
    }

    pub fn is_safe_to_mutate(self) -> bool {
        match self.kind {
            PageTableOwnershipKind::Unknown => false,
            PageTableOwnershipKind::FirmwareActiveReserved => false,
            PageTableOwnershipKind::LoaderBuiltKernelOwned => match self.root {
                Some(root) if root.is_valid() => !self.translation_state.enabled,
                _ => false,
            },
        }
    }
}

const fn ownership_kind(raw: u32) -> PageTableOwnershipKind {
    match raw {
        PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED => {
            PageTableOwnershipKind::FirmwareActiveReserved
        }
        PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED => {
            PageTableOwnershipKind::LoaderBuiltKernelOwned
        }
        PAGE_TABLE_OWNERSHIP_UNKNOWN => PageTableOwnershipKind::Unknown,
        _ => PageTableOwnershipKind::Unknown,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn boot_info_with_ownership(ownership: u32) -> BootInfo {
        BootInfo {
            version: epitaph_boot::BOOT_INFO_VERSION,
            page_table_ownership: ownership,
            ..BootInfo::default()
        }
    }

    #[test]
    fn unknown_ownership_is_not_safe_to_mutate() {
        let ownership = PageTableOwnership::from_boot_info(
            &boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_UNKNOWN),
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x4000))),
        );

        assert_eq!(ownership.kind(), PageTableOwnershipKind::Unknown);
        assert!(!ownership.is_safe_to_mutate());
    }

    #[test]
    fn firmware_reserved_ownership_is_not_safe_to_mutate() {
        let mut boot_info = boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED);
        boot_info.page_table_root = 0x4000;
        boot_info.page_table_page_size = PageSize::Size4KiB.bytes();
        let ownership = PageTableOwnership::from_boot_info(
            &boot_info,
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x4000))),
        );

        assert_eq!(
            ownership.kind(),
            PageTableOwnershipKind::FirmwareActiveReserved
        );
        assert!(!ownership.is_safe_to_mutate());
    }

    #[test]
    fn loader_owned_active_root_is_not_safe_to_mutate() {
        let mut boot_info =
            boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED);
        boot_info.page_table_root = 0x4000;
        boot_info.page_table_page_size = PageSize::Size4KiB.bytes();

        let ownership = PageTableOwnership::from_boot_info(
            &boot_info,
            TranslationState::with_root_table(true, Some(PhysicalAddress::new(0x4000))),
        );

        assert!(!ownership.is_safe_to_mutate());
    }

    #[test]
    fn loader_owned_inactive_root_is_safe_to_mutate() {
        let mut boot_info =
            boot_info_with_ownership(PAGE_TABLE_OWNERSHIP_LOADER_BUILT_KERNEL_OWNED);
        boot_info.page_table_root = 0x4000;
        boot_info.page_table_page_size = PageSize::Size4KiB.bytes();

        let ownership = PageTableOwnership::from_boot_info(
            &boot_info,
            TranslationState::with_root_table(false, None),
        );

        assert!(ownership.is_safe_to_mutate());
    }
}
