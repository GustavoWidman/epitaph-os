use crate::memory::{
    physical::PhysicalAddress,
    vm::{PageSize, PageTableRoot},
};

pub trait Mmu {
    fn translation_state(self) -> TranslationState;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranslationState {
    pub enabled: bool,
    pub root_table: Option<PageTableRoot>,
}

impl TranslationState {
    pub const fn with_root_table(enabled: bool, root_table: Option<PhysicalAddress>) -> Self {
        Self {
            enabled,
            root_table: match root_table {
                Some(address) => Some(PageTableRoot::new(address, PageSize::Size4KiB)),
                None => None,
            },
        }
    }

    pub const fn has_active_root(self) -> bool {
        self.enabled
            && match self.root_table {
                Some(root_table) => root_table.is_valid(),
                None => false,
            }
    }
}
