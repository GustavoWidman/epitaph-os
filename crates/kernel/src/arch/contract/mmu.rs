use crate::memory::physical::PhysicalAddress;

pub trait Mmu {
    fn translation_state(self) -> TranslationState;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranslationState {
    pub enabled: bool,
    pub root_table: Option<PhysicalAddress>,
}
