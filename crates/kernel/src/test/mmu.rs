use crate::{
    arch::contract::mmu::TranslationState,
    memory::physical::PAGE_SIZE,
    test::{write_event, KernelTest, TestStatus},
};

pub(crate) struct MmuTest;

impl KernelTest for MmuTest {
    fn name(&self) -> &'static str {
        "mmu"
    }

    fn run(&self) -> TestStatus {
        let state = crate::arch::Arch::mmu().translation_state();
        if self.has_active_translation(state) {
            write_event(self.name(), "marker");
            crate::arch::Arch::serial().write_str("Epitaph mmu smoke introspect=ok\r\n");
            TestStatus::Passed
        } else {
            crate::arch::Arch::serial().write_str("Epitaph mmu smoke introspect=err\r\n");
            TestStatus::Failed
        }
    }
}

impl MmuTest {
    fn has_active_translation(&self, state: TranslationState) -> bool {
        match state.root_table {
            Some(root_table) => {
                state.enabled
                    && root_table.as_u64() != 0
                    && root_table.as_u64() % PAGE_SIZE as u64 == 0
            }
            None => false,
        }
    }
}
