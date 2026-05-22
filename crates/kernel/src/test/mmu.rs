use crate::{
    arch::{contract::mmu::TranslationState, Arch},
    test::{write_event, KernelTest, TestStatus},
};

pub(crate) struct MmuTest;

impl KernelTest for MmuTest {
    fn name(&self) -> &'static str {
        "mmu"
    }

    fn run(&self, _boot_info: &epitaph_boot::BootInfo) -> TestStatus {
        let state = crate::arch::CurrentArch::mmu().translation_state();
        if self.has_active_translation(state) {
            write_event(self.name(), "marker");
            crate::arch::CurrentArch::serial().write_str("Epitaph mmu smoke introspect=ok\r\n");
            TestStatus::Passed
        } else {
            crate::arch::CurrentArch::serial().write_str("Epitaph mmu smoke introspect=err\r\n");
            TestStatus::Failed
        }
    }
}

impl MmuTest {
    fn has_active_translation(&self, state: TranslationState) -> bool {
        state.has_active_root()
    }
}
