use crate::{
    arch::Arch,
    test::{write_event, KernelTest, TestStatus},
};

pub(crate) struct VmTablesTest;

impl KernelTest for VmTablesTest {
    fn name(&self) -> &'static str {
        "vm_tables"
    }

    fn run(&self, _boot_info: &epitaph_boot::BootInfo) -> TestStatus {
        let state = crate::arch::CurrentArch::mmu().translation_state();
        if state.has_active_root() {
            write_event(self.name(), "marker");
            crate::arch::CurrentArch::serial().write_str("Epitaph vm tables introspect=ok\r\n");
            TestStatus::Passed
        } else {
            crate::arch::CurrentArch::serial().write_str("Epitaph vm tables introspect=err\r\n");
            TestStatus::Failed
        }
    }
}
