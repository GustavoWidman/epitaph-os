use crate::{
    arch::{contract::mmu::TranslationState, Arch},
    memory::page_table::{PageTableOwnership, PageTableOwnershipKind},
    test::{write_event, KernelTest, TestStatus},
};
use epitaph_boot::BootInfo;

pub(crate) struct PageTablesTest;

impl KernelTest for PageTablesTest {
    fn name(&self) -> &'static str {
        "page_tables"
    }

    fn run(&self, boot_info: &BootInfo) -> TestStatus {
        let translation_state = crate::arch::CurrentArch::mmu().translation_state();
        let ownership = PageTableOwnership::from_boot_info(boot_info, translation_state);

        if self.refuses_mutation(ownership, translation_state) {
            write_event(self.name(), "marker");
            self.write_refused_marker(ownership, boot_info);
            TestStatus::Passed
        } else {
            self.write_error_marker(ownership, boot_info);
            TestStatus::Failed
        }
    }
}

impl PageTablesTest {
    fn refuses_mutation(
        &self,
        ownership: PageTableOwnership,
        translation_state: TranslationState,
    ) -> bool {
        !ownership.is_safe_to_mutate() && translation_state.has_active_root()
    }

    fn write_refused_marker(&self, ownership: PageTableOwnership, boot_info: &BootInfo) {
        crate::arch::CurrentArch::serial().write_str("Epitaph page tables ownership=");
        self.write_kind(ownership.kind());
        crate::arch::CurrentArch::serial().write_str(" pages=");
        crate::write_usize(boot_info.page_table_pages_len);
        crate::arch::CurrentArch::serial().write_str(" mutate=refused\r\n");
    }

    fn write_error_marker(&self, ownership: PageTableOwnership, boot_info: &BootInfo) {
        crate::arch::CurrentArch::serial().write_str("Epitaph page tables ownership=");
        self.write_kind(ownership.kind());
        crate::arch::CurrentArch::serial().write_str(" pages=");
        crate::write_usize(boot_info.page_table_pages_len);
        crate::arch::CurrentArch::serial().write_str(" mutate=err\r\n");
    }

    fn write_kind(&self, kind: PageTableOwnershipKind) {
        let label = match kind {
            PageTableOwnershipKind::Unknown => "unknown",
            PageTableOwnershipKind::FirmwareActiveReserved => "firmware-reserved",
            PageTableOwnershipKind::LoaderBuiltKernelOwned => "kernel-owned",
        };
        crate::arch::CurrentArch::serial().write_str(label);
    }
}
