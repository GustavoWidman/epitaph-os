use crate::{
    arch::Arch,
    memory::page_table::{BootPageTables, PageTableMutation},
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
        let tables = BootPageTables::from_boot_info(boot_info, translation_state);

        if self.refuses_mutation(tables) {
            write_event(self.name(), "marker");
            self.write_refused_marker(tables);
            TestStatus::Passed
        } else {
            self.write_error_marker(tables);
            TestStatus::Failed
        }
    }
}

impl PageTablesTest {
    fn refuses_mutation(&self, tables: BootPageTables) -> bool {
        tables.mutation() == PageTableMutation::Refused
    }

    fn write_refused_marker(&self, tables: BootPageTables) {
        crate::arch::CurrentArch::serial().write_str("Epitaph page tables ownership=");
        crate::arch::CurrentArch::serial().write_str(tables.kind().label());
        crate::arch::CurrentArch::serial().write_str(" pages=");
        crate::write_usize(tables.page_count().unwrap_or(0));
        crate::arch::CurrentArch::serial().write_str(" mutate=");
        crate::arch::CurrentArch::serial().write_str(tables.mutation().label());
        crate::arch::CurrentArch::serial().write_str("\r\n");
    }

    fn write_error_marker(&self, tables: BootPageTables) {
        crate::arch::CurrentArch::serial().write_str("Epitaph page tables ownership=");
        crate::arch::CurrentArch::serial().write_str(tables.kind().label());
        crate::arch::CurrentArch::serial().write_str(" pages=");
        crate::write_usize(tables.page_count().unwrap_or(0));
        crate::arch::CurrentArch::serial().write_str(" mutate=err\r\n");
    }
}
