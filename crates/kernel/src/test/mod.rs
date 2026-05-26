mod alloc;
mod alloc_bench;
mod mmu;
mod page_tables;
mod pmm;
mod scratch_mapping;
mod vm_tables;

use self::{
    alloc::AllocTest, alloc_bench::AllocBenchTest, mmu::MmuTest, page_tables::PageTablesTest,
    pmm::PmmTest, scratch_mapping::ScratchMappingTest, vm_tables::VmTablesTest,
};
use crate::arch::Arch;
use epitaph_boot::BootInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TestStatus {
    Passed,
    Failed,
}

impl TestStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "ok",
            Self::Failed => "err",
        }
    }
}

pub(crate) trait KernelTest: Sync {
    fn name(&self) -> &'static str;
    fn run(&self, boot_info: &BootInfo) -> TestStatus;
}

pub(crate) struct KernelTestCatalog {
    tests: &'static [&'static dyn KernelTest],
}

impl KernelTestCatalog {
    pub(crate) const fn new(tests: &'static [&'static dyn KernelTest]) -> Self {
        Self { tests }
    }

    pub(crate) fn run(&self, boot_info: &BootInfo) -> TestStatus {
        for test in self.tests {
            write_event(test.name(), "begin");
            let status = test.run(boot_info);
            write_result(test.name(), status);
            if status == TestStatus::Failed {
                return TestStatus::Failed;
            }
        }

        TestStatus::Passed
    }
}

static PMM_TEST: PmmTest = PmmTest;
static MMU_TEST: MmuTest = MmuTest;
static VM_TABLES_TEST: VmTablesTest = VmTablesTest;
static PAGE_TABLES_TEST: PageTablesTest = PageTablesTest;
static SCRATCH_MAPPING_TEST: ScratchMappingTest = ScratchMappingTest;
static ALLOC_TEST: AllocTest = AllocTest;
static ALLOC_BENCH_TEST: AllocBenchTest = AllocBenchTest;
static TESTS: [&dyn KernelTest; 7] = [
    &PMM_TEST,
    &MMU_TEST,
    &VM_TABLES_TEST,
    &PAGE_TABLES_TEST,
    &SCRATCH_MAPPING_TEST,
    &ALLOC_TEST,
    &ALLOC_BENCH_TEST,
];

pub(crate) fn run(boot_info: &BootInfo) -> ! {
    write_event("catalog", "begin");
    let status = KernelTestCatalog::new(&TESTS).run(boot_info);
    write_result("catalog", status);
    crate::arch::CurrentArch::cpu().halt()
}

pub(crate) fn write_event(name: &str, stage: &str) {
    crate::arch::CurrentArch::serial().write_str("Epitaph ktest name=");
    crate::arch::CurrentArch::serial().write_str(name);
    crate::arch::CurrentArch::serial().write_str(" stage=");
    crate::arch::CurrentArch::serial().write_str(stage);
    crate::arch::CurrentArch::serial().write_str("\r\n");
}

fn write_result(name: &str, status: TestStatus) {
    crate::arch::CurrentArch::serial().write_str("Epitaph ktest name=");
    crate::arch::CurrentArch::serial().write_str(name);
    crate::arch::CurrentArch::serial().write_str(" result=");
    crate::arch::CurrentArch::serial().write_str(status.as_str());
    crate::arch::CurrentArch::serial().write_str("\r\n");
}
