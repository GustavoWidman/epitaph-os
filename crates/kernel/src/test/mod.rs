mod mmu;
mod pmm;
mod vm_tables;

use self::{mmu::MmuTest, pmm::PmmTest, vm_tables::VmTablesTest};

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
    fn run(&self) -> TestStatus;
}

pub(crate) struct KernelTestCatalog {
    tests: &'static [&'static dyn KernelTest],
}

impl KernelTestCatalog {
    pub(crate) const fn new(tests: &'static [&'static dyn KernelTest]) -> Self {
        Self { tests }
    }

    pub(crate) fn run(&self) -> TestStatus {
        for test in self.tests {
            write_event(test.name(), "begin");
            let status = test.run();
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
static TESTS: [&dyn KernelTest; 3] = [&PMM_TEST, &MMU_TEST, &VM_TABLES_TEST];

pub(crate) fn run() -> ! {
    write_event("catalog", "begin");
    let status = KernelTestCatalog::new(&TESTS).run();
    write_result("catalog", status);
    crate::arch::Arch::cpu().halt()
}

pub(crate) fn write_event(name: &str, stage: &str) {
    crate::arch::Arch::serial().write_str("Epitaph ktest name=");
    crate::arch::Arch::serial().write_str(name);
    crate::arch::Arch::serial().write_str(" stage=");
    crate::arch::Arch::serial().write_str(stage);
    crate::arch::Arch::serial().write_str("\r\n");
}

fn write_result(name: &str, status: TestStatus) {
    crate::arch::Arch::serial().write_str("Epitaph ktest name=");
    crate::arch::Arch::serial().write_str(name);
    crate::arch::Arch::serial().write_str(" result=");
    crate::arch::Arch::serial().write_str(status.as_str());
    crate::arch::Arch::serial().write_str("\r\n");
}
