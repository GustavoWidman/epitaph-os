use crate::{
    arch::Arch,
    memory::{
        physical::{AllocateError, PhysicalAddress},
        pmm,
    },
    test::{write_event, KernelTest, TestStatus},
};
use epitaph_boot::BootInfo;

pub(crate) struct PmmTest;

impl KernelTest for PmmTest {
    fn name(&self) -> &'static str {
        "pmm"
    }

    fn run(&self, _boot_info: &BootInfo) -> TestStatus {
        let Some(physical_memory) = crate::memory::pmm::global() else {
            crate::arch::CurrentArch::serial().write_str("Epitaph pmm smoke free=err\r\n");
            return TestStatus::Failed;
        };

        let before_pages = match physical_memory.available_pages() {
            Ok(pages) => pages,
            Err(err) => {
                crate::write_pmm_init_error(err);
                return TestStatus::Failed;
            }
        };

        let first = match self.allocate_one(physical_memory) {
            Some(page) => page,
            None => return TestStatus::Failed,
        };
        let second = match self.allocate_one(physical_memory) {
            Some(page) => page,
            None => return self.fail_after_freeing(physical_memory, &[first]),
        };

        if !self.free_all(physical_memory, &[second, first]) {
            crate::arch::CurrentArch::serial().write_str("Epitaph pmm smoke free=err\r\n");
            return TestStatus::Failed;
        }

        let verify_first = match self.allocate_one(physical_memory) {
            Some(page) => page,
            None => return TestStatus::Failed,
        };
        let verify_second = match self.allocate_one(physical_memory) {
            Some(page) => page,
            None => return self.fail_after_freeing(physical_memory, &[verify_first]),
        };

        let order_ok = verify_first == first && verify_second == second;
        let cleanup_ok = self.free_all(physical_memory, &[verify_second, verify_first])
            && matches!(physical_memory.available_pages(), Ok(pages) if pages == before_pages);

        if order_ok && cleanup_ok {
            write_event(self.name(), "marker");
            crate::arch::CurrentArch::serial().write_str("Epitaph pmm smoke free=ok\r\n");
            TestStatus::Passed
        } else {
            crate::arch::CurrentArch::serial().write_str("Epitaph pmm smoke free=err\r\n");
            TestStatus::Failed
        }
    }
}

impl PmmTest {
    fn allocate_one(&self, physical_memory: pmm::PhysicalMemory) -> Option<PhysicalAddress> {
        match physical_memory.allocate_one() {
            Ok(Some(page)) => Some(page),
            Ok(None) => {
                crate::arch::CurrentArch::serial().write_str("Epitaph pmm smoke free=err\r\n");
                None
            }
            Err(err) => {
                self.write_allocate_error(err);
                None
            }
        }
    }

    fn fail_after_freeing(
        &self,
        physical_memory: pmm::PhysicalMemory,
        pages: &[PhysicalAddress],
    ) -> TestStatus {
        let _ = self.free_all(physical_memory, pages);
        crate::arch::CurrentArch::serial().write_str("Epitaph pmm smoke free=err\r\n");
        TestStatus::Failed
    }

    fn free_all(&self, physical_memory: pmm::PhysicalMemory, pages: &[PhysicalAddress]) -> bool {
        let mut ok = true;
        for page in pages {
            ok &= physical_memory.free(*page).is_ok();
        }
        ok
    }

    fn write_allocate_error(&self, err: AllocateError) {
        crate::arch::CurrentArch::serial().write_str("Epitaph pmm alloc=err kind=");
        let label = match err {
            AllocateError::TrackingCapacityExceeded => "tracking-capacity-exceeded",
        };
        crate::arch::CurrentArch::serial().write_str(label);
        crate::arch::CurrentArch::serial().write_str("\r\n");
    }
}
