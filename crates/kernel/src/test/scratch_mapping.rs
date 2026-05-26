use crate::{
    arch::Arch,
    memory::{
        page_table::{BootPageTables, KernelPageTables, MapFlags},
        pmm,
        vm::{PageSize, VirtualAddress, VirtualPage},
    },
    test::{write_event, KernelTest, TestStatus},
};
use epitaph_boot::BootInfo;

pub(crate) struct ScratchMappingTest;

#[cfg(target_arch = "x86_64")]
const SCRATCH_VIRTUAL_ADDRESS: u64 = 0xffff_8000_0000_0000;
#[cfg(target_arch = "aarch64")]
const SCRATCH_VIRTUAL_ADDRESS: u64 = 0x0000_007f_0000_0000;
const SENTINEL: u64 = 0xe91a_0000_0000_0042;

impl KernelTest for ScratchMappingTest {
    fn name(&self) -> &'static str {
        "scratch_mapping"
    }

    fn run(&self, boot_info: &BootInfo) -> TestStatus {
        let translation_state = crate::arch::CurrentArch::mmu().translation_state();
        let tables = BootPageTables::from_boot_info(boot_info, translation_state);
        let Ok(mut page_tables) = KernelPageTables::try_from_boot(tables) else {
            self.write_error_marker();
            return TestStatus::Failed;
        };

        let Some(physical_memory) = pmm::global() else {
            self.write_error_marker();
            return TestStatus::Failed;
        };

        let page = match physical_memory.allocate_one() {
            Ok(Some(page)) => page,
            Ok(None) | Err(_) => {
                self.write_error_marker();
                return TestStatus::Failed;
            }
        };

        let scratch_page = Self::scratch_page();
        let flush = unsafe { page_tables.map_page(scratch_page, page, MapFlags::WRITABLE) };
        let flush = match flush {
            Ok(flush) => flush,
            Err(_) => {
                let _ = physical_memory.free(page);
                self.write_error_marker();
                return TestStatus::Failed;
            }
        };

        flush.flush();

        let write_ok = unsafe {
            let scratch = scratch_page.start().as_u64() as *mut u64;
            core::ptr::write_volatile(scratch, SENTINEL);
            core::ptr::read_volatile(scratch) == SENTINEL
        };

        if write_ok {
            write_event(self.name(), "marker");
            crate::arch::CurrentArch::serial()
                .write_str("Epitaph scratch mapping smoke write=ok\r\n");
            TestStatus::Passed
        } else {
            self.write_error_marker();
            TestStatus::Failed
        }
    }
}

impl ScratchMappingTest {
    fn scratch_page() -> VirtualPage {
        VirtualPage::new(
            VirtualAddress::new(SCRATCH_VIRTUAL_ADDRESS),
            PageSize::Size4KiB,
        )
        .expect("scratch virtual address must stay page aligned")
    }

    fn write_error_marker(&self) {
        crate::arch::CurrentArch::serial().write_str("Epitaph scratch mapping smoke write=err\r\n");
    }
}
