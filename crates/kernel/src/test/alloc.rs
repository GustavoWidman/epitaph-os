use alloc::{boxed::Box, vec::Vec};

use crate::{
    arch::Arch,
    test::{write_event, KernelTest, TestStatus},
};
use epitaph_boot::BootInfo;

pub(crate) struct AllocTest;

impl KernelTest for AllocTest {
    fn name(&self) -> &'static str {
        "alloc"
    }

    fn run(&self, _boot_info: &BootInfo) -> TestStatus {
        if !crate::memory::heap::is_initialized() {
            crate::arch::CurrentArch::serial().write_str("Epitaph alloc smoke vec=err\r\n");
            return TestStatus::Failed;
        }

        let len = 16 * 1024;
        let mut bytes = Vec::with_capacity(len);
        let mut words = Vec::with_capacity(512);
        let boxed = Box::new(0xfeed_cafe_dead_beefu64);

        for index in 0..len {
            bytes.push((index & 0xff) as u8);
        }
        for index in 0..512 {
            words.push(index as u64 ^ 0xa5a5_a5a5_a5a5_a5a5);
        }

        let first_ptr = bytes.as_ptr();
        drop(bytes);
        let mut after_drop = Vec::with_capacity(len);
        let reused_ptr = after_drop.as_ptr();
        after_drop.push(0x42);

        let ok = *boxed == 0xfeed_cafe_dead_beefu64
            && words.len() == 512
            && words[511] == (511 ^ 0xa5a5_a5a5_a5a5_a5a5)
            && after_drop.len() == 1
            && after_drop[0] == 0x42
            && reused_ptr == first_ptr;
        if ok {
            write_event(self.name(), "marker");
            crate::arch::CurrentArch::serial().write_str("Epitaph alloc smoke vec=ok\r\n");
            TestStatus::Passed
        } else {
            crate::arch::CurrentArch::serial().write_str("Epitaph alloc smoke vec=err\r\n");
            TestStatus::Failed
        }
    }
}
