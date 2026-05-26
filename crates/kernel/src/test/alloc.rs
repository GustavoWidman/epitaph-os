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

        let mut small_ptrs = [::core::ptr::null_mut(); 96];
        let mut freed_small_ptrs = [::core::ptr::null_mut(); 48];
        for (index, slot) in small_ptrs.iter_mut().enumerate() {
            let allocation = Box::new(index as u64);
            *slot = Box::into_raw(allocation);
        }
        for (index, ptr) in small_ptrs.iter_mut().enumerate().step_by(2) {
            let allocation = unsafe { Box::from_raw(*ptr) };
            if *allocation != index as u64 {
                crate::arch::CurrentArch::serial().write_str("Epitaph alloc smoke vec=err\r\n");
                *ptr = ::core::ptr::null_mut();
                for ptr in small_ptrs.iter().filter(|ptr| !ptr.is_null()) {
                    unsafe { drop(Box::from_raw(*ptr)) };
                }
                return TestStatus::Failed;
            }
            freed_small_ptrs[index / 2] = *ptr;
            *ptr = ::core::ptr::null_mut();
        }
        let reused_small = Box::new(0x55aau64);
        let reused_small_ptr = Box::into_raw(reused_small);
        let small_slot_reused = freed_small_ptrs.iter().any(|ptr| *ptr == reused_small_ptr);
        unsafe { drop(Box::from_raw(reused_small_ptr)) };
        for ptr in small_ptrs.iter().filter(|ptr| !ptr.is_null()) {
            unsafe { drop(Box::from_raw(*ptr)) };
        }

        let ok = *boxed == 0xfeed_cafe_dead_beefu64
            && words.len() == 512
            && words[511] == (511 ^ 0xa5a5_a5a5_a5a5_a5a5)
            && after_drop.len() == 1
            && after_drop[0] == 0x42
            && reused_ptr == first_ptr
            && small_slot_reused;
        if ok {
            let Some(stats) = crate::memory::heap::stats() else {
                crate::arch::CurrentArch::serial().write_str("Epitaph alloc smoke vec=err\r\n");
                return TestStatus::Failed;
            };

            write_event(self.name(), "marker");
            crate::arch::CurrentArch::serial().write_str("Epitaph alloc smoke vec=ok\r\n");
            crate::arch::CurrentArch::serial().write_str("Epitaph alloc stats mapped_pages=");
            crate::write_usize(stats.mapped_bytes / crate::memory::physical::PAGE_SIZE);
            crate::arch::CurrentArch::serial().write_str(" free_blocks=");
            crate::write_usize(stats.free_blocks);
            crate::arch::CurrentArch::serial().write_str(" slab_runs=");
            crate::write_usize(stats.slab_runs);
            crate::arch::CurrentArch::serial().write_str(" large_reuse=ok small_reuse=ok\r\n");
            TestStatus::Passed
        } else {
            crate::arch::CurrentArch::serial().write_str("Epitaph alloc smoke vec=err\r\n");
            TestStatus::Failed
        }
    }
}
