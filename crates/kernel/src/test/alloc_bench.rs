use alloc::{boxed::Box, vec::Vec};

use crate::{
    arch::Arch,
    test::{KernelTest, TestStatus},
};
use epitaph_boot::BootInfo;

const SMALL_CYCLES: usize = 1024;
const LARGE_CYCLES: usize = 256;
const MIXED_CYCLES: usize = 256;
const ALLOC_OPS: usize = SMALL_CYCLES + LARGE_CYCLES + (MIXED_CYCLES * 2);

pub(crate) struct AllocBenchTest;

impl KernelTest for AllocBenchTest {
    fn name(&self) -> &'static str {
        "alloc_bench"
    }

    fn run(&self, _boot_info: &BootInfo) -> TestStatus {
        if !crate::memory::heap::is_initialized() {
            write_failure();
            return TestStatus::Failed;
        }

        let live_slab = Box::new(0xa110_c8e5_5a1b_u64);
        let mut checksum = *live_slab;

        for index in 0..SMALL_CYCLES {
            let value = Box::new((index as u64).wrapping_mul(0x9e37_79b9));
            checksum = checksum.rotate_left(5) ^ *value;
        }

        for index in 0..LARGE_CYCLES {
            let mut bytes = Vec::with_capacity(512);
            for offset in 0..512 {
                bytes.push((index as u8).wrapping_add(offset as u8));
            }
            checksum = checksum.rotate_left(7) ^ bytes[index % bytes.len()] as u64;
            checksum = checksum.wrapping_add(bytes.len() as u64);
        }

        for index in 0..MIXED_CYCLES {
            let small = Box::new((index as u64) ^ checksum);
            let mut words = Vec::with_capacity(80);
            for offset in 0..80 {
                words.push((index as u64) << 32 | offset as u64);
            }
            checksum = checksum.rotate_left(11) ^ *small ^ words[index % words.len()];
            checksum = checksum.wrapping_add(words.len() as u64);
        }

        let Some(stats) = crate::memory::heap::stats() else {
            write_failure();
            return TestStatus::Failed;
        };

        if stats.mapped_bytes == 0 || stats.slab_runs == 0 || checksum == 0 {
            write_failure();
            return TestStatus::Failed;
        }

        crate::arch::CurrentArch::serial().write_str("Epitaph alloc bench bounded=ok alloc_ops=");
        crate::write_usize(ALLOC_OPS);
        crate::arch::CurrentArch::serial().write_str(" small_cycles=");
        crate::write_usize(SMALL_CYCLES);
        crate::arch::CurrentArch::serial().write_str(" large_cycles=");
        crate::write_usize(LARGE_CYCLES);
        crate::arch::CurrentArch::serial().write_str(" mixed_cycles=");
        crate::write_usize(MIXED_CYCLES);
        crate::arch::CurrentArch::serial().write_str(" mapped_pages=");
        crate::write_usize(stats.mapped_bytes / crate::memory::physical::PAGE_SIZE);
        crate::arch::CurrentArch::serial().write_str(" free_blocks=");
        crate::write_usize(stats.free_blocks);
        crate::arch::CurrentArch::serial().write_str(" slab_runs=");
        crate::write_usize(stats.slab_runs);
        crate::arch::CurrentArch::serial().write_str(" checksum=");
        crate::write_usize(checksum as usize);
        crate::arch::CurrentArch::serial().write_str("\r\n");
        TestStatus::Passed
    }
}

fn write_failure() {
    crate::arch::CurrentArch::serial().write_str("Epitaph alloc bench bounded=err\r\n");
}
