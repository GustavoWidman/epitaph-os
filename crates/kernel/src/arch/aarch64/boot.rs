#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/aarch64_entry.S"));

use epitaph_boot::BootInfo;

use crate::arch::contract::boot::BootEntry;
use crate::kernel_main;

use super::Aarch64;

impl BootEntry for Aarch64 {
    fn arch_entry(boot_info: *const BootInfo) -> ! {
        kernel_main(boot_info)
    }
}
