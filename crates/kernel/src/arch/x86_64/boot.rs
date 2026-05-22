#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_entry.asm"));

use epitaph_boot::BootInfo;

use crate::arch::contract::boot::BootEntry;
use crate::kernel_main;

use super::X86_64;

impl BootEntry for X86_64 {
    fn arch_entry(boot_info: *const BootInfo) -> ! {
        kernel_main(boot_info)
    }
}
