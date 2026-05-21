#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_entry.asm"));

use epitaph_boot::BootInfo;

use crate::arch::contract::boot::BootEntry;
use crate::kernel_main;

use super::Arch;

impl BootEntry for Arch {
    fn arch_entry(boot_info: *const BootInfo) -> ! {
        kernel_main(boot_info)
    }
}
