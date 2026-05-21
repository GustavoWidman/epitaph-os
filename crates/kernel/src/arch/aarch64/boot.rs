#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/aarch64_entry.S"));

use epitaph_boot::BootInfo;

use crate::arch::contract::boot::BootEntry;
use crate::kernel_main;

use super::Arch;

impl BootEntry for Arch {
    fn arch_entry(boot_info: *const BootInfo) -> ! {
        kernel_main(boot_info)
    }
}
