use crate::arch::contract::cpu::Cpu;

use super::Arch;

impl Cpu for Arch {
    fn halt() -> ! {
        loop {
            unsafe {
                core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
            }
        }
    }
}
