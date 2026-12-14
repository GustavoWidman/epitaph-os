use core::arch::asm;

use crate::arch::contract::cpu;

const RFLAGS_IF: u64 = 1 << 9;

pub struct Cpu;

impl Cpu {
    pub fn halt(self) -> ! {
        <Self as cpu::Cpu>::halt(self)
    }
}

impl cpu::Cpu for Cpu {
    fn halt(self) -> ! {
        loop {
            unsafe { asm!("hlt", options(nomem, nostack, preserves_flags)) };
        }
    }

    fn disable_interrupts(self) -> bool {
        let rflags: u64;
        unsafe { asm!("pushfq", "pop {}", "cli", out(reg) rflags, options(nomem)) };
        rflags & RFLAGS_IF != 0
    }

    fn restore_interrupts(self, enabled: bool) {
        if enabled {
            unsafe { asm!("sti", options(nomem, nostack)) };
        }
    }
}
