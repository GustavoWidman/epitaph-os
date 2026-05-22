use crate::arch::contract::cpu;

pub struct Cpu;

impl Cpu {
    pub fn halt(self) -> ! {
        <Self as cpu::Cpu>::halt(self)
    }
}

impl cpu::Cpu for Cpu {
    fn halt(self) -> ! {
        loop {
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }
}
