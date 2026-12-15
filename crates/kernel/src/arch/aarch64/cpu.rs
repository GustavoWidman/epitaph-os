use core::arch::asm;

use crate::arch::contract::cpu;

const DAIF_IRQ: u64 = 1 << 7;

pub struct Cpu;

impl Cpu {
    pub fn halt(self) -> ! {
        <Self as cpu::Cpu>::halt(self)
    }
}

impl cpu::Cpu for Cpu {
    fn halt(self) -> ! {
        loop {
            unsafe { asm!("wfe", options(nomem, nostack, preserves_flags)) };
        }
    }

    fn synchronize_code(self) {
        // SAFETY: it only empties the pipeline.
        unsafe { asm!("isb", options(nostack, preserves_flags)) };
    }

    fn disable_interrupts(self) -> bool {
        let daif: u64;
        unsafe { asm!("mrs {}, daif", "msr daifset, #3", out(reg) daif, options(nomem, nostack)) };
        daif & DAIF_IRQ == 0
    }

    fn restore_interrupts(self, enabled: bool) {
        if enabled {
            self.enable_interrupts();
        }
    }

    fn enable_interrupts(self) {
        unsafe { asm!("msr daifclr, #3", options(nomem, nostack)) };
    }

    fn wait_for_interrupt(self) {
        // `wfi` wakes on a pending interrupt even while it is masked, which
        // is then taken as soon as the mask clears.
        unsafe {
            asm!(
                "msr daifset, #3",
                "wfi",
                "msr daifclr, #3",
                options(nomem, nostack)
            )
        };
    }
}
