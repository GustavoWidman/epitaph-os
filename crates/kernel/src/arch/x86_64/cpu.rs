use core::arch::{asm, x86_64::__cpuid};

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
            self.enable_interrupts();
        }
    }

    fn enable_interrupts(self) {
        unsafe { asm!("sti", options(nomem, nostack)) };
    }

    fn wait_for_interrupt(self) {
        // `sti` takes effect after the next instruction, so no interrupt
        // can land between it and `hlt`.
        unsafe { asm!("sti", "hlt", options(nomem, nostack)) };
    }
}

pub(super) fn read_msr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags))
    };
    (u64::from(high) << 32) | u64::from(low)
}

pub(super) fn write_msr(msr: u32, value: u64) {
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nostack, preserves_flags)
        )
    };
}

pub(super) fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags))
    };
    value
}

pub(super) fn outb(port: u16, value: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags))
    };
}

pub(super) fn inw(port: u16) -> u16 {
    let value: u16;
    unsafe {
        asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack, preserves_flags))
    };
    value
}

pub(super) fn outw(port: u16, value: u16) {
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags))
    };
}

/// ECX of CPUID leaf 1.
pub(super) fn feature_ecx() -> u32 {
    __cpuid(1).ecx
}

pub(super) fn read_tsc() -> u64 {
    let (low, high): (u32, u32);
    unsafe {
        asm!("rdtsc", out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags))
    };
    (u64::from(high) << 32) | u64::from(low)
}
