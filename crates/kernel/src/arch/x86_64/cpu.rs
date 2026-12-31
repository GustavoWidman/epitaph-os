use core::arch::{
    asm,
    x86_64::{__cpuid, __cpuid_count},
};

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

    fn synchronize_code(self) {
        // `cpuid` is a serializing instruction.
        __cpuid(0);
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

pub(super) fn inl(port: u16) -> u32 {
    let value: u32;
    unsafe {
        asm!("in eax, dx", in("dx") port, out("eax") value, options(nomem, nostack, preserves_flags))
    };
    value
}

/// What this CPU is.
pub(super) fn identity() -> errata::x86_64::Cpu {
    let first = __cpuid(0);
    let words = [first.ebx, first.ecx, first.edx];
    errata::x86_64::Cpu::new(words, __cpuid(1).eax)
}

/// Whether `rep movsb` copies to programs faster than a loop does on this CPU:
/// one of Intel's that says it has a fast one (ERMS).
///
/// A Xeon 8370C and a 6975P-C read 4 to 64 KiB of a cached file 1.3 to 1.7
/// times as fast with it. This does not ask whether they also start it fast
/// (FSRM), as the second does not say so in a virtual machine. The vendor
/// matters: an EPYC 9V74 and a 9V45 say both, and take up to a quarter longer
/// to read a stream or what is not in the cache.
pub(super) fn copies_faster_with_strings() -> bool {
    /// "Enhanced `rep movsb`", in EBX of leaf 7.
    const CPUID_ERMS: u32 = 1 << 9;
    identity().vendor == errata::x86_64::Vendor::Intel
        && __cpuid(0).eax >= 7
        && __cpuid_count(7, 0).ebx & CPUID_ERMS != 0
}

/// The revision of the microcode of this CPU, which is Intel's.
pub(super) fn microcode() -> u32 {
    const IA32_BIOS_SIGN_ID: u32 = 0x8b;
    write_msr(IA32_BIOS_SIGN_ID, 0);
    // `cpuid` puts it into the register.
    __cpuid(1);
    (read_msr(IA32_BIOS_SIGN_ID) >> 32) as u32
}

/// ECX of CPUID leaf 1.
pub(super) fn feature_ecx() -> u32 {
    __cpuid(1).ecx
}

const CPUID_RDTSCP: u32 = 1 << 27;

/// Whether [`read_tsc`] works, as it does on every CPU since 2008.
pub(super) fn has_rdtscp() -> bool {
    __cpuid(0x8000_0001).edx & CPUID_RDTSCP != 0
}

/// What `rdtscp` and `rdpid` read besides the time.
pub(super) const TSC_AUX: u32 = 0xc000_0103;

pub(super) fn has_tsc_aux() -> bool {
    const CPUID_RDPID: u32 = 1 << 22;
    let has_rdpid = __cpuid(0).eax >= 7 && __cpuid_count(7, 0).ecx & CPUID_RDPID != 0;
    has_rdtscp() || has_rdpid
}

/// Has `rdtscp` and `rdpid` name this CPU. Linux adds the number of the node
/// above 12 bits, which is 0 here.
pub(super) fn name_cpu(id: usize) {
    if has_tsc_aux() {
        write_msr(TSC_AUX, id as u64);
    }
}

/// The TSC, read ahead of what comes before if the CPU likes.
#[inline(always)]
pub(super) fn read_tsc_unordered() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// The TSC after every load before this call, so that a CPU that saw what
/// another wrote reads no earlier time than it did. `rdtsc` may run ahead of
/// those loads.
pub(super) fn read_tsc() -> u64 {
    let (low, high): (u32, u32);
    // Memory counts as touched, which keeps the compiler from moving the
    // loads either.
    unsafe {
        asm!("rdtscp", out("eax") low, out("edx") high, out("ecx") _, options(nostack, preserves_flags))
    };
    (u64::from(high) << 32) | u64::from(low)
}
