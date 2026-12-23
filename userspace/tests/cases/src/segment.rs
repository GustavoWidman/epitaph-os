//! The bases of FS and GS as a program on x86_64 reads and writes them itself,
//! where the kernel lets it.

use std::arch::{asm, x86_64::__cpuid_count};
use std::ffi::c_ulong;

const AT_HWCAP2: c_ulong = 26;
const HWCAP2_FSGSBASE: c_ulong = 1 << 1;

extern "C" {
    fn getauxval(kind: c_ulong) -> c_ulong;
}

/// Whether the kernel says that programs may.
pub fn is_free() -> bool {
    // SAFETY: getauxval takes any number.
    unsafe { getauxval(AT_HWCAP2) & HWCAP2_FSGSBASE != 0 }
}

/// Whether the CPU has the instructions.
pub fn cpu_has() -> bool {
    __cpuid_count(7, 0).ebx & 1 != 0
}

/// The base of GS. Only if [`is_free`].
pub fn gs() -> u64 {
    let base;
    // SAFETY: this only reads the base.
    unsafe { asm!("rdgsbase {}", out(reg) base, options(nomem, nostack, preserves_flags)) };
    base
}

/// Sets the base of GS to a canonical address. Only if [`is_free`].
pub fn set_gs(base: u64) {
    // SAFETY: nothing else reads through GS.
    unsafe { asm!("wrgsbase {}", in(reg) base, options(nostack, preserves_flags)) };
}

/// The base of FS after a system call `number` without arguments that began
/// with `base`. The thread has its own again then. Only if [`is_free`].
pub fn fs_after(number: u64, base: u64) -> u64 {
    let after;
    // SAFETY: nothing reads through FS before it is back, and the kernel keeps
    // every register but these.
    unsafe {
        asm!(
            "rdfsbase {own}",
            "wrfsbase {base}",
            "syscall",
            "rdfsbase {base}",
            "wrfsbase {own}",
            own = out(reg) _,
            base = inout(reg) base => after,
            inout("rax") number => _,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        )
    };
    after
}
