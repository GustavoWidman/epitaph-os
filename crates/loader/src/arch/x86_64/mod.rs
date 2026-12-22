mod four_levels;

use core::arch::{asm, global_asm, x86_64::__cpuid};

use uefi::{cstr16, CStr16, Status};

pub(crate) const KERNEL_PATH: &CStr16 = cstr16!(r"\EFI\epitaph\kernel-x86_64.elf");
pub(crate) const INITRAMFS_PATH: &CStr16 = cstr16!(r"\EFI\epitaph\initramfs-x86_64.cpio");

const CR0_WP: u64 = 1 << 16;
const IA32_EFER: u32 = 0xc000_0080;
const EFER_NXE: u64 = 1 << 11;
const CPUID_EXT_FEATURES: u32 = 0x8000_0001;
const CPUID_EDX_PDPE1GB: u32 = 1 << 26;

/// Gets ready for the kernel's tables and reports whether 1 GiB pages are
/// available.
pub(crate) fn prepare() -> Result<bool, Status> {
    four_levels::prepare()?;
    let features = __cpuid(CPUID_EXT_FEATURES);
    Ok(features.edx & CPUID_EDX_PDPE1GB != 0)
}

/// The identity map lives in the low slots of the kernel root itself.
pub(crate) fn identity_root(kernel_root: u64) -> Result<u64, Status> {
    Ok(kernel_root)
}

global_asm!(
    ".global loader_enter_kernel",
    "loader_enter_kernel:",
    "mov cr3, rdx",
    "jmp rsi",
);

unsafe extern "sysv64" {
    fn loader_enter_kernel(boot_info: u64, entry: u64, root: u64) -> !;
}

/// The instruction caches see every store.
pub(crate) fn sync_code(_code: &[u8]) {}

pub(crate) fn enter_kernel(entry: u64, boot_info: u64, kernel_root: u64, _identity_root: u64) -> ! {
    unsafe {
        asm!("cli", options(nomem, nostack));
        let efer = rdmsr(IA32_EFER);
        wrmsr(IA32_EFER, efer | EFER_NXE);
        let cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        asm!("mov cr0, {}", in(reg) cr0 | CR0_WP, options(nostack, preserves_flags));
        four_levels::enter(boot_info, entry, kernel_root);
        loader_enter_kernel(boot_info, entry, kernel_root)
    }
}

unsafe fn rdmsr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
    }
    (u64::from(high) << 32) | u64::from(low)
}

unsafe fn wrmsr(msr: u32, value: u64) {
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nostack, preserves_flags)
        );
    }
}
