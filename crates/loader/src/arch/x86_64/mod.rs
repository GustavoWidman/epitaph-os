use core::arch::{asm, global_asm, x86_64::__cpuid};

use uefi::{cstr16, CStr16, Status};

use crate::paging::Access;

pub(crate) const KERNEL_PATH: &CStr16 = cstr16!(r"\EFI\epitaph\kernel-x86_64.elf");
pub(crate) const INITRAMFS_PATH: &CStr16 = cstr16!(r"\EFI\epitaph\initramfs-x86_64.cpio");

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const HUGE: u64 = 1 << 7;
const GLOBAL: u64 = 1 << 8;
const NO_EXECUTE: u64 = 1 << 63;
const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;

const CR4_LA57: u64 = 1 << 12;
const CR0_WP: u64 = 1 << 16;
const IA32_EFER: u32 = 0xc000_0080;
const EFER_NXE: u64 = 1 << 11;
const CPUID_EXT_FEATURES: u32 = 0x8000_0001;
const CPUID_EDX_PDPE1GB: u32 = 1 << 26;

/// Checks that the CPU can run the kernel's tables and reports whether
/// 1 GiB pages are available.
pub(crate) fn prepare() -> Result<bool, Status> {
    if read_cr4() & CR4_LA57 != 0 {
        return Err(Status::UNSUPPORTED);
    }
    let features = __cpuid(CPUID_EXT_FEATURES);
    Ok(features.edx & CPUID_EDX_PDPE1GB != 0)
}

/// The identity map lives in the low slots of the kernel root itself.
pub(crate) fn identity_root(kernel_root: u64) -> Result<u64, Status> {
    Ok(kernel_root)
}

pub(crate) const fn table_entry(table: u64) -> u64 {
    table | PRESENT | WRITABLE | USER
}

/// Every leaf is global: the kernel's half stays mapped whatever address space
/// runs.
pub(crate) const fn leaf_entry(phys: u64, level: usize, access: Access) -> u64 {
    let mut entry = phys | PRESENT | GLOBAL;
    if level > 1 {
        entry |= HUGE;
    }
    if access.writable {
        entry |= WRITABLE;
    }
    if !access.executable {
        entry |= NO_EXECUTE;
    }
    entry
}

pub(crate) const fn is_present(entry: u64) -> bool {
    entry & PRESENT != 0
}

pub(crate) const fn is_table(entry: u64, level: usize) -> bool {
    is_present(entry) && level > 1 && entry & HUGE == 0
}

pub(crate) const fn entry_address(entry: u64) -> u64 {
    entry & ADDRESS_MASK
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
        loader_enter_kernel(boot_info, entry, kernel_root)
    }
}

fn read_cr4() -> u64 {
    let cr4: u64;
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    cr4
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
