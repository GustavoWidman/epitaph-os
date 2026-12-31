//! Leaving the machine to another kernel. The last code of this one runs
//! while the translation registers change, at its physical address, on a page
//! of its own.

#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_kexec.asm"));

use core::arch::{asm, x86_64::__cpuid};

use super::{apic, kvm};
use crate::{
    arch::{Arch, CurrentArch},
    kexec::Roots,
    mm::{
        paging::{self, kernel_root, PageFlags},
        PhysAddr, VirtAddr,
    },
};

unsafe extern "C" {
    fn x86_64_leave_kernel();
}

/// Bits of `CR4` that the firmware may have set for the first kernel: debug
/// extensions, physical address extension, machine checks, and SSE with its
/// exceptions. Every other one is for a kernel to set.
const CR4_OF_FIRMWARE: u64 = 1 << 3 | 1 << 5 | 1 << 6 | 1 << 9 | 1 << 10;
const CPUID_EXT_FEATURES: u32 = 0x8000_0001;
const CPUID_EDX_PDPE1GB: u32 = 1 << 26;

/// One root translates all addresses.
pub const SPLIT_ROOTS: bool = false;

pub fn has_gib_blocks() -> bool {
    __cpuid(CPUID_EXT_FEATURES).edx & CPUID_EDX_PDPE1GB != 0
}

/// The physical address of the page of code that enters the next kernel.
pub fn entry_page() -> Option<u64> {
    let code = VirtAddr::new(x86_64_leave_kernel as *const () as u64);
    Some(paging::translate(kernel_root(), code)?.as_u64())
}

/// Memory that the interrupt controller may use for as long as the machine
/// runs, by address and length.
pub fn interrupt_tables() -> impl Iterator<Item = (PhysAddr, u64)> {
    core::iter::empty()
}

/// Has no line of a device interrupt any CPU, before the CPUs stop. Some Atoms
/// (erratum AVR31 of the C2000) hang if a line is masked after the local APIC
/// that takes its interrupts was turned off.
pub fn mask_lines() {
    apic::mask_lines();
}

/// Has the calling CPU take no interrupts any more, and the hypervisor write
/// to no memory for it.
pub fn quiet_cpu() {
    #[cfg(feature = "kvm")]
    super::svm::turn_off();
    kvm::stop_sharing();
    apic::stop_cpu();
}

/// Brings what the CPUs share of the interrupt controllers to rest, and
/// reports whether it came.
pub fn quiet_platform() -> bool {
    true
}

/// Stops the calling CPU until another one starts it anew. It must not wait
/// for a write to memory, which there will be.
pub fn park() -> ! {
    CurrentArch::cpu().halt()
}

/// Whether the CPU that called [`park`] came there.
pub fn is_parked(_hardware_id: u64) -> bool {
    true
}

/// The way into the next kernel.
pub struct Entry {
    entry: u64,
    boot_info: u64,
    next_root: u64,
    /// Where the code that leaves this kernel is, physically.
    code: u64,
    /// A root that maps it there.
    root: PhysAddr,
}

impl Entry {
    /// The kernel starts at `entry` with the address `boot_info`, on the
    /// tables at `roots`.
    pub fn new(entry: u64, boot_info: u64, roots: Roots, page: u64) -> Option<Self> {
        let this = Self {
            entry,
            boot_info,
            next_root: roots.kernel,
            code: page,
            root: paging::new_user_root()?,
        };
        let flags = PageFlags::EXECUTE;
        paging::map(this.root, VirtAddr::new(page), PhysAddr::new(page), flags).ok()?;
        Some(this)
    }

    /// Enters the kernel.
    ///
    /// # Safety
    ///
    /// Interrupts are masked, nothing else runs, and the tables and the
    /// kernel are in memory that nothing writes to.
    pub unsafe fn enter(&self) -> ! {
        let cr4: u64;
        // SAFETY: the code is mapped where it runs, before and after the
        // registers change.
        unsafe {
            asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            asm!(
                "cli",
                "cld",
                "mov dr7, {zero}",
                "mov cr3, {root}",
                "jmp {code}",
                zero = in(reg) 0u64,
                root = in(reg) self.root.as_u64(),
                code = in(reg) self.code,
                in("rdi") self.boot_info,
                in("rsi") self.entry,
                in("rdx") self.next_root,
                in("rcx") cr4 & CR4_OF_FIRMWARE,
                options(noreturn, nostack)
            )
        }
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        paging::free_user_tables(self.root);
        paging::free_user_root(self.root);
    }
}
