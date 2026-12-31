//! The registers that say what a CPU lets programs do, and the kernel. The
//! boot CPU comes with what the firmware and the loader left in them, so each
//! is written as a whole.

use core::{
    arch::{
        asm,
        x86_64::{__cpuid, __cpuid_count},
    },
    sync::atomic::{AtomicBool, Ordering},
};

use super::{
    cpu::{self, read_msr, write_msr},
    paging,
};

/// Protected mode with paging, in which writes of the kernel fault on read-only
/// pages too (`WP`). `ET` is one on every CPU. An x87 error is an exception
/// (`NE`), and so is an x87 instruction while `TS` is set (`MP`), which it is
/// not. With `AM` a program that sets `RFLAGS.AC` gets an exception for an
/// access that is not aligned. The kernel never does.
const CR0: u64 = 1 << 0 | 1 << 1 | 1 << 4 | 1 << 5 | CR0_WP | CR0_AM | 1 << 31;
pub(super) const CR0_WP: u64 = 1 << 16;
const CR0_AM: u64 = 1 << 18;

const CR4_PAE: u64 = 1 << 5;
/// Machine checks are exceptions, which `machine_check` turns on. Until then it
/// stays as it was: some hypervisors refuse a guest that clears it.
pub(super) const CR4_MCE: u64 = 1 << 6;
/// Global translations.
pub(super) const CR4_PGE: u64 = 1 << 7;
/// SSE instructions, and the exceptions of theirs.
const CR4_SSE: u64 = 1 << 9 | 1 << 10;
/// Tags, which the manuals call process-context identifiers.
pub(super) const CR4_PCIDE: u64 = 1 << 17;
const CR4_OSXSAVE: u64 = 1 << 18;
/// The kernel runs no page of a program.
const CR4_SMEP: u64 = 1 << 20;
/// It touches none but after `stac`.
const CR4_SMAP: u64 = 1 << 21;
/// Programs may read and write the bases of FS and GS.
pub(super) const CR4_FSGSBASE: u64 = 1 << 16;

pub(super) const IA32_EFER: u32 = 0xc000_0080;
/// `syscall`, long mode and pages that do not run. `LMA` says that long mode is
/// on, and an AMD CPU wants it written as it is.
///
/// `FFXSR` has to be clear, with which `fxsave64` in the kernel leaves out the
/// XMM registers, and so does `TCE`, with which `invlpg` keeps the upper levels
/// of other pages that the CPU has cached.
const EFER: u64 = 1 << 0 | 1 << 8 | 1 << 10 | 1 << 11;

/// The instructions that run a guest, on a CPU that had one.
#[cfg(feature = "ktest")]
pub(super) const EFER_SVME: u64 = 1 << 12;

/// [`CR4_FSGSBASE`] is set on every CPU.
static WRITES_BASES: AtomicBool = AtomicBool::new(false);

/// ECX of CPUID leaf 1.
const CPUID_XSAVE: u32 = 1 << 26;
/// EBX of CPUID leaf 7.
const CPUID_FSGSBASE: u32 = 1 << 0;
const CPUID_SMEP: u32 = 1 << 7;
const CPUID_SMAP: u32 = 1 << 20;

/// EBX and ECX of CPUID leaf 7, or nothing on a CPU without it.
fn extended_features() -> (u32, u32) {
    if __cpuid(0).eax < 7 {
        return (0, 0);
    }
    let leaf = __cpuid_count(7, 0);
    (leaf.ebx, leaf.ecx)
}

pub(super) fn has_xsave() -> bool {
    cpu::feature_ecx() & CPUID_XSAVE != 0
}

pub(super) fn has_smap() -> bool {
    extended_features().0 & CPUID_SMAP != 0
}

/// What this CPU has in CR4, but for [`CR4_MCE`].
fn cr4() -> u64 {
    let has = |there: bool, bit: u64| if there { bit } else { 0 };
    let (features, _) = extended_features();
    CR4_PAE
        | CR4_PGE
        | CR4_SSE
        | has(paging::has_tags(), CR4_PCIDE)
        | has(has_xsave(), CR4_OSXSAVE)
        | has(features & CPUID_FSGSBASE != 0, CR4_FSGSBASE)
        | has(features & CPUID_SMEP != 0, CR4_SMEP)
        | has(features & CPUID_SMAP != 0, CR4_SMAP)
}

/// Runs before the first exception. With `CR4.FSGSBASE` those that have a stack
/// of their own take the GS base of the kernel from its top, and they have none
/// before the CPU's tables are loaded.
pub(super) fn take_from_firmware() {
    let cr4 = read_cr4();
    if cr4 & CR4_FSGSBASE != 0 {
        // SAFETY: the kernel does not count on the bit.
        unsafe { write_cr4(cr4 & !CR4_FSGSBASE) };
    }
}

/// Whether a program may write the bases of FS and GS, and the kernel with the
/// same instructions.
#[inline]
pub(super) fn programs_write_bases() -> bool {
    WRITES_BASES.load(Ordering::Relaxed)
}

/// Runs on each CPU, once the kernel's address space is there.
pub(super) fn init_cpu() {
    #[cfg(feature = "ktest")]
    leave_on();
    let value = cr4();
    // SAFETY: the kernel runs under these values. Paging and the tags are on
    // already.
    unsafe {
        write_cr0(CR0);
        write_cr4(value | read_cr4() & CR4_MCE);
    }
    WRITES_BASES.store(value & CR4_FSGSBASE != 0, Ordering::Relaxed);
    // Some hypervisors refuse a guest even the value that is there.
    if read_msr(IA32_EFER) != EFER {
        write_msr(IA32_EFER, EFER);
    }
}

/// Turns on what a firmware may leave on and no program may have, or that
/// changes what the kernel's own instructions do: `CR4.TSD`, `CR4.PCE` and
/// `CR4.UMIP`; and `EFER.FFXSR`. Turns `CR0.AM` off, which programs count on.
#[cfg(feature = "ktest")]
fn leave_on() {
    const CPUID_UMIP: u32 = 1 << 2;
    /// EDX of CPUID leaf 0x80000001.
    const CPUID_FFXSR: u32 = 1 << 25;
    let (_, ecx) = extended_features();
    let mut cr4 = read_cr4() | 1 << 2 | 1 << 8;
    if ecx & CPUID_UMIP != 0 {
        cr4 |= 1 << 11;
    }
    // SAFETY: the bits only concern programs, and none runs yet.
    unsafe {
        write_cr0(read_cr0() & !CR0_AM);
        write_cr4(cr4);
    }
    if __cpuid(0x8000_0001).edx & CPUID_FFXSR != 0 {
        write_msr(IA32_EFER, read_msr(IA32_EFER) | 1 << 14);
    }
}

/// The name of a register of this CPU that has another value than
/// [`init_cpu`] wrote. `leaks` has set the bits `efer` since.
#[cfg(feature = "ktest")]
pub(super) fn unlike_written(efer: u64) -> Option<&'static str> {
    [
        ("cr0", read_cr0(), CR0),
        ("cr4", read_cr4() & !CR4_MCE, cr4()),
        ("efer", read_msr(IA32_EFER) & !EFER_SVME, EFER | efer),
    ]
    .into_iter()
    .find(|(_, value, written)| value != written)
    .map(|(name, ..)| name)
}

pub(super) fn read_cr0() -> u64 {
    let value: u64;
    // SAFETY: this only reads the register.
    unsafe { asm!("mov {}, cr0", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

/// # Safety
///
/// The kernel runs under the value.
pub(super) unsafe fn write_cr0(value: u64) {
    // SAFETY: the caller's.
    unsafe { asm!("mov cr0, {}", in(reg) value, options(nostack, preserves_flags)) };
}

pub(super) fn read_cr4() -> u64 {
    let value: u64;
    // SAFETY: this only reads the register.
    unsafe { asm!("mov {}, cr4", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

/// # Safety
///
/// The kernel runs under the value, and what the TLB drops by it was not
/// needed.
pub(super) unsafe fn write_cr4(value: u64) {
    // SAFETY: the caller's.
    unsafe { asm!("mov cr4, {}", in(reg) value, options(nostack, preserves_flags)) };
}
