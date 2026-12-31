//! Updates the microcode of each CPU before the kernel asks the CPU what it has
//! and what it leaks. The update comes in front of the initramfs, as Linux has
//! it. A CPU keeps one until its power goes off, also under the next kernel.

use alloc::vec::Vec;
use core::{
    arch::{asm, x86_64::__cpuid},
    sync::atomic::{AtomicU32, Ordering},
};

use errata::x86_64::Vendor;
use microcode::{amd, intel, Refusal, Update};
use spin::Once;

use super::{cpu, user::TrapFrame};
use crate::{cmdline, initrd, log, mm::PAGE_SIZE, percpu::MAX_CPUS};

/// Has the revision, in the lower half on AMD's CPUs and in the upper one on
/// Intel's.
const REVISION: u32 = 0x8b;
const AMD_LOADER: u32 = 0xc001_0020;
const INTEL_PLATFORM_ID: u32 = 0x17;
const INTEL_LOADER: u32 = 0x79;

/// Bit 31 of ECX in CPUID leaf 1. A hypervisor has the microcode of its CPUs to
/// itself.
const CPUID_HYPERVISOR: u32 = 1 << 31;

#[derive(Clone)]
#[repr(C, align(4096))]
struct Page([u8; PAGE_SIZE]);

/// The update for the first CPU, which the others get as well.
struct Kept {
    vendor: Vendor,
    signature: u32,
    revision: u32,
    pages: Vec<Page>,
    start: usize,
}

static KEPT: Once<Kept> = Once::new();

/// What each CPU runs, or 0 if it does not say.
static REVISIONS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

#[cfg(not(test))]
core::arch::global_asm!(
    r#"
    .pushsection .text.microcode, "ax", @progbits
// x86_64_try_read_msr(msr) -> its value, or 0 if the CPU does not have it
    .global x86_64_try_read_msr
x86_64_try_read_msr:
    mov ecx, edi
    .global x86_64_try_read_msr_at
x86_64_try_read_msr_at:
    rdmsr
    shl rdx, 32
    or rax, rdx
    ret
// x86_64_try_write_msr(msr, value) -> whether the CPU took it
    .global x86_64_try_write_msr
x86_64_try_write_msr:
    mov ecx, edi
    mov eax, esi
    mov rdx, rsi
    shr rdx, 32
    .global x86_64_try_write_msr_at
x86_64_try_write_msr_at:
    wrmsr
    mov eax, 1
    ret
    .global x86_64_try_msr_fault
x86_64_try_msr_fault:
    xor eax, eax
    ret
    .popsection
"#
);

unsafe extern "C" {
    fn x86_64_try_read_msr(msr: u32) -> u64;
    fn x86_64_try_write_msr(msr: u32, value: u64) -> bool;
    static x86_64_try_read_msr_at: u8;
    static x86_64_try_write_msr_at: u8;
    static x86_64_try_msr_fault: u8;
}

/// Lets the kernel go on after a general protection fault with which the CPU
/// refused an update, or a hypervisor to say the revision. Returns whether it
/// was one.
pub(super) fn fixup(frame: &mut TrapFrame) -> bool {
    let tries = [
        &raw const x86_64_try_read_msr_at as u64,
        &raw const x86_64_try_write_msr_at as u64,
    ];
    let was_try = tries.contains(&frame.rip);
    if was_try {
        frame.rip = &raw const x86_64_try_msr_fault as u64;
    }
    was_try
}

fn is_disabled() -> bool {
    const OFF: &str = "dis_ucode_ldr";
    let is_told = cmdline::options().any(|option| {
        let list = option.strip_prefix("microcode=").unwrap_or(option);
        list.split(',').any(|one| one == OFF)
    });
    is_told || cpu::feature_ecx() & CPUID_HYPERVISOR != 0
}

/// What the register `msr` says, or 0 if the CPU does not have it.
pub(super) fn try_read_msr(msr: u32) -> u64 {
    // SAFETY: a read has no effect.
    unsafe { x86_64_try_read_msr(msr) }
}

/// What this CPU runs, or 0 if it does not say, as under some hypervisors.
pub(super) fn revision() -> u32 {
    let read = || try_read_msr(REVISION);
    match cpu::identity().vendor {
        Vendor::Intel => {
            // SAFETY: nothing but this looks at the register.
            unsafe { x86_64_try_write_msr(REVISION, 0) };
            // `cpuid` puts it into the register.
            __cpuid(1);
            (read() >> 32) as u32
        }
        Vendor::Amd => read() as u32,
        _ => 0,
    }
}

/// The bit for the socket of this CPU, which is Intel's.
fn platform() -> u32 {
    1 << (cpu::read_msr(INTEL_PLATFORM_ID) >> 50 & 7)
}

/// Updates the first CPU, and keeps the update for the others.
pub(super) fn init() {
    let (vendor, signature) = (cpu::identity().vendor, cpu::signature());
    if is_disabled() || !matches!(vendor, Vendor::Intel | Vendor::Amd) {
        return;
    }
    let before = revision();
    match choose(vendor, signature, before) {
        Ok(Some(update)) => match keep(vendor, signature, &update) {
            Some(kept) if update.revision > before => {
                KEPT.call_once(|| kept).load();
            }
            Some(kept) => {
                KEPT.call_once(|| kept);
            }
            None => log!(Error, "microcode: no memory for an update"),
        },
        Ok(None) => {}
        Err(refusal) => log!(Error, "microcode: {refusal}"),
    }
    let after = revision();
    log!(Info, "microcode: Current revision: {after:#010x}");
    if after != before {
        log!(Info, "microcode: Updated early from: {before:#010x}");
    }
}

fn choose(
    vendor: Vendor,
    signature: u32,
    revision: u32,
) -> Result<Option<Update<'static>>, Refusal> {
    let name = match vendor {
        Vendor::Intel => intel::NAME,
        _ => amd::NAME,
    };
    let Some(file) = microcode::file(initrd::archive(), name) else {
        return Ok(None);
    };
    match vendor {
        Vendor::Intel => intel::choose(file, signature, platform(), revision),
        _ => amd::choose(file, signature, revision),
    }
}

/// A copy, as the initramfs goes, at an address that every CPU can load from.
fn keep(vendor: Vendor, signature: u32, update: &Update) -> Option<Kept> {
    let chunks = update.bytes.chunks(PAGE_SIZE);
    let mut pages = Vec::new();
    pages.try_reserve_exact(chunks.len()).ok()?;
    for chunk in chunks {
        pages.push(Page([0; PAGE_SIZE]));
        let page = pages.last_mut()?;
        page.0[..chunk.len()].copy_from_slice(chunk);
    }
    Some(Kept {
        vendor,
        signature,
        revision: update.revision,
        pages,
        start: update.start,
    })
}

impl Kept {
    /// Has this CPU take the update.
    fn load(&self) {
        let address = self.pages.as_ptr() as u64 + self.start as u64;
        let msr = match self.vendor {
            Vendor::Intel => INTEL_LOADER,
            _ => AMD_LOADER,
        };
        // SAFETY: the CPU reads the update from memory that stays, and changes
        // nothing of what the kernel counts on.
        let is_taken = unsafe { x86_64_try_write_msr(msr, address) };
        if self.vendor == Vendor::Amd {
            // Zen may keep translations that it used for the update.
            for page in &self.pages {
                // SAFETY: the page is mapped as it was.
                unsafe { asm!("invlpg [{}]", in(reg) page, options(nostack, preserves_flags)) };
            }
        }
        let now = revision();
        if !is_taken || now != self.revision {
            log!(
                Error,
                "microcode: update failed for {:#010x}, the CPU stays at {now:#010x}",
                self.revision
            );
        }
    }
}

/// Updates another CPU as it starts.
pub(super) fn init_secondary() {
    let Some(kept) = KEPT.get().filter(|kept| kept.signature == cpu::signature()) else {
        return;
    };
    let now = revision();
    // The threads of a core have one revision, but on AMD's a part of the update
    // is for each of them.
    let is_due = match kept.vendor {
        Vendor::Amd => now <= kept.revision,
        _ => now < kept.revision,
    };
    if is_due {
        kept.load();
    }
}

/// Whether the kernel goes on after the CPU refuses a write, as it refuses an
/// update, and a read, as a hypervisor may that of the revision.
#[cfg(feature = "ktest")]
pub(crate) fn outlives_refusal() -> bool {
    /// No register of the CPU's interrupt controller.
    const NOTHING: u32 = 0x801;
    // SAFETY: neither has an effect.
    unsafe { !x86_64_try_write_msr(NOTHING, 0) && x86_64_try_read_msr(NOTHING) == 0 }
}

/// Notes what the CPU with the number `cpu`, this one, runs.
pub(super) fn note(cpu: usize) {
    REVISIONS[cpu].store(revision(), Ordering::Relaxed);
}

/// What `cpu` runs, or 0 if it does not say.
pub(crate) fn revision_of(cpu: usize) -> u32 {
    REVISIONS[cpu].load(Ordering::Relaxed)
}

/// Whether Linux would load updates on this machine, and so has files about
/// them.
pub(crate) fn has_files() -> bool {
    static HAS: Once<bool> = Once::new();
    *HAS.call_once(|| {
        !is_disabled() && matches!(cpu::identity().vendor, Vendor::Intel | Vendor::Amd)
    })
}

/// The bit for the socket, by which Intel's updates tell CPUs apart, or 0.
pub(crate) fn platforms() -> u32 {
    match cpu::identity().vendor {
        Vendor::Intel => platform(),
        _ => 0,
    }
}
