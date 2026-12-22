//! Starting application processors: INIT, then up to two startup IPIs that point
//! the CPU at a real-mode trampoline in the pages below 1 MiB that the
//! frame allocator kept back.
//!
//! Those pages hold, in order: the trampoline, a temporary PML4 below
//! 4 GiB (protected mode loads a 32-bit CR3) whose first slot maps the low
//! 2 MiB one to one, so the trampoline survives turning paging on, and
//! whose kernel slots are the kernel's own, then its PDPT and page
//! directory.
//!
//! The pages serve one start after the other, and a CPU may come to them only
//! when the next start has begun. All that changes between two are the
//! parameters, which say whose they are: a CPU that finds another's stops
//! before it uses a stack.

#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_trampoline.asm"));

use core::{
    arch::asm,
    hint::spin_loop,
    ptr,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use super::{apic, clock, exception, gdt};
use crate::{
    arch::CpuStart,
    mm::{
        frame,
        paging::{kernel_root, table},
        PhysAddr, PAGE_SIZE,
    },
    time,
};

unsafe extern "C" {
    fn x86_64_ap_trampoline();
    fn x86_64_ap_params();
    fn x86_64_ap_trampoline_end();
}

const PRESENT_WRITABLE: u64 = 0b11;
const HUGE: u64 = 1 << 7;
const KERNEL_FIRST_SLOT: usize = 256;

/// The boot CPU's CR0 and CR4, which each application processor takes.
static CR0: AtomicU64 = AtomicU64::new(0);
static CR4: AtomicU64 = AtomicU64::new(0);

/// The processor being started is off the trampoline.
static ENTERED: AtomicBool = AtomicBool::new(false);
/// How long a processor may take to answer the first startup IPI.
const STARTUP_WAIT: Duration = Duration::from_micros(200);

/// The trampoline is in its page.
static COPIED: AtomicBool = AtomicBool::new(false);

/// The trampoline's fields, in the order the assembly lays them out.
#[repr(C)]
struct Params {
    cr3: AtomicU64,
    stack: AtomicU64,
    arg: AtomicU64,
    entry: AtomicU64,
    /// The APIC ID of the CPU that the others are for, which reads it after
    /// them.
    owner: AtomicU64,
}

/// No CPU's APIC ID.
const NOBODY: u64 = u64::MAX;

pub(super) unsafe fn prepare_cpu(
    apic_id: u64,
    stack_top: usize,
    arg: usize,
) -> Result<CpuStart, &'static str> {
    let low = frame::low_pages().ok_or("no free page below 1 MiB for the trampoline")?;
    let [code, pml4, pdpt, directory] =
        core::array::from_fn(|page| PhysAddr::new(low.as_u64() + (page * PAGE_SIZE) as u64));

    let start = x86_64_ap_trampoline as *const () as usize;
    let len = x86_64_ap_trampoline_end as *const () as usize - start;
    let params = x86_64_ap_params as *const () as usize - start;
    let copy = code.to_virt().as_ptr::<u8>();
    // The code writes to itself, where a late CPU may be.
    if !COPIED.swap(true, Ordering::Relaxed) {
        // SAFETY: the page is this module's, no CPU was sent there yet, and the
        // trampoline is shorter.
        unsafe { ptr::copy_nonoverlapping(start as *const u8, copy, len) };
    }
    // SAFETY: the fields are inside the copy, aligned, there for good, and only
    // written as atomics from here on.
    let fields = unsafe { &*copy.add(params).cast::<Params>() };
    // A CPU reads the owner last, so that whoever finds itself there has read
    // nothing that was written after the next line.
    fields.owner.store(NOBODY, Ordering::SeqCst);
    for (field, value) in [
        (&fields.cr3, pml4.as_u64()),
        (&fields.stack, stack_top as u64),
        (&fields.arg, arg as u64),
        (&fields.entry, x86_64_ap_entry as *const () as u64),
        (&fields.owner, apic_id),
    ] {
        field.store(value, Ordering::SeqCst);
    }
    let kernel = |slot: usize| table(kernel_root())[slot].load(Ordering::Relaxed);
    for (frame, first) in [
        (directory, HUGE),
        (pdpt, directory.as_u64()),
        (pml4, pdpt.as_u64()),
    ] {
        for (slot, entry) in table(frame).iter().enumerate() {
            let value = match slot {
                0 => first | PRESENT_WRITABLE,
                KERNEL_FIRST_SLOT.. if frame == pml4 => kernel(slot),
                _ => 0,
            };
            entry.store(value, Ordering::Relaxed);
        }
    }
    CR0.store(read_cr0(), Ordering::Relaxed);
    CR4.store(read_cr4(), Ordering::Relaxed);
    clock::share_adjustment();
    Ok(CpuStart {
        hardware_id: apic_id,
        code: code.as_u64(),
        parameters: code.as_u64() + params as u64,
    })
}

pub(super) fn start_cpu(start: CpuStart) -> Result<(), &'static str> {
    let apic_id = start.hardware_id as u32;
    let vector = (start.code / PAGE_SIZE as u64) as u8;
    ENTERED.store(false, Ordering::Relaxed);
    // The 10 ms the MP specification has between the two are for processors
    // older than any that runs this kernel. One that is still resetting
    // misses the first startup IPI, and one that runs ignores the second.
    apic::send_init(apic_id);
    apic::send_startup(apic_id, vector);
    let end = time::now() + STARTUP_WAIT;
    while !ENTERED.load(Ordering::Relaxed) {
        if time::now() >= end {
            apic::send_startup(apic_id, vector);
            break;
        }
        spin_loop();
    }
    Ok(())
}

/// The application processor's first Rust code, on its own stack, still on
/// the trampoline's tables and GDT.
extern "C" fn x86_64_ap_entry(arg: usize) -> ! {
    ENTERED.store(true, Ordering::Relaxed);
    exception::load();
    gdt::load_early();
    unsafe {
        asm!("mov cr3, {}", in(reg) kernel_root().as_u64(), options(nostack, preserves_flags));
        asm!("mov cr0, {}", in(reg) CR0.load(Ordering::Relaxed), options(nostack, preserves_flags));
        asm!("mov cr4, {}", in(reg) CR4.load(Ordering::Relaxed), options(nostack, preserves_flags));
    }
    clock::take_adjustment();
    crate::smp::secondary_main(arg)
}

fn read_cr0() -> u64 {
    let value: u64;
    unsafe { asm!("mov {}, cr0", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

fn read_cr4() -> u64 {
    let value: u64;
    unsafe { asm!("mov {}, cr4", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}
