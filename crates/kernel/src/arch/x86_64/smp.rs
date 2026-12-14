//! Starting application processors: INIT, then two startup IPIs that point
//! the CPU at a real-mode trampoline in the pages below 1 MiB that the
//! frame allocator kept back.
//!
//! Those pages hold, in order: the trampoline, a temporary PML4 below
//! 4 GiB (protected mode loads a 32-bit CR3) whose first slot maps the low
//! 2 MiB one to one, so the trampoline survives turning paging on, and
//! whose kernel slots are the kernel's own, then its PDPT and page
//! directory.

#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_trampoline.asm"));

use core::{
    arch::asm,
    hint::spin_loop,
    ptr,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use super::{apic, exception, gdt};
use crate::{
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

/// The trampoline's fields, in the order the assembly lays them out.
#[repr(C)]
struct Params {
    cr3: u64,
    stack: u64,
    arg: u64,
    entry: u64,
}

pub(super) unsafe fn start_cpu(
    apic_id: u64,
    stack_top: usize,
    arg: usize,
) -> Result<(), &'static str> {
    let low = frame::low_pages().ok_or("no free page below 1 MiB for the trampoline")?;
    let [code, pml4, pdpt, directory] =
        core::array::from_fn(|page| PhysAddr::new(low.as_u64() + (page * PAGE_SIZE) as u64));

    let start = x86_64_ap_trampoline as *const () as usize;
    let len = x86_64_ap_trampoline_end as *const () as usize - start;
    let params = x86_64_ap_params as *const () as usize - start;
    let fields = (code.to_virt().as_u64() as usize + params) as *mut Params;
    unsafe {
        ptr::copy_nonoverlapping(start as *const u8, code.to_virt().as_ptr::<u8>(), len);
        fields.write(Params {
            cr3: pml4.as_u64(),
            stack: stack_top as u64,
            arg: arg as u64,
            entry: x86_64_ap_entry as *const () as u64,
        });
    }
    table(directory).fill(0);
    table(directory)[0] = HUGE | PRESENT_WRITABLE;
    table(pdpt).fill(0);
    table(pdpt)[0] = directory.as_u64() | PRESENT_WRITABLE;
    let root = table(pml4);
    root.fill(0);
    root[0] = pdpt.as_u64() | PRESENT_WRITABLE;
    root[KERNEL_FIRST_SLOT..].copy_from_slice(&table(kernel_root())[KERNEL_FIRST_SLOT..]);
    CR0.store(read_cr0(), Ordering::Relaxed);
    CR4.store(read_cr4(), Ordering::Relaxed);

    let vector = (code.as_u64() / PAGE_SIZE as u64) as u8;
    apic::send_init(apic_id as u32);
    delay(Duration::from_millis(10));
    for _ in 0..2 {
        apic::send_startup(apic_id as u32, vector);
        delay(Duration::from_micros(200));
    }
    Ok(())
}

fn delay(duration: Duration) {
    let end = time::now() + duration;
    while time::now() < end {
        spin_loop();
    }
}

/// The application processor's first Rust code, on its own stack, still on
/// the trampoline's tables and GDT.
extern "C" fn x86_64_ap_entry(arg: usize) -> ! {
    exception::load();
    gdt::load_early();
    unsafe {
        asm!("mov cr3, {}", in(reg) kernel_root().as_u64(), options(nostack, preserves_flags));
        asm!("mov cr0, {}", in(reg) CR0.load(Ordering::Relaxed), options(nostack, preserves_flags));
        asm!("mov cr4, {}", in(reg) CR4.load(Ordering::Relaxed), options(nostack, preserves_flags));
    }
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
