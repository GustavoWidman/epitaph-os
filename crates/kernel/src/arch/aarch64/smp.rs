//! Starting CPUs through PSCI `CPU_ON`. A started CPU runs with the MMU
//! off, so the boot CPU hands it its translation registers, a table that
//! maps the start code one to one, and where to go once the MMU is on.

#[cfg(not(test))]
core::arch::global_asm!(
    include_str!("../../../../boot/asm/aarch64_leave_el2.S"),
    include_str!("../../asm/aarch64_secondary.S")
);

use core::{
    arch::asm,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::platform::psci_call;
use crate::{
    arch::{CpuStart, CurrentArch, Paging},
    mm::{
        frame,
        paging::{self, kernel_root, PageFlags},
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    power,
};

unsafe extern "C" {
    fn aarch64_secondary_start();
    fn aarch64_secondary_end();
}

const PSCI_CPU_ON: u64 = 0xc400_0003;
const CACHE_LINE: usize = 64;

/// What the start code loads, in its order.
#[repr(C)]
pub(super) struct Params {
    pub mair: u64,
    pub tcr: u64,
    pub ttbr0: u64,
    pub ttbr1: u64,
    pub sctlr: u64,
    pub stack: u64,
    pub arg: u64,
    pub entry: u64,
}

/// The boot pages of the last start: the parameters, the one-to-one table,
/// and the argument, which no two starts share. The next start frees them if
/// the CPU is through with them, and otherwise leaves them to it for good.
static BOOT_PAGES: crate::sync::IrqSpinLock<Option<(PhysAddr, PhysAddr, usize)>> =
    crate::sync::IrqSpinLock::new(None);
/// The argument of the last CPU that is through with its boot pages.
static THROUGH: AtomicUsize = AtomicUsize::new(0);

pub(super) unsafe fn prepare_cpu(
    mpidr: u64,
    stack_top: usize,
    arg: usize,
) -> Result<CpuStart, &'static str> {
    if power::fadt().psci.is_none() {
        return Err("the FADT names no PSCI conduit");
    }
    let last = BOOT_PAGES.lock().take();
    let through = THROUGH.load(Ordering::Acquire);
    if let Some((params, root, _)) = last.filter(|&(.., arg)| arg == through) {
        frame::free_frames(params, 0);
        paging::free_user_tables(root);
        paging::free_user_root(root);
    }
    let start = aarch64_secondary_start as *const () as u64;
    let code = paging::translate(kernel_root(), VirtAddr::new(start))
        .ok_or("the start code has no physical address")?;
    let identity = paging::new_user_root().ok_or("no memory for the start table")?;
    let page = PhysAddr::new(code.as_u64() & !(PAGE_SIZE as u64 - 1));
    paging::map(
        identity,
        VirtAddr::new(page.as_u64()),
        page,
        PageFlags::EXECUTE,
    )
    .map_err(|_| "cannot map the start code")?;
    let params = frame::alloc_zeroed_frames(0).ok_or("no memory for the start parameters")?;
    *BOOT_PAGES.lock() = Some((params, identity, arg));

    let fields = Params {
        mair: read(Register::Mair),
        tcr: read(Register::Tcr),
        ttbr0: identity.as_u64(),
        ttbr1: CurrentArch::active_kernel_root().as_u64(),
        sctlr: read(Register::Sctlr),
        stack: stack_top as u64,
        arg: arg as u64,
        entry: aarch64_secondary_entry as *const () as u64,
    };
    unsafe { params.to_virt().as_ptr::<Params>().write(fields) };
    // The CPU reads the parameters and runs the start code with its caches
    // off, so both must reach memory.
    clean(params.to_virt().as_u64() as usize, size_of::<Params>());
    clean_start_code();
    clean(identity.to_virt().as_u64() as usize, PAGE_SIZE);

    Ok(CpuStart {
        hardware_id: mpidr,
        code: code.as_u64(),
        parameters: params.as_u64(),
    })
}

pub(super) fn start_cpu(start: CpuStart) -> Result<(), &'static str> {
    let CpuStart {
        hardware_id,
        code,
        parameters,
    } = start;
    match psci_call(&power::fadt(), PSCI_CPU_ON, hardware_id, code, parameters) {
        0 => Ok(()),
        _ => Err("PSCI CPU_ON failed"),
    }
}

/// The started CPU's first Rust code, on its own stack under the kernel's
/// tables, with TTBR0_EL1 still on the one-to-one table.
extern "C" fn aarch64_secondary_entry(arg: usize) -> ! {
    super::exception::Exceptions.install();
    CurrentArch::switch_user_root(None, 0, false);
    // The one-to-one entry was global: drop it from this CPU's TLB.
    unsafe {
        asm!(
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            options(nostack, preserves_flags)
        )
    };
    THROUGH.store(arg, Ordering::Release);
    crate::smp::secondary_main(arg)
}

/// Cleans the page of code that runs with the MMU off to memory.
pub(super) fn clean_start_code() {
    let start = aarch64_secondary_start as *const () as usize;
    let end = aarch64_secondary_end as *const () as usize;
    clean(start, end - start);
}

/// `SCTLR_EL1` as the kernel runs with it.
pub(super) fn sctlr() -> u64 {
    read(Register::Sctlr)
}

/// Cleans `len` bytes at `start` from the data caches to memory.
pub(super) fn clean(start: usize, len: usize) {
    let mut line = start & !(CACHE_LINE - 1);
    while line < start + len {
        unsafe { asm!("dc cvac, {}", in(reg) line, options(nostack, preserves_flags)) };
        line += CACHE_LINE;
    }
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}

enum Register {
    Mair,
    Tcr,
    Sctlr,
}

fn read(register: Register) -> u64 {
    let value: u64;
    unsafe {
        match register {
            Register::Mair => {
                asm!("mrs {}, mair_el1", out(reg) value, options(nomem, nostack, preserves_flags))
            }
            Register::Tcr => {
                asm!("mrs {}, tcr_el1", out(reg) value, options(nomem, nostack, preserves_flags))
            }
            Register::Sctlr => {
                asm!("mrs {}, sctlr_el1", out(reg) value, options(nomem, nostack, preserves_flags))
            }
        }
    }
    value
}
