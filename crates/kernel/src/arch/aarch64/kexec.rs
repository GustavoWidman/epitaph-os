//! Leaving the machine to another kernel. The last code of this one runs
//! while the translation registers change, at its physical address: it is on
//! the page that starts CPUs, and ends in the same code.

use core::{arch::asm, mem::offset_of};

use epitaph_boot::tables::{aarch64_tcr, AARCH64_MAIR};

use super::{
    gic, its,
    platform::psci_call,
    smp::{self, Params},
    timer,
};
use crate::{
    arch::{Arch, CurrentArch},
    kexec::Roots,
    mm::{
        frame,
        paging::{self, kernel_root, PageFlags},
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    power,
};

unsafe extern "C" {
    fn aarch64_leave_kernel();
}

const PSCI_CPU_OFF: u64 = 0x8400_0002;
const PSCI_AFFINITY_INFO: u64 = 0xc400_0004;
const AFFINITY_OFF: i64 = 1;

/// The kernel's addresses and the others have a root each.
pub const SPLIT_ROOTS: bool = true;

pub fn has_gib_blocks() -> bool {
    true
}

/// The physical address of the page of code that enters the next kernel.
pub fn entry_page() -> Option<u64> {
    Some(leave_kernel()? & !(PAGE_SIZE as u64 - 1))
}

fn leave_kernel() -> Option<u64> {
    let code = VirtAddr::new(aarch64_leave_kernel as *const () as u64);
    Some(paging::translate(kernel_root(), code)?.as_u64())
}

/// Memory that the interrupt controller may use for as long as the machine
/// runs, by address and length.
pub fn interrupt_tables() -> impl Iterator<Item = (PhysAddr, u64)> {
    its::tables()
}

/// The lines of the devices go last here, with the distributor: other CPUs
/// need its interrupts to stop.
pub fn mask_lines() {}

/// Has the calling CPU take no interrupts any more.
pub fn quiet_cpu() {
    timer::disarm();
    gic::stop_cpu();
}

/// Brings what the CPUs share of the interrupt controllers to rest, and
/// reports whether it came.
pub fn quiet_platform() -> bool {
    gic::stop()
}

/// Turns the calling CPU off, which is what the next kernel finds it as.
pub fn park() -> ! {
    psci_call(&power::fadt(), PSCI_CPU_OFF, 0, 0, 0);
    CurrentArch::cpu().halt()
}

/// Whether the CPU that called [`park`] is off.
pub fn is_parked(hardware_id: u64) -> bool {
    psci_call(&power::fadt(), PSCI_AFFINITY_INFO, hardware_id, 0, 0) == AFFINITY_OFF
}

/// The way into the next kernel.
pub struct Entry {
    /// Where the code that leaves this kernel is, physically.
    code: u64,
    /// A root that maps it there.
    root: PhysAddr,
    /// The frame with what it loads.
    params: PhysAddr,
}

impl Entry {
    /// The kernel starts at `entry` with the address `boot_info`, on the
    /// tables at `roots`.
    pub fn new(entry: u64, boot_info: u64, roots: Roots, page: u64) -> Option<Self> {
        let code = leave_kernel()?;
        let params = frame::alloc_zeroed_frames(0)?;
        let Some(root) = paging::new_user_root() else {
            frame::free_frames(params, 0);
            return None;
        };
        let this = Self { code, root, params };
        let flags = PageFlags::EXECUTE;
        paging::map(root, VirtAddr::new(page), PhysAddr::new(page), flags).ok()?;
        let fields = Params {
            mair: AARCH64_MAIR,
            tcr: aarch64_tcr(mmfr0()),
            ttbr0: roots.identity,
            ttbr1: roots.kernel,
            // Filled in at the end, as the kernel's own.
            sctlr: 0,
            // The kernel sets its own.
            stack: 0,
            arg: boot_info,
            entry,
        };
        // SAFETY: the frame is this value's own.
        unsafe { params.to_virt().as_ptr::<Params>().write(fields) };
        Some(this)
    }

    /// Enters the kernel.
    ///
    /// # Safety
    ///
    /// Interrupts are masked, nothing else runs, and the tables and the
    /// kernel are in memory that nothing writes to.
    pub unsafe fn enter(&self) -> ! {
        let params = self.params.to_virt().as_u64() as usize;
        // SAFETY: the code is mapped where it runs, before and after the
        // registers change. It reads the parameters with the caches off, so
        // they, and the code, must reach memory first.
        unsafe {
            ((params + offset_of!(Params, sctlr)) as *mut u64).write(smp::sctlr());
            smp::clean(params, size_of::<Params>());
            smp::clean_start_code();
            asm!(
                "msr daifset, #0xf",
                "msr mdscr_el1, xzr",
                "msr ttbr0_el1, {root}",
                "isb",
                "tlbi vmalle1",
                "dsb nsh",
                "isb",
                "br {code}",
                root = in(reg) self.root.as_u64(),
                code = in(reg) self.code,
                in("x0") self.params.as_u64(),
                options(noreturn, nostack)
            )
        }
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        frame::free_frames(self.params, 0);
        paging::free_user_tables(self.root);
        paging::free_user_root(self.root);
    }
}

fn mmfr0() -> u64 {
    let value: u64;
    // SAFETY: the register only describes the CPU.
    unsafe {
        asm!("mrs {}, id_aa64mmfr0_el1", out(reg) value, options(nomem, nostack, preserves_flags))
    };
    value
}
