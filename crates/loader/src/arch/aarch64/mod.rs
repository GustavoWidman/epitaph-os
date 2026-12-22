use core::arch::{asm, global_asm};

use epitaph_boot::tables::{aarch64_tcr, AARCH64_MAIR};
use uefi::{cstr16, println, CStr16, Status};

use crate::paging::allocate_table;

pub(crate) const KERNEL_PATH: &CStr16 = cstr16!(r"\EFI\epitaph\kernel-aarch64.elf");
pub(crate) const INITRAMFS_PATH: &CStr16 = cstr16!(r"\EFI\epitaph\initramfs-aarch64.cpio");

const TGRAN4_UNSUPPORTED: u64 = 0xf;

/// Checks that the loader runs where it can get the kernel to EL1, with 4 KiB
/// granules. 1 GiB blocks are always available with a 4 KiB granule.
pub(crate) fn prepare() -> Result<bool, Status> {
    let current_el: u64;
    unsafe {
        asm!("mrs {}, CurrentEL", out(reg) current_el, options(nomem, nostack, preserves_flags))
    };
    match (current_el >> 2) & 0b11 {
        1 => {}
        2 if has_plain_el2() => {}
        2 => {
            println!("exception level 2 of the CPU cannot do without the host extensions");
            return Err(Status::UNSUPPORTED);
        }
        level => {
            println!("the firmware runs at exception level {level}, not 1 or 2");
            return Err(Status::UNSUPPORTED);
        }
    }
    if (read_mmfr0() >> 28) & 0xf == TGRAN4_UNSUPPORTED {
        println!("the CPU has no pages of 4 KiB, which the kernel needs");
        return Err(Status::UNSUPPORTED);
    }
    Ok(true)
}

/// Whether EL2 can be without the registers of EL1, which are EL1's then.
fn has_plain_el2() -> bool {
    let features: u64;
    // SAFETY: the register, ID_AA64MMFR4_EL1, only describes the CPU, and is 0
    // on one that does not know it.
    unsafe {
        asm!("mrs {}, S3_0_C0_C7_4", out(reg) features, options(nomem, nostack, preserves_flags))
    };
    // `E2H0`, negative on a CPU whose EL2 always has them.
    (features >> 24) & 0b1000 == 0
}

/// TTBR0 gets its own root; its slots point at the direct map's tables.
pub(crate) fn identity_root(_kernel_root: u64) -> Result<u64, Status> {
    allocate_table()
}

// Translation is switched off while MAIR, TCR and both TTBRs change, so the
// firmware's attribute encoding never applies to the new tables. The loader
// runs identity mapped, so the next instruction is the same with the MMU off.
// Firmware that runs at EL2 leaves nothing in the registers of EL1.
global_asm!(
    include_str!("../../../../boot/asm/aarch64_leave_el2.S"),
    ".global loader_enter_kernel",
    "loader_enter_kernel:",
    "msr daifset, #0xf",
    "dsb sy",
    "leave_el2",
    "mrs x6, sctlr_el1",
    // The MMU and the caches.
    "orr x6, x6, #(1 << 0)",
    "orr x6, x6, #(1 << 2)",
    "orr x6, x6, #(1 << 12)",
    "bic x7, x6, #1",
    "msr sctlr_el1, x7",
    "isb",
    "msr mair_el1, x5",
    "msr tcr_el1, x4",
    "msr ttbr0_el1, x2",
    "msr ttbr1_el1, x3",
    "isb",
    "tlbi vmalle1",
    "dsb nsh",
    "isb",
    "msr sctlr_el1, x6",
    "isb",
    "br x1",
);

unsafe extern "C" {
    fn loader_enter_kernel(
        boot_info: u64,
        entry: u64,
        ttbr0: u64,
        ttbr1: u64,
        tcr: u64,
        mair: u64,
    ) -> !;
}

/// Has the instruction caches take `code`, which the loader wrote, from
/// memory.
pub(crate) fn sync_code(code: &[u8]) {
    let ctr: u64;
    // SAFETY: the register only describes the caches.
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) };
    let line = 4usize << (ctr >> 16 & 0xf);
    let range = code.as_ptr_range();
    // SAFETY: cache maintenance on memory that `code` borrows.
    unsafe {
        for line in (range.start.addr() & !(line - 1)..range.end.addr()).step_by(line) {
            asm!("dc cvau, {}", in(reg) line, options(nostack, preserves_flags));
        }
        asm!(
            "dsb ish",
            "ic iallu",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags)
        );
    }
}

pub(crate) fn enter_kernel(entry: u64, boot_info: u64, kernel_root: u64, identity_root: u64) -> ! {
    let tcr = aarch64_tcr(read_mmfr0());
    unsafe {
        loader_enter_kernel(
            boot_info,
            entry,
            identity_root,
            kernel_root,
            tcr,
            AARCH64_MAIR,
        )
    }
}

fn read_mmfr0() -> u64 {
    let value: u64;
    unsafe {
        asm!("mrs {}, id_aa64mmfr0_el1", out(reg) value, options(nomem, nostack, preserves_flags))
    };
    value
}
