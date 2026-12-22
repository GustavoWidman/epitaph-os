use core::arch::{asm, global_asm};

use uefi::{cstr16, println, CStr16, Status};

use crate::paging::{allocate_table, Access};

pub(crate) const KERNEL_PATH: &CStr16 = cstr16!(r"\EFI\epitaph\kernel-aarch64.elf");
pub(crate) const INITRAMFS_PATH: &CStr16 = cstr16!(r"\EFI\epitaph\initramfs-aarch64.cpio");

const VALID: u64 = 1 << 0;
const TABLE_OR_PAGE: u64 = 1 << 1;
const ATTR_INDEX_NORMAL: u64 = 0 << 2;
const AP_READ_ONLY: u64 = 1 << 7;
const SH_INNER: u64 = 0b11 << 8;
const ACCESS_FLAG: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;

const MAIR_NORMAL_WB: u64 = 0xff;
const MAIR_DEVICE_NGNRE: u64 = 0x04;
const MAIR_NORMAL_NC: u64 = 0x44;
/// The kernel's page tables name these by their places.
const MAIR: u64 = MAIR_NORMAL_WB | (MAIR_DEVICE_NGNRE << 8) | (MAIR_NORMAL_NC << 16);

const TCR_T0SZ: u64 = 16;
const TCR_T1SZ: u64 = 16 << 16;
const TCR_IRGN0_WBWA: u64 = 0b01 << 8;
const TCR_ORGN0_WBWA: u64 = 0b01 << 10;
const TCR_SH0_INNER: u64 = 0b11 << 12;
const TCR_TG0_4K: u64 = 0b00 << 14;
const TCR_IRGN1_WBWA: u64 = 0b01 << 24;
const TCR_ORGN1_WBWA: u64 = 0b01 << 26;
const TCR_SH1_INNER: u64 = 0b11 << 28;
const TCR_TG1_4K: u64 = 0b10 << 30;
const TCR_IPS_SHIFT: u64 = 32;
const TCR_BASE: u64 = TCR_T0SZ
    | TCR_T1SZ
    | TCR_IRGN0_WBWA
    | TCR_ORGN0_WBWA
    | TCR_SH0_INNER
    | TCR_TG0_4K
    | TCR_IRGN1_WBWA
    | TCR_ORGN1_WBWA
    | TCR_SH1_INNER
    | TCR_TG1_4K;
/// The highest PARange the 48-bit descriptor format can express.
const PA_RANGE_48_BITS: u64 = 0b101;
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

pub(crate) const fn table_entry(table: u64) -> u64 {
    table | VALID | TABLE_OR_PAGE
}

pub(crate) const fn leaf_entry(phys: u64, level: usize, access: Access) -> u64 {
    let mut entry = phys | VALID | ATTR_INDEX_NORMAL | SH_INNER | ACCESS_FLAG | UXN;
    if level == 1 {
        entry |= TABLE_OR_PAGE;
    }
    if !access.writable {
        entry |= AP_READ_ONLY;
    }
    if !access.executable {
        entry |= PXN;
    }
    entry
}

pub(crate) const fn is_present(entry: u64) -> bool {
    entry & VALID != 0
}

pub(crate) const fn is_table(entry: u64, level: usize) -> bool {
    is_present(entry) && level > 1 && entry & TABLE_OR_PAGE != 0
}

pub(crate) const fn entry_address(entry: u64) -> u64 {
    entry & ADDRESS_MASK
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
    let ips = (read_mmfr0() & 0xf).min(PA_RANGE_48_BITS);
    let tcr = TCR_BASE | (ips << TCR_IPS_SHIFT);
    unsafe { loader_enter_kernel(boot_info, entry, identity_root, kernel_root, tcr, MAIR) }
}

fn read_mmfr0() -> u64 {
    let value: u64;
    unsafe {
        asm!("mrs {}, id_aa64mmfr0_el1", out(reg) value, options(nomem, nostack, preserves_flags))
    };
    value
}
