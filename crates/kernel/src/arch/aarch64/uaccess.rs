//! The routines that touch user memory through its own addresses. They
//! reach it only with `ldtr` and `sttr`, which check the EL0 permissions,
//! so a page user code may not touch faults here too, and PAN stays on.
//! Each keeps the bytes it has left in `x2`, so a data abort inside one
//! resumes at a fixup that returns them with the faulting address.

use core::arch::asm;

use crate::uaccess::Copied;

/// `ID_AA64MMFR1_EL1.PAN`.
const MMFR1_PAN_SHIFT: u64 = 20;
/// `SCTLR_EL1.SPAN`: when clear, an exception to EL1 sets `PSTATE.PAN`.
const SCTLR_SPAN: u64 = 1 << 23;

#[cfg(not(test))]
core::arch::global_asm!(
    r#"
    .text
    .global aarch64_uaccess_start
aarch64_uaccess_start:

// aarch64_user_copy_from(dst, src, len) -> (left, fault): from user memory,
// 32 bytes a round, then 8, then one.
    .global aarch64_user_copy_from
aarch64_user_copy_from:
    cmp x2, #32
    b.lo 4f
1:  ldtr x3, [x1]
    ldtr x4, [x1, #8]
    ldtr x5, [x1, #16]
    ldtr x6, [x1, #24]
    stp x3, x4, [x0]
    stp x5, x6, [x0, #16]
    add x0, x0, #32
    add x1, x1, #32
    sub x2, x2, #32
    cmp x2, #32
    b.hs 1b
4:  cmp x2, #8
    b.lo aarch64_user_copy_from_bytes
5:  ldtr x3, [x1]
    str x3, [x0], #8
    add x1, x1, #8
    sub x2, x2, #8
    cmp x2, #8
    b.hs 5b
// aarch64_user_copy_from_bytes(dst, src, len) -> (left, fault): a byte at
// a time, so a fault stops it at the first byte it cannot reach.
    .global aarch64_user_copy_from_bytes
aarch64_user_copy_from_bytes:
    cbz x2, 3f
2:  ldtrb w3, [x1]
    strb w3, [x0], #1
    add x1, x1, #1
    sub x2, x2, #1
    cbnz x2, 2b
3:  mov x0, #0
    mov x1, #0
    ret

// aarch64_user_copy_to(dst, src, len) -> (left, fault): to user memory.
    .global aarch64_user_copy_to
aarch64_user_copy_to:
    cmp x2, #32
    b.lo 4f
1:  ldp x3, x4, [x1]
    ldp x5, x6, [x1, #16]
    sttr x3, [x0]
    sttr x4, [x0, #8]
    sttr x5, [x0, #16]
    sttr x6, [x0, #24]
    add x0, x0, #32
    add x1, x1, #32
    sub x2, x2, #32
    cmp x2, #32
    b.hs 1b
4:  cmp x2, #8
    b.lo aarch64_user_copy_to_bytes
5:  ldr x3, [x1], #8
    sttr x3, [x0]
    add x0, x0, #8
    sub x2, x2, #8
    cmp x2, #8
    b.hs 5b
    .global aarch64_user_copy_to_bytes
aarch64_user_copy_to_bytes:
    cbz x2, 3f
2:  ldrb w3, [x1], #1
    sttrb w3, [x0]
    add x0, x0, #1
    sub x2, x2, #1
    cbnz x2, 2b
3:  mov x0, #0
    mov x1, #0
    ret

    .global aarch64_uaccess_end
aarch64_uaccess_end:

// Where a fault in the routines above resumes, with the faulting address
// in x1.
    .global aarch64_uaccess_fault
aarch64_uaccess_fault:
    mov x0, x2
    ret
"#
);

unsafe extern "C" {
    static aarch64_uaccess_start: u8;
    static aarch64_uaccess_end: u8;
    fn aarch64_uaccess_fault();
    fn aarch64_user_copy_from(dst: *mut u8, src: *const u8, len: usize) -> Copied;
    fn aarch64_user_copy_from_bytes(dst: *mut u8, src: *const u8, len: usize) -> Copied;
    fn aarch64_user_copy_to(dst: *mut u8, src: *const u8, len: usize) -> Copied;
    fn aarch64_user_copy_to_bytes(dst: *mut u8, src: *const u8, len: usize) -> Copied;
}

/// Turns on PAN when the CPU has it, and has every exception to EL1 turn
/// it back on. Runs on each CPU.
pub(super) fn init_cpu() {
    let mmfr1: u64;
    unsafe {
        asm!("mrs {}, id_aa64mmfr1_el1", out(reg) mmfr1, options(nomem, nostack, preserves_flags))
    };
    if (mmfr1 >> MMFR1_PAN_SHIFT) & 0xf == 0 {
        return;
    }
    unsafe {
        asm!(
            "mrs {tmp}, sctlr_el1",
            "bic {tmp}, {tmp}, {span}",
            "msr sctlr_el1, {tmp}",
            // msr pan, #1
            ".inst 0xd500419f",
            "isb",
            tmp = out(reg) _,
            span = in(reg) SCTLR_SPAN,
            options(nostack, preserves_flags)
        );
    }
}

/// Copies `len` bytes from user memory at `src` to `dst`, 32 at a time.
///
/// # Safety
///
/// `dst` must be valid for `len` bytes, and `src..src + len` must lie below
/// `USER_END`.
pub unsafe fn copy_from(dst: *mut u8, src: *const u8, len: usize) -> Copied {
    unsafe { aarch64_user_copy_from(dst, src, len) }
}

/// Copies like [`copy_from`], a byte at a time.
///
/// # Safety
///
/// As for [`copy_from`].
pub unsafe fn copy_from_bytes(dst: *mut u8, src: *const u8, len: usize) -> Copied {
    unsafe { aarch64_user_copy_from_bytes(dst, src, len) }
}

/// Copies `len` bytes from `src` to user memory at `dst`, 32 at a time.
///
/// # Safety
///
/// `src` must be valid for `len` bytes, and `dst..dst + len` must lie below
/// `USER_END`.
pub unsafe fn copy_to(dst: *mut u8, src: *const u8, len: usize) -> Copied {
    unsafe { aarch64_user_copy_to(dst, src, len) }
}

/// Copies like [`copy_to`], a byte at a time.
///
/// # Safety
///
/// As for [`copy_to`].
pub unsafe fn copy_to_bytes(dst: *mut u8, src: *const u8, len: usize) -> Copied {
    unsafe { aarch64_user_copy_to_bytes(dst, src, len) }
}

/// The registers an exception taken at EL1 saves, in the order
/// `aarch64_kernel_sync` lays them out.
#[repr(C)]
pub(super) struct KernelFrame {
    pub x: [u64; 19],
    pub lr: u64,
    pub elr: u64,
    pub spsr: u64,
}

/// Sends a data abort at `address` inside a user-access routine to its
/// fixup. Returns whether `frame` was in one.
pub(super) fn fixup(frame: &mut KernelFrame, address: u64) -> bool {
    let start = &raw const aarch64_uaccess_start as u64;
    let end = &raw const aarch64_uaccess_end as u64;
    if !(start..end).contains(&frame.elr) {
        return false;
    }
    frame.elr = aarch64_uaccess_fault as *const () as u64;
    frame.x[1] = address;
    true
}
