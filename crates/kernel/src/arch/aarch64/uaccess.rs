//! The routines that touch user memory through its own addresses. They
//! reach it only with `ldtr` and `sttr`, which check the EL0 permissions,
//! so a page user code may not touch faults here too, and PAN stays on.
//! Each keeps the bytes it has left in `x2`, so a data abort inside one
//! resumes at a fixup that returns them with the faulting address.

use crate::uaccess::Copied;

#[cfg(not(test))]
core::arch::global_asm!(
    r#"
    .pushsection .text.memory, "ax", %progbits
    .global aarch64_uaccess_start
aarch64_uaccess_start:

// aarch64_user_copy_from(dst, src, len) -> (left, fault): from user memory,
// 32 bytes a round, then 8, then 4, then one. A word alone moves with one
// access, as other threads may change it.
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
    b.lo 6f
5:  ldtr x3, [x1]
    str x3, [x0], #8
    add x1, x1, #8
    sub x2, x2, #8
    cmp x2, #8
    b.hs 5b
6:  cmp x2, #4
    b.lo aarch64_user_copy_from_bytes
    ldtr w3, [x1]
    str w3, [x0], #4
    add x1, x1, #4
    sub x2, x2, #4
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
    b.lo 6f
5:  ldr x3, [x1], #8
    sttr x3, [x0]
    add x0, x0, #8
    sub x2, x2, #8
    cmp x2, #8
    b.hs 5b
6:  cmp x2, #4
    b.lo aarch64_user_copy_to_bytes
    ldr w3, [x1], #4
    sttr w3, [x0]
    add x0, x0, #4
    sub x2, x2, #4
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

// aarch64_user_store_halves(dst, src, count, step) -> (left, fault): `count`
// times two bytes with one access, `step` bytes apart on both sides. What is
// left are the times.
    .global aarch64_user_store_halves
aarch64_user_store_halves:
    cbz x2, 3f
2:  ldrh w4, [x1]
    sttrh w4, [x0]
    add x1, x1, x3
    add x0, x0, x3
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
    .popsection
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
    fn aarch64_user_store_halves(dst: *mut u8, src: *const u8, count: usize, step: usize)
        -> Copied;
}

/// `address`, which is below `USER_END`, without the bit that would make it one
/// of the kernel's where the CPU only guesses that it is below. The compiler
/// must not know what comes out.
#[inline(always)]
pub fn limited(address: u64) -> u64 {
    let mut limited = address;
    // SAFETY: this only changes a register.
    unsafe {
        core::arch::asm!(
            "bic {0}, {0}, #(1 << 55)",
            inout(reg) limited,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    limited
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

/// Copies two bytes `count` times from `src` to user memory at `dst`, and goes
/// on by `step` bytes on both sides each time. What the result has left are
/// times, not bytes.
///
/// # Safety
///
/// `src` must be valid for `count` times `step` bytes, and as many from `dst`
/// on must lie below `USER_END`.
pub unsafe fn store_halves(dst: *mut u8, src: *const u8, count: usize, step: usize) -> Copied {
    unsafe { aarch64_user_store_halves(dst, src, count, step) }
}

/// Whether the kernel can reach user pages. It never can, as the routines act
/// with the rights of EL0.
#[cfg(feature = "ktest")]
pub fn is_open() -> bool {
    false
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
