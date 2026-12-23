//! The routines that touch user memory through its own addresses. Each
//! keeps the bytes it has left in `rcx`, so a page fault inside one resumes
//! at a fixup that returns them with the faulting address. With SMAP on,
//! `stac` opens user pages for the copy and `clac` closes them after.

use core::{
    arch::asm,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use super::{control, cpu, user::TrapFrame};
use crate::{mm::USER_END, uaccess::Copied};

const RFLAGS_AC: u64 = 1 << 18;

/// Whether this machine has SMAP, so the routines bracket their accesses.
#[unsafe(no_mangle)]
static X86_64_SMAP: AtomicBool = AtomicBool::new(false);

/// Where `rep movsb` begins to win: it gains nothing at 512 bytes, and a tenth
/// at 1 KiB.
const LONG_COPY: usize = 512;

/// The length from which a copy to a program takes `rep movsb`, if ever.
#[unsafe(no_mangle)]
static X86_64_STRING_COPY: AtomicUsize = AtomicUsize::new(usize::MAX);

#[cfg(not(test))]
core::arch::global_asm!(
    r#"
    .pushsection .text.memory, "ax", @progbits
    .global x86_64_uaccess_start
x86_64_uaccess_start:

// x86_64_user_copy(dst, src, len) -> (left, fault): 32 bytes a round, then
// 8, then 4, then one. A word alone moves with one access, as other threads
// may change it.
    .global x86_64_user_copy
x86_64_user_copy:
    mov rcx, rdx
    cmp byte ptr [rip + X86_64_SMAP], 0
    je 2f
    stac
2:  cmp rcx, 32
    jb 4f
3:  mov rax, [rsi]
    mov r8, [rsi + 8]
    mov r9, [rsi + 16]
    mov r10, [rsi + 24]
    mov [rdi], rax
    mov [rdi + 8], r8
    mov [rdi + 16], r9
    mov [rdi + 24], r10
    add rsi, 32
    add rdi, 32
    sub rcx, 32
    cmp rcx, 32
    jae 3b
4:  cmp rcx, 8
    jb 6f
5:  mov rax, [rsi]
    mov [rdi], rax
    add rsi, 8
    add rdi, 8
    sub rcx, 8
    cmp rcx, 8
    jae 5b
6:  cmp rcx, 4
    jb 7f
    mov eax, [rsi]
    mov [rdi], eax
    add rsi, 4
    add rdi, 4
    sub rcx, 4
7:  test rcx, rcx
    jz x86_64_uaccess_done
8:  mov al, [rsi]
    mov [rdi], al
    inc rsi
    inc rdi
    dec rcx
    jnz 8b
    jmp x86_64_uaccess_done

// x86_64_user_copy_out(dst, src, len) -> (left, fault): x86_64_user_copy to
// a program, but long copies go on below where that is faster. It is slower
// where the target lies 1 to 255 bytes further into its page than the source,
// as after a `malloc`, which starts large blocks 16 bytes into a page.
    .global x86_64_user_copy_out
x86_64_user_copy_out:
    cmp rdx, [rip + X86_64_STRING_COPY]
    jb x86_64_user_copy
    mov eax, edi
    sub eax, esi
    and eax, 4095
    dec eax                         // the same place becomes the furthest
    cmp eax, 255
    jb x86_64_user_copy

// x86_64_user_copy_bytes(dst, src, len) -> (left, fault): with `rep movsb`,
// so a fault stops it at the first byte it cannot reach, with rcx the bytes
// that are left.
    .global x86_64_user_copy_bytes
x86_64_user_copy_bytes:
    mov rcx, rdx
    cmp byte ptr [rip + X86_64_SMAP], 0
    je 2f
    stac
2:  rep movsb
    jmp x86_64_uaccess_done

// x86_64_user_store_halves(dst, src, count, step) -> (left, fault): `count`
// times two bytes with one access, `step` bytes apart on both sides. What is
// left are the times.
    .global x86_64_user_store_halves
x86_64_user_store_halves:
    mov r8, rcx
    mov rcx, rdx
    cmp byte ptr [rip + X86_64_SMAP], 0
    je 2f
    stac
2:  test rcx, rcx
    jz x86_64_uaccess_done
3:  movzx eax, word ptr [rsi]
    mov [rdi], ax
    add rsi, r8
    add rdi, r8
    dec rcx
    jnz 3b

x86_64_uaccess_done:
    xor edx, edx
    mov rax, rcx
    cmp byte ptr [rip + X86_64_SMAP], 0
    je 2f
    clac
2:  ret

    .global x86_64_uaccess_end
x86_64_uaccess_end:

// Where a fault in the routines above resumes, with the faulting address
// in rdx and AC already clear.
    .global x86_64_uaccess_fault
x86_64_uaccess_fault:
    mov rax, rcx
    ret
    .popsection
"#
);

unsafe extern "C" {
    static x86_64_uaccess_start: u8;
    static x86_64_uaccess_end: u8;
    fn x86_64_uaccess_fault();
    fn x86_64_user_copy(dst: *mut u8, src: *const u8, len: usize) -> Copied;
    fn x86_64_user_copy_out(dst: *mut u8, src: *const u8, len: usize) -> Copied;
    fn x86_64_user_copy_bytes(dst: *mut u8, src: *const u8, len: usize) -> Copied;
    fn x86_64_user_store_halves(dst: *mut u8, src: *const u8, count: usize, step: usize) -> Copied;
}

/// Has the routines open user pages for themselves where the CPU asks for it.
/// Runs on each CPU.
pub(super) fn init_cpu() {
    if control::has_smap() {
        X86_64_SMAP.store(true, Ordering::Relaxed);
    }
    if cpu::copies_faster_with_strings() {
        X86_64_STRING_COPY.store(LONG_COPY, Ordering::Relaxed);
    }
}

/// Closes user pages again on an entry from user mode, whose `AC` flag
/// user code controls.
pub(super) fn close_user_pages() {
    if X86_64_SMAP.load(Ordering::Relaxed) {
        unsafe { asm!("clac", options(nomem, nostack)) };
    }
}

/// `address`, which is below `USER_END`, or that where the CPU only guesses
/// that it is: a copy that runs ahead of the comparison reads nothing of the
/// kernel's. The compiler must not know what comes out.
#[inline(always)]
pub fn limited(address: u64) -> u64 {
    let mut limited = address;
    // SAFETY: this only changes a register.
    unsafe {
        asm!(
            "cmp {address}, {end}",
            "cmova {address}, {end}",
            address = inout(reg) limited,
            end = in(reg) USER_END,
            options(pure, nomem, nostack),
        );
    }
    limited
}

/// Copies `len` bytes, 32 at a time, from `src` to `dst`.
///
/// # Safety
///
/// The kernel side of the copy must be valid for `len` bytes, and the user
/// side must lie below `USER_END`.
pub unsafe fn copy(dst: *mut u8, src: *const u8, len: usize) -> Copied {
    unsafe { x86_64_user_copy(dst, src, len) }
}

/// Copies like [`copy`] to user memory at `dst`, long ones the way that
/// suits this CPU best.
///
/// # Safety
///
/// As for [`copy`].
pub unsafe fn copy_out(dst: *mut u8, src: *const u8, len: usize) -> Copied {
    unsafe { x86_64_user_copy_out(dst, src, len) }
}

/// Copies like [`copy`], a byte at a time.
///
/// # Safety
///
/// As for [`copy`].
pub unsafe fn copy_bytes(dst: *mut u8, src: *const u8, len: usize) -> Copied {
    unsafe { x86_64_user_copy_bytes(dst, src, len) }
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
    unsafe { x86_64_user_store_halves(dst, src, count, step) }
}

/// Whether the kernel can reach user pages, which only the routines may.
#[cfg(feature = "ktest")]
pub fn is_open() -> bool {
    let flags: u64;
    // SAFETY: this only reads the flags.
    unsafe { asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
    flags & RFLAGS_AC != 0
}

/// Sends a page fault at `address` inside a user-access routine to its
/// fixup. Returns whether `frame` was in one.
pub(super) fn fixup(frame: &mut TrapFrame, address: u64) -> bool {
    let start = &raw const x86_64_uaccess_start as u64;
    let end = &raw const x86_64_uaccess_end as u64;
    if !(start..end).contains(&frame.rip) {
        return false;
    }
    frame.rip = x86_64_uaccess_fault as *const () as u64;
    frame.rdx = address;
    frame.rflags &= !RFLAGS_AC;
    true
}
