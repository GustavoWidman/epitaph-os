//! The ChaCha20 block function (RFC 8439), run on several blocks at once in
//! the CPU's vector registers.

use core::arch::naked_asm;

/// The bytes of a key.
pub const KEY: usize = 32;
/// The bytes of the key stream one value of the counter stands for.
pub const BLOCK: usize = 64;

/// How many bytes of the key stream one pass makes.
#[cfg(target_arch = "aarch64")]
pub const PASS: usize = 6 * BLOCK;
#[cfg(target_arch = "x86_64")]
pub const PASS: usize = 3 * BLOCK;

/// Fills `out`, a whole number of passes long, with the key stream of `key`
/// under a zero nonce, from block `counter` on.
pub fn stream(key: &[u8; KEY], counter: u64, out: &mut [u8]) {
    stream_with(key, 0, counter, out);
}

/// [`stream`] under a nonce of four zero bytes and `nonce` in little-endian
/// order.
pub fn stream_with(key: &[u8; KEY], nonce: u64, counter: u64, out: &mut [u8]) {
    let (passes, rest) = out.as_chunks_mut::<PASS>();
    assert!(rest.is_empty(), "a part of a pass");
    if !passes.is_empty() {
        // SAFETY: `out` has room for that many passes.
        unsafe { run(key, counter, passes.as_mut_ptr(), passes.len(), nonce) };
    }
}

/// Writes `passes` passes, at least one, to `out`.
///
/// A kernel that keeps the user's vector registers in the CPU may call it
/// anywhere, an interrupt handler included: it puts back every register it
/// used, which also leaves no key material in them.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn run(
    key: *const [u8; KEY],
    counter: u64,
    out: *mut [u8; PASS],
    passes: usize,
    nonce: u64,
) {
    naked_asm!(
        include_str!("chacha/aarch64.S"),
        r#"
        sub sp, sp, #512
        stp q0, q1, [sp]
        stp q2, q3, [sp, #32]
        stp q4, q5, [sp, #64]
        stp q6, q7, [sp, #96]
        stp q8, q9, [sp, #128]
        stp q10, q11, [sp, #160]
        stp q12, q13, [sp, #192]
        stp q14, q15, [sp, #224]
        stp q16, q17, [sp, #256]
        stp q18, q19, [sp, #288]
        stp q20, q21, [sp, #320]
        stp q22, q23, [sp, #352]
        stp q24, q28, [sp, #384]
        stp q29, q30, [sp, #416]
        str q31, [sp, #448]
        chacha_load x0
    3:
        chacha_pass x1, x2, x4
        subs x3, x3, #1
        b.ne 3b
        ldp q0, q1, [sp]
        ldp q2, q3, [sp, #32]
        ldp q4, q5, [sp, #64]
        ldp q6, q7, [sp, #96]
        ldp q8, q9, [sp, #128]
        ldp q10, q11, [sp, #160]
        ldp q12, q13, [sp, #192]
        ldp q14, q15, [sp, #224]
        ldp q16, q17, [sp, #256]
        ldp q18, q19, [sp, #288]
        ldp q20, q21, [sp, #320]
        ldp q22, q23, [sp, #352]
        ldp q24, q28, [sp, #384]
        ldp q29, q30, [sp, #416]
        ldr q31, [sp, #448]
        add sp, sp, #512
        ret
        "#,
        include_str!("chacha/aarch64_end.S"),
        options(raw)
    )
}

/// As on aarch64.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn run(
    key: *const [u8; KEY],
    counter: u64,
    out: *mut [u8; PASS],
    passes: usize,
    nonce: u64,
) {
    naked_asm!(
        include_str!("chacha/x86_64.S"),
        r#"
        sub rsp, 256
        .irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        movups [rsp + 16 * \i], xmm\i
        .endr
    3:
        chacha_pass rdi, rsi, rdx, r8
        dec rcx
        jnz 3b
        .irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        movups xmm\i, [rsp + 16 * \i]
        .endr
        add rsp, 256
        ret
        "#,
        include_str!("chacha/x86_64_end.S"),
        options(raw)
    )
}
