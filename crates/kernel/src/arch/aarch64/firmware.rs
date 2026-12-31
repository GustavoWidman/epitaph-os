//! One call to a runtime service, which takes its arguments as any function
//! does.

use core::{
    arch::asm,
    sync::atomic::{AtomicU64, Ordering},
};

use super::uaccess::KernelFrame;

/// The stack pointer to go back to when the service is done or has failed, or
/// 0 while none runs.
#[unsafe(no_mangle)]
static AARCH64_FIRMWARE_STACK: AtomicU64 = AtomicU64::new(0);

#[cfg(not(test))]
core::arch::global_asm!(
    r#"
    .text
// aarch64_firmware_call(service, arguments) -> status
    .global aarch64_firmware_call
aarch64_firmware_call:
    stp x29, x30, [sp, #-96]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    adrp x8, AARCH64_FIRMWARE_STACK
    str x29, [x8, :lo12:AARCH64_FIRMWARE_STACK]
    mov x8, x0
    mov x9, x1
    ldp x0, x1, [x9]
    ldp x2, x3, [x9, #16]
    ldr x4, [x9, #32]
    blr x8

// Where a service that raised an exception ends too, with a status in x0.
    .global aarch64_firmware_return
aarch64_firmware_return:
    adrp x9, AARCH64_FIRMWARE_STACK
    ldr x8, [x9, :lo12:AARCH64_FIRMWARE_STACK]
    mov sp, x8
    str xzr, [x9, :lo12:AARCH64_FIRMWARE_STACK]
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp x29, x30, [sp], #96
    ret
"#
);

unsafe extern "C" {
    fn aarch64_firmware_call(service: u64, arguments: *const [u64; 5]) -> u64;
    fn aarch64_firmware_return();
}

/// Calls the service at `service` and returns its status.
///
/// # Safety
///
/// The firmware's memory is mapped where it expects it, `arguments` are what
/// the service takes, nobody else calls the firmware, and no register of a
/// program's is in the CPU that is not saved.
pub(crate) unsafe fn call(service: u64, arguments: &[u64; 5]) -> u64 {
    // SAFETY: the control and status of floating point, by the numbers that
    // name them without the extension, are of no use to the kernel. The rest
    // is the caller's.
    unsafe {
        asm!(
            "msr s3_3_c4_c4_0, xzr",
            "msr s3_3_c4_c4_1, xzr",
            options(nomem, nostack, preserves_flags)
        );
        aarch64_firmware_call(service, arguments)
    }
}

/// Whether a service runs that [`end_call`] can end.
pub(super) fn is_called() -> bool {
    AARCH64_FIRMWARE_STACK.load(Ordering::Relaxed) != 0
}

/// Has the call return `status` that raised the exception in `frame` or that
/// its interrupt came in. The stack pointer comes back once it does.
pub(super) fn end_call(frame: &mut KernelFrame, status: u64) {
    frame.x[0] = status;
    frame.elr = aarch64_firmware_return as *const () as u64;
}
