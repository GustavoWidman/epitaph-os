//! One call to a runtime service, which takes its arguments as UEFI wants
//! them: in the registers of Microsoft's convention, with room for those
//! above the fifth.

use core::sync::atomic::{AtomicU64, Ordering};

use super::{fpu, user::TrapFrame};

/// The stack pointer to go back to when the service is done or has failed, or
/// 0 while none runs.
#[unsafe(no_mangle)]
static X86_64_FIRMWARE_STACK: AtomicU64 = AtomicU64::new(0);

const RFLAGS_DF: u64 = 1 << 10;
const RFLAGS_AC: u64 = 1 << 18;

#[cfg(not(test))]
core::arch::global_asm!(
    r#"
    .text
// x86_64_firmware_call(service, arguments) -> status
    .global x86_64_firmware_call
x86_64_firmware_call:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rip + X86_64_FIRMWARE_STACK], rsp
    sub rsp, 40
    mov rcx, [rsi]
    mov rdx, [rsi + 8]
    mov r8, [rsi + 16]
    mov r9, [rsi + 24]
    mov rax, [rsi + 32]
    mov [rsp + 32], rax
    call rdi

// Where a service that raised an exception ends too, with a status in rax.
    .global x86_64_firmware_return
x86_64_firmware_return:
    mov rsp, [rip + X86_64_FIRMWARE_STACK]
    mov qword ptr [rip + X86_64_FIRMWARE_STACK], 0
    cld
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
"#
);

unsafe extern "C" {
    fn x86_64_firmware_call(service: u64, arguments: *const [u64; 5]) -> u64;
    fn x86_64_firmware_return();
}

/// Calls the service at `service` and returns its status.
///
/// # Safety
///
/// The firmware's memory is mapped where it expects it, `arguments` are what
/// the service takes, nobody else calls the firmware, and no register of a
/// program's is in the CPU that is not saved.
pub(crate) unsafe fn call(service: u64, arguments: &[u64; 5]) -> u64 {
    // The firmware may count on the rounding and the masks of a new program.
    fpu::reset();
    // SAFETY: the caller's.
    unsafe { x86_64_firmware_call(service, arguments) }
}

/// Whether a service runs that [`end_call`] can end.
pub(super) fn is_called() -> bool {
    X86_64_FIRMWARE_STACK.load(Ordering::Relaxed) != 0
}

/// Has the call return `status` that raised the exception in `frame` or that
/// its interrupt came in.
pub(super) fn end_call(frame: &mut TrapFrame, status: u64) {
    frame.rax = status;
    frame.rip = x86_64_firmware_return as *const () as u64;
    frame.rsp = X86_64_FIRMWARE_STACK.load(Ordering::Relaxed);
    frame.rflags &= !(RFLAGS_DF | RFLAGS_AC);
}
