// standalone: Gives up its stack.
//! `rt_sigreturn` without a frame raises `SIGSEGV`, and the handler finds 0 as
//! the result of the call, whatever the register had before. So it does if the
//! frame would go past the last address.

use std::ffi::{c_int, c_void};

use abi::{Pod, SigaltStack};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::{fail, sys};

const SA_ONSTACK: c_int = 0x0800_0000;

/// Where the `ucontext` has the register of the result, `rax` or `x0`.
const RESULT: usize = if cfg!(target_arch = "x86_64") {
    144
} else {
    184
};

/// Stack pointers without a frame, which on `x86_64` would begin 8 bytes below.
const NOWHERE: [u64; 3] = [0x1000, 0, 0u64.wrapping_sub(16)];

extern "C" fn on_fault(_signal: c_int, _info: *mut c_void, context: *mut c_void) {
    // SAFETY: the kernel's `ucontext`, which has the register there.
    let result = unsafe { context.cast::<u8>().add(RESULT).cast::<u64>().read() };
    if result != 0 {
        fail(format!("the call returned {result:#x}, want 0"));
    }
    std::process::exit(0);
}

fn main() {
    let stack = Box::leak(vec![0u128; 8192].into_boxed_slice());
    let alternate = SigaltStack {
        ss_sp: stack.as_ptr() as u64,
        ss_size: size_of_val(stack) as u64,
        ..SigaltStack::zeroed()
    };
    let args = [&raw const alternate as u64, 0];
    must(call(Sys::sigaltstack, args), "sigaltstack");
    let handler = on_fault as extern "C" fn(c_int, *mut c_void, *mut c_void);
    let flags = sys::SA_SIGINFO | SA_ONSTACK;
    sys::set_handler(sys::SIGSEGV, handler as usize, flags);
    for stack in NOWHERE {
        let child = sys::spawn(|| return_from(stack));
        let name = format!("how a return from {stack:#x} ended");
        expect(sys::wait(child), 0, &name);
    }
}

fn return_from(stack: u64) -> ! {
    // SAFETY: the handler has a stack of its own and ends the process.
    unsafe {
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!(
            "mov sp, {nowhere}",
            "mov x0, #0x1234",
            "mov x8, #139",
            "svc #0",
            "brk #1",
            nowhere = in(reg) stack,
            options(noreturn),
        );
        #[cfg(target_arch = "x86_64")]
        std::arch::asm!(
            "mov rsp, {nowhere}",
            "mov eax, 15",
            "syscall",
            "ud2",
            nowhere = in(reg) stack,
            options(noreturn),
        );
    }
}
