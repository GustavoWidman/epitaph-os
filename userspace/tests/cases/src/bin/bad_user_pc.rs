//! A signal that sends user code to an address it cannot run ends the
//! process with `SIGSEGV`, never the kernel: once through a handler address
//! past the user half, once through a signal frame whose saved program
//! counter a handler rewrote before returning.

use std::ffi::{c_int, c_void};
use std::hint::black_box;

use cases::fail;
use cases::sys;

/// The first address past the 47-bit user half. On x86_64 it is not
/// canonical; on aarch64 nothing is mapped there.
const BAD_PC: u64 = 1 << 47;

/// Where the interrupted stack pointer and program counter sit in the
/// `ucontext` the kernel hands an `SA_SIGINFO` handler: `rsp` and `rip` of
/// `struct sigcontext` on x86_64, `sp` and `pc` on aarch64.
#[cfg(target_arch = "x86_64")]
const SP_OFFSET: usize = 160;
#[cfg(target_arch = "x86_64")]
const PC_OFFSET: usize = 168;
#[cfg(target_arch = "aarch64")]
const SP_OFFSET: usize = 432;
#[cfg(target_arch = "aarch64")]
const PC_OFFSET: usize = 440;

/// Exit code of a child whose saved stack pointer is not where the layout
/// above puts it, so that the rewrite would hit some other field.
const LAYOUT_MISMATCH: c_int = 3;

extern "C" fn rewrite_pc(_signal: c_int, _info: *mut c_void, context: *mut c_void) {
    let local = 0u8;
    let here = black_box(&raw const local) as u64;
    let base = context.cast::<u8>();
    // SAFETY: `context` is the kernel's `ucontext`, which holds both fields.
    let sp = unsafe { base.add(SP_OFFSET).cast::<u64>().read_unaligned() };
    // The handler runs on the interrupted stack, just below the frame.
    if sp.abs_diff(here) > 64 * 1024 {
        // SAFETY: plain libc call.
        unsafe { sys::_exit(LAYOUT_MISMATCH) };
    }
    // SAFETY: as above; `rt_sigreturn` loads the program counter from here.
    unsafe { base.add(PC_OFFSET).cast::<u64>().write_unaligned(BAD_PC) };
}

fn main() {
    expect_segv("a handler past the user half", || {
        sys::set_handler(sys::SIGUSR1, BAD_PC as usize, 0);
        raise_usr1()
    });
    expect_segv("a signal frame returning past the user half", || {
        sys::set_handler(
            sys::SIGUSR1,
            rewrite_pc as extern "C" fn(c_int, *mut c_void, *mut c_void) as usize,
            sys::SA_SIGINFO,
        );
        raise_usr1()
    });
}

fn raise_usr1() -> c_int {
    // SAFETY: plain libc calls.
    unsafe { sys::kill(sys::getpid(), sys::SIGUSR1) };
    0
}

fn expect_segv(what: &str, child: impl FnOnce() -> c_int) {
    let status = sys::wait(sys::spawn(child));
    match (sys::term_signal(status), sys::exit_code(status)) {
        (Some(sys::SIGSEGV), _) => {}
        (_, Some(LAYOUT_MISMATCH)) => fail(format!(
            "{what}: the saved stack pointer is not at offset {SP_OFFSET} of the ucontext"
        )),
        (Some(signal), _) => fail(format!(
            "{what}: killed by signal {signal}, expected SIGSEGV"
        )),
        (_, Some(code)) => fail(format!("{what}: exited with {code}, expected SIGSEGV")),
        _ => fail(format!("{what}: wait status {status:#x}")),
    }
}
