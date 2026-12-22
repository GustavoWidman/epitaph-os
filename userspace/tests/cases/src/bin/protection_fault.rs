//! An instruction of the kernel ends in `SIGSEGV` without an address: the CPU
//! raises a general protection fault, which has none to tell.

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    cases::skip("an exception of x86_64");
}

#[cfg(target_arch = "x86_64")]
fn main() {
    use std::ffi::{c_int, c_void};

    use cases::{fail, sys};

    const SI_KERNEL: c_int = 0x80;

    extern "C" fn on_fault(_signal: c_int, info: *mut c_void, _context: *mut c_void) {
        // SAFETY: a `siginfo_t`, with the code at 8 and the address at 16.
        let (code, address) = unsafe {
            (
                info.cast::<c_int>().add(2).read(),
                info.cast::<u64>().add(2).read(),
            )
        };
        if (code, address) != (SI_KERNEL, 0) {
            fail(format!("code {code:#x} and address {address:#x}"));
        }
        std::process::exit(0);
    }

    let handler = on_fault as extern "C" fn(c_int, *mut c_void, *mut c_void);
    sys::set_handler(sys::SIGSEGV, handler as usize, sys::SA_SIGINFO);
    // SAFETY: the handler ends the process.
    unsafe { std::arch::asm!("hlt", options(noreturn)) }
}
