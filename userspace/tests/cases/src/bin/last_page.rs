//! The end of a program's addresses. On `x86_64` the last page of the lower
//! half cannot be mapped, as a system call at its end would return to an
//! address that the CPU refuses. One at the end of the page before finds
//! nothing behind it and ends the process.

use cases::identity::expect;
use cases::raw::{call, Sys};
use cases::sys;

const PAGE: u64 = 4096;
const LAST: u64 = (1 << 47) - PAGE;

/// Maps the page at `address` for code, and nothing else there.
fn map(address: u64) -> Result<u64, i32> {
    const PROT_ALL: u64 = 7;
    const MAP_PRIVATE_ANONYMOUS: u64 = 0x22;
    const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
    let flags = MAP_PRIVATE_ANONYMOUS | MAP_FIXED_NOREPLACE;
    call(Sys::mmap, [address, PAGE, PROT_ALL, flags, u64::MAX, 0])
}

#[cfg(target_arch = "x86_64")]
fn call_at_the_end() {
    const ENOMEM: i32 = 12;
    if map(LAST + PAGE).is_ok() {
        // The CPU has five levels of page tables and the kernel uses them.
        return;
    }
    expect(map(LAST), Err(ENOMEM), "the last page");
    let pid = sys::spawn(|| {
        // The stack may be there already.
        let _ = map(LAST - PAGE);
        let code = [0x0fu8, 0x05];
        let place = LAST - code.len() as u64;
        // SAFETY: the page is the child's own, and what comes of the jump is
        // the test.
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), place as *mut u8, code.len());
            std::arch::asm!("jmp {}", in(reg) place, in("rax") Sys::getppid.number(), options(noreturn));
        }
    });
    let ended = sys::term_signal(sys::wait(pid));
    expect(ended, Some(sys::SIGSEGV), "a system call at the end");
}

#[cfg(not(target_arch = "x86_64"))]
fn call_at_the_end() {
    let pid = sys::spawn(|| i32::from(map(LAST).is_err()));
    expect(sys::wait(pid), 0, "the last page");
}

fn main() {
    call_at_the_end();
}
