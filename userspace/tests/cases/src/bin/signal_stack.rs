//! An alternate signal stack that would reach past the last address:
//! `sigaltstack` takes it, and the signal that should run on it ends the
//! process.

use std::ffi::c_int;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::{sys, trace};

const SA_ONSTACK: c_int = 0x0800_0000;

extern "C" fn handle(_: c_int) {
    // SAFETY: ends the process.
    unsafe { sys::_exit(1) }
}

fn main() {
    let pid = sys::spawn(|| {
        sys::set_handler(sys::SIGUSR1, handle as *const () as usize, SA_ONSTACK);
        // Its address, flags and size.
        let stack = [u64::MAX - 4095, 0, 1 << 20];
        let args = [stack.as_ptr() as u64, 0];
        must(call(Sys::sigaltstack, args), "sigaltstack");
        trace::raise(sys::SIGUSR1);
        2
    });
    let ended = sys::term_signal(sys::wait(pid));
    expect(ended, Some(sys::SIGSEGV), "a stack without an end");
}
