//! What a child of `clone3` does about signals: what its parent does, or
//! with `CLONE_CLEAR_SIGHAND` the default wherever the parent has a handler.
//! And the sizes of its arguments that `clone3` refuses.

use std::ffi::c_int;
use std::fs;

use cases::identity::expect;
use cases::raw::{call, Sys, E2BIG, EINVAL};
use cases::supervise::{clone3, CloneArgs};
use cases::sys;

const CLONE_VM: u64 = 0x100;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;

const CAUGHT: c_int = 1;
const IGNORED: c_int = 2;

extern "C" fn handler(_signal: c_int) {}

/// [`CAUGHT`] if the caller has a handler for `SIGUSR1`, and [`IGNORED`] if
/// it ignores `SIGUSR2`.
fn handling() -> c_int {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let has = |name: &str, signal: c_int| {
        let mask = status.lines().find_map(|line| line.strip_prefix(name));
        let mask = mask.and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok());
        mask.is_some_and(|mask| mask & 1 << (signal - 1) != 0)
    };
    let caught = has("SigCgt:", sys::SIGUSR1);
    let ignored = has("SigIgn:", sys::SIGUSR2);
    (c_int::from(caught) * CAUGHT) | (c_int::from(ignored) * IGNORED)
}

fn in_child(flags: u64) -> Result<Option<c_int>, i32> {
    let args = CloneArgs {
        flags,
        ..CloneArgs::fork()
    };
    clone3(&args, handling).map(|child| sys::exit_code(sys::wait(child)))
}

fn sizes() {
    // No flags and no exit signal, were they taken.
    let args = [0u64; 1024];
    let refused = |size: u64| call(Sys::clone3, [args.as_ptr() as u64, size]);
    expect(refused(0), Err(EINVAL), "no arguments");
    expect(refused(63), Err(EINVAL), "fewer than ever");
    expect(refused(4097), Err(E2BIG), "more than a page");
    expect(refused(u64::MAX), Err(E2BIG), "more than there is");
}

fn main() {
    sizes();
    sys::set_handler(sys::SIGUSR1, handler as *const () as usize, 0);
    sys::set_handler(sys::SIGUSR2, sys::SIG_IGN, 0);
    let both = Some(CAUGHT | IGNORED);
    expect(Some(handling()), both, "the parent");
    expect(in_child(0), Ok(both), "a child");
    let cleared = in_child(CLONE_CLEAR_SIGHAND);
    expect(cleared, Ok(Some(IGNORED)), "a child without handlers");
    expect(Some(handling()), both, "the parent after it");
    let shared = in_child(CLONE_VM | CLONE_SIGHAND | CLONE_CLEAR_SIGHAND);
    expect(shared, Err(EINVAL), "shared handlers without handlers");
}
