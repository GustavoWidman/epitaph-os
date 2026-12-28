//! `sigaltstack` with one place for the new stack and the old one, one that
//! is set only until a handler starts, and a stack that would reach past the
//! last address: `sigaltstack` takes it, and the signal that should run on it
//! ends the process.

use std::ffi::c_int;
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

use cases::identity::{expect, isolated, must};
use cases::raw::{call, Sys, EPERM};
use cases::{sys, trace};

const SA_ONSTACK: c_int = 0x0800_0000;
const SS_ONSTACK: u64 = 1;
const SS_DISABLE: u64 = 2;
const SS_AUTODISARM: u64 = 1 << 31;

extern "C" fn handle(_: c_int) {
    // SAFETY: ends the process.
    unsafe { sys::_exit(1) }
}

/// `sigaltstack` with `stack` as the new one if `sets`, and as the place for
/// the old one.
fn swap(stack: &mut [u64; 3], sets: bool) {
    let place = stack as *mut [u64; 3] as u64;
    let new = if sets { place } else { 0 };
    must(call(Sys::sigaltstack, [new, place]), "sigaltstack");
}

/// The stack that is set, as its address, flags and size.
fn setting() -> [u64; 3] {
    let mut stack = [0; 3];
    swap(&mut stack, false);
    stack
}

/// A stack around the one that the caller runs on can be changed only if it
/// is not in use, and one that a handler's start takes away never is.
fn set_while_on_it() {
    let here = [0u8; 1];
    let start = (here.as_ptr() as u64 & !4095) - (64 << 10);
    let set = |flags: u64| {
        let stack = [start, flags, 128 << 10];
        call(Sys::sigaltstack, [stack.as_ptr() as u64, 0])
    };
    let off = [0, SS_DISABLE, 0];
    must(call(Sys::sigaltstack, [off.as_ptr() as u64, 0]), "no stack");
    expect(set(SS_AUTODISARM), Ok(0), "one that goes");
    let what = "the flags of one that goes";
    expect(setting()[1] as u32 as u64, SS_AUTODISARM, what);
    expect(set(0), Ok(0), "one that stays in its place");
    expect(setting()[1] as u32 as u64, SS_ONSTACK, "its flags");
    expect(set(SS_AUTODISARM), Err(EPERM), "a change of that one");
}

static FLAGS: AtomicI32 = AtomicI32::new(-1);

extern "C" fn note_flags(_: c_int) {
    FLAGS.store(setting()[1] as i32, SeqCst);
}

/// Every handler takes the stack away while it runs, also one that has no use
/// for it.
fn until_a_handler() {
    let memory = vec![0u8; 64 << 10];
    let mut stack = [memory.as_ptr() as u64, SS_AUTODISARM, 64 << 10];
    swap(&mut stack, true);
    let set = setting();
    for flags in [0, SA_ONSTACK] {
        FLAGS.store(-1, SeqCst);
        sys::set_handler(sys::SIGUSR1, note_flags as *const () as usize, flags);
        trace::raise(sys::SIGUSR1);
        let what = format!("the stack in a handler with flags {flags:#x}");
        expect(FLAGS.load(SeqCst), SS_DISABLE as i32, &what);
        expect(setting(), set, "the stack after it");
    }
}

fn main() {
    // The C library or Rust may have set one.
    let mut before = [0; 3];
    swap(&mut before, false);
    let new = [1 << 20, 0, 1 << 16];
    let mut stack = new;
    swap(&mut stack, true);
    expect(stack, before, "the stack before");
    swap(&mut stack, false);
    expect(stack, new, "the stack that was set");

    isolated(set_while_on_it);
    isolated(until_a_handler);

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
