//! `PR_SET_MM` says where a program's arguments are, which is what
//! `/proc/<pid>/cmdline` shows. They cannot end before they start, nor be
//! where no memory can be, and a range that leads over nothing does no harm.

use std::fs;

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, EINVAL};

const PR_SET_MM_ARG_START: u64 = 8;
const PR_SET_MM_ARG_END: u64 = 9;

fn place(which: u64, address: u64) -> Result<u64, i32> {
    const PR_SET_MM: u64 = 35;
    call(Sys::prctl, [PR_SET_MM, which, address, 0, 0])
}

fn main() {
    // The stack, with the arguments, is above this.
    let name = text("another");
    let (start, end) = (at(&name), at(&name) + name.as_bytes().len() as u64);
    must(place(PR_SET_MM_ARG_START, start), "a new start");
    must(place(PR_SET_MM_ARG_END, end), "a new end");
    let shown = fs::read("/proc/self/cmdline").unwrap();
    expect(shown.starts_with(b"another"), true, "the arguments shown");

    for (which, address, what) in [
        (PR_SET_MM_ARG_START, end + 1, "a start past the end"),
        (PR_SET_MM_ARG_END, start - 1, "an end before the start"),
        (PR_SET_MM_ARG_START, 0x10, "a start below all memory"),
        (PR_SET_MM_ARG_START, u64::MAX, "a start past all memory"),
    ] {
        expect(place(which, address), Err(EINVAL), what);
    }
    expect(fs::read("/proc/self/cmdline").unwrap(), shown, "what stays");

    // Terabytes of nothing.
    must(place(PR_SET_MM_ARG_START, 1 << 20), "a start far away");
    must(fs::read("/proc/self/cmdline").map_err(|_| 0), "cmdline");
}
