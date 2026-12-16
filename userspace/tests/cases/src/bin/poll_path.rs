//! Path-only descriptors are invalid for poll and wake every requested select set.

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, CWD, EBADF};
use cases::supervise::close;

const O_PATH: u64 = 0o10000000;
const POLLNVAL: u32 = 0x20;

fn main() {
    let path = text("/");
    let fd = must(call(Sys::openat, [CWD, at(&path), O_PATH, 0]), "path");
    let mut entries = [[u32::MAX, u32::MAX], [fd as u32, 0], [i32::MAX as u32, 0]];
    let mut timeout = [0u64; 2];
    let args = [
        entries.as_mut_ptr() as u64,
        entries.len() as u64,
        timeout.as_mut_ptr() as u64,
        0,
        8,
    ];
    let count = call(Sys::ppoll, args);
    let mask = entries.map(|entry| entry[1] >> 16);
    let select = || {
        let mut sets = [1u64 << fd; 3];
        let [read, write, except] = sets.each_mut().map(|word| &raw mut *word as u64);
        let mut timeout = [0u64; 2];
        let result = call(
            Sys::pselect6,
            [fd + 1, read, write, except, timeout.as_mut_ptr() as u64, 0],
        );
        (result, sets)
    };
    let selected = select();
    close(fd as i32);
    expect(select().0, Err(EBADF), "closed descriptor");
    expect(
        (count, mask, selected),
        (Ok(2), [0, POLLNVAL, POLLNVAL], (Ok(3), [1u64 << fd; 3])),
        "poll and select on a path",
    );
}
