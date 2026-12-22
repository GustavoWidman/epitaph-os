//! Appending a copy of a file to itself only overlaps beyond EOF, and the ends
//! of a copy have to fit in 64 bits.

use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL, EOVERFLOW};

fn main() {
    let path = "/tmp/copy-range-eof";
    must(fs::write(path, b"abc"), "source");
    let file = must(OpenOptions::new().read(true).write(true).open(path), "open");
    let fd = file.as_raw_fd() as u64;
    let copy_of = |from: &mut i64, to: &mut i64, len: u64| {
        call(
            Sys::copy_file_range,
            [fd, &raw mut *from as u64, fd, &raw mut *to as u64, len, 0],
        )
    };
    let copy = |from: &mut i64, to: &mut i64| copy_of(from, to, 64);
    let refused = copy_of(&mut 1, &mut 0, u64::MAX);
    expect(refused, Err(EOVERFLOW), "the end of the source wraps");
    let refused = copy_of(&mut 0, &mut 1, u64::MAX);
    expect(refused, Err(EOVERFLOW), "the end of the copy wraps");
    expect(copy(&mut 0, &mut 2), Err(EINVAL), "one byte in common");
    let (mut from, mut to) = (0, 3);
    expect(copy(&mut from, &mut to), Ok(3), "copy to the end");
    expect((from, to), (3, 6), "positions");
    expect(
        must(fs::read(path), "contents"),
        b"abcabc".to_vec(),
        "appended copy",
    );
    expect(copy(&mut to, &mut from), Ok(0), "start at EOF");
    must(fs::remove_file(path), "remove");
}
