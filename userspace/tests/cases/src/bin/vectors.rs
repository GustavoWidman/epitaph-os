//! `writev` with lengths no buffer of the kernel's could hold: all bytes of
//! a long one arrive in order, and what is past the most a call moves is
//! left out.

use std::fs::File;
use std::os::fd::AsRawFd;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

/// `MAX_RW_COUNT`.
const MOST: u64 = 0x7fff_f000;

fn writev(file: &File, vectors: &[(u64, u64)]) -> Result<u64, i32> {
    let args = [
        file.as_raw_fd() as u64,
        vectors.as_ptr() as u64,
        vectors.len() as u64,
    ];
    call(Sys::writev, args)
}

fn main() {
    let open = |path: &str| File::create(path).unwrap_or_else(|err| fail(err));
    let bytes: Vec<u8> = (0..1_500_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let vector = (bytes.as_ptr() as u64, bytes.len() as u64);
    let path = "/tmp/vectors";
    let written = must(writev(&open(path), &[vector, (0, 0), vector]), "writev");
    expect(written, 2 * vector.1, "the bytes it wrote");
    let found = std::fs::read(path).unwrap_or_else(|err| fail(err));
    if found != [&bytes[..], &bytes[..]].concat() {
        fail("writev wrote something else");
    }
    let _ = std::fs::remove_file(path);

    let null = open("/dev/null");
    // Short enough to end before the address space does.
    let long = (vector.0, 1 << 26);
    expect(writev(&null, &[long; 40]), Ok(MOST), "a huge writev");
    let negative = writev(&null, &[vector, (vector.0, u64::MAX)]);
    expect(negative, Err(EINVAL), "a vector of a negative length");
}
