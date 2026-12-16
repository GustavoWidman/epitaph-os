//! A zero-length tee must not wait for space in a full pipe.

use std::io::{pipe, Write};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EAGAIN};

const SPLICE_F_NONBLOCK: u64 = 2;
const F_SETPIPE_SZ: u64 = 1031;
const PAGE: usize = 4096;

fn main() {
    let (reader, _writer) = must(pipe(), "source");
    let (_sink, mut writer) = must(pipe(), "destination");
    let input = reader.as_raw_fd() as u64;
    let output = writer.as_raw_fd() as u64;
    must(
        call(Sys::fcntl, [output, F_SETPIPE_SZ, PAGE as u64]),
        "shrink pipe",
    );
    must(writer.write_all(&[0; PAGE]), "fill pipe");
    let tee = |len| call(Sys::tee, [input, output, len, SPLICE_F_NONBLOCK]);
    expect(tee(1), Err(EAGAIN), "no space");
    expect(tee(0), Ok(0), "nothing to copy");
    expect(
        call(Sys::splice, [input, 0, output, 0, 0, SPLICE_F_NONBLOCK]),
        Ok(0),
        "nothing to move",
    );
}
