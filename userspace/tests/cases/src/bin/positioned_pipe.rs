//! A positional write to either end of a pipe fails before checking the access mode.

use std::io::pipe;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, ESPIPE};

fn main() {
    let (reader, writer) = must(pipe(), "pipe");
    let vector = [c"x".as_ptr() as u64, 1];
    for fd in [reader.as_raw_fd(), writer.as_raw_fd()] {
        let args = [fd as u64, vector.as_ptr() as u64, 1, 0, 0, 0];
        expect(
            call(Sys::pwritev2, args),
            Err(ESPIPE),
            "a positional pipe write",
        );
    }
}
