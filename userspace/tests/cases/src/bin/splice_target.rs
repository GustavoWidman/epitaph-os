//! A pipe cannot splice into an eventfd even when the pipe is empty.

use std::io::pipe;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

fn main() {
    let (reader, _writer) = must(pipe(), "pipe");
    let out = must(call(Sys::eventfd2, [0, 0]), "eventfd");
    let args = [reader.as_raw_fd() as u64, 0, out, 0, 1, 2];
    expect(
        call(Sys::splice, args),
        Err(EINVAL),
        "nonblocking splice to an eventfd",
    );
}
