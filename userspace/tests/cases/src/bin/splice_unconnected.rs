//! A stream without a peer cannot supply data to splice.

use std::io::pipe;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

fn main() {
    let socket = must(
        call(Sys::socket, [1, 1 | 0o4000, 0]),
        "nonblocking Unix stream",
    );
    let (_reader, writer) = must(pipe(), "pipe");
    let args = [socket, 0, writer.as_raw_fd() as u64, 0, 1, 0];
    expect(call(Sys::splice, args), Err(EINVAL), "unconnected stream");
}
