//! Directories have no splice read operation.

use std::fs::File;
use std::io::pipe;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

fn main() {
    let dir = must(File::open("/"), "open root");
    let (_reader, writer) = must(pipe(), "pipe");
    let args = [
        dir.as_raw_fd() as u64,
        0,
        writer.as_raw_fd() as u64,
        0,
        1,
        0,
    ];
    expect(
        call(Sys::splice, args),
        Err(EINVAL),
        "splice from directory",
    );
}
