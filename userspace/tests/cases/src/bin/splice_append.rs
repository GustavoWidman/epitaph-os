//! Splicing a pipe into an append-only description fails even without an explicit offset.

use std::fs::OpenOptions;
use std::io::{pipe, Write};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

fn main() {
    let (reader, mut writer) = must(pipe(), "pipe");
    must(writer.write_all(b"x"), "fill the pipe");
    let out = must(
        OpenOptions::new().append(true).open("/dev/null"),
        "open with O_APPEND",
    );
    let args = [
        reader.as_raw_fd() as u64,
        0,
        out.as_raw_fd() as u64,
        0,
        1,
        0,
    ];
    expect(call(Sys::splice, args), Err(EINVAL), "splice to O_APPEND");
}
