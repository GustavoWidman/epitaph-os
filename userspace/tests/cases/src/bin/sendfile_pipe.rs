//! A sendfile fallback to read must still find the bytes in its input pipe.

use std::fs::File;
use std::io::{pipe, Read, Write};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL, ESPIPE};

fn main() {
    let (mut reader, mut writer) = must(pipe(), "pipe");
    must(writer.write_all(b"abc"), "fill pipe");
    drop(writer);
    let output = must(File::create("/dev/null"), "open sink");
    let send = |offset| {
        call(
            Sys::sendfile,
            [
                output.as_raw_fd() as u64,
                reader.as_raw_fd() as u64,
                offset,
                3,
            ],
        )
    };
    let mut position = 0i64;
    expect(
        send(&raw mut position as u64),
        Err(ESPIPE),
        "explicit position",
    );
    expect(send(0), Err(EINVAL), "pipe as source");
    let mut bytes = [0; 3];
    must(reader.read_exact(&mut bytes), "fallback");
    expect(&bytes, b"abc", "unconsumed bytes");
}
