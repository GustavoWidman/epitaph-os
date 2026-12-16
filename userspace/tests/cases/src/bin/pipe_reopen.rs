//! Reopening an anonymous pipe with no writer still reports hangup.

use std::fs::File;
use std::io::pipe;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::supervise::{ready, POLLHUP, POLLIN};

fn main() {
    let (reader, writer) = must(pipe(), "pipe");
    drop(writer);
    let path = format!("/proc/self/fd/{}", reader.as_raw_fd());
    let again = must(File::open(path), "reopen");
    expect(ready(again.as_raw_fd(), POLLIN), POLLHUP, "no writer");
}
