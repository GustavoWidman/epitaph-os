//! Partly reading the first of two pages does not free a pipe buffer.

use std::io::{pipe, Read, Write};
use std::os::fd::AsRawFd;

use cases::ev::O_NONBLOCK;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EAGAIN, EBUSY};
use cases::supervise::{ready, POLLOUT};

const F_SETPIPE_SZ: u64 = 1031;
const F_SETFL: u64 = 4;
const PAGE: usize = 4096;

fn main() {
    let (mut reader, mut writer) = must(pipe(), "pipe");
    let fd = writer.as_raw_fd() as u64;
    let resize = |pages: usize| call(Sys::fcntl, [fd, F_SETPIPE_SZ, (pages * PAGE) as u64]);
    must(resize(2), "two pages");
    must(
        call(Sys::fcntl, [fd, F_SETFL, O_NONBLOCK as u64]),
        "nonblocking writes",
    );
    must(writer.write_all(&[0; PAGE + 1]), "one page and a byte");
    must(reader.read_exact(&mut [0; 1]), "leave a partial page");
    expect(resize(1), Err(EBUSY), "two occupied pages");
    expect(ready(fd as i32, POLLOUT), 0, "no free page");
    let page = [1u8; PAGE];
    expect(
        call(Sys::write, [fd, page.as_ptr() as u64, PAGE as u64]),
        Err(EAGAIN),
        "atomic write",
    );
    must(reader.read_exact(&mut [0; PAGE - 1]), "finish page");
    expect(ready(fd as i32, POLLOUT), POLLOUT, "one free page");
    must(resize(1), "one occupied page");
}
