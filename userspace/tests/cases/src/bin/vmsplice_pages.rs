//! Changing a page lent to a pipe before reading it changes the data read.

use std::io::{pipe, Read};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE};
use cases::raw::{call, Sys};

fn main() {
    let (mut reader, writer) = must(pipe(), "pipe");
    let page = Region::anonymous(1, MAP_PRIVATE);
    page.set(0, b'a');
    let vector = [page.at as u64, 1];
    let args = [writer.as_raw_fd() as u64, vector.as_ptr() as u64, 1, 0];
    expect(call(Sys::vmsplice, args), Ok(1), "lend a byte");
    page.set(0, b'b');
    let mut got = [0];
    must(reader.read_exact(&mut got), "read");
    expect(got, [b'b'], "byte still in the page");
}
