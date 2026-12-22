//! F_DUPFD_QUERY tells whether two descriptors share one open file description.

use std::fs::File;
use std::io::pipe;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EBADF};

fn main() {
    const F_DUPFD_QUERY: u64 = 1027;
    let file = must(File::open("/"), "open /");
    let same = must(file.try_clone(), "duplicate the descriptor");
    let another = must(File::open("/"), "open / again");
    let (read, write) = must(pipe(), "pipe");
    let [first, copy, second] = [&file, &same, &another].map(|f| f.as_raw_fd() as u64);
    let query = |one: u64, other: u64| call(Sys::fcntl, [one, F_DUPFD_QUERY, other]);

    for (one, other) in [(first, first), (first, copy), (copy, first)] {
        expect(query(one, other), Ok(1), "one description");
    }
    expect(query(first, second), Ok(0), "a file opened twice");
    let ends = [read.as_raw_fd() as u64, write.as_raw_fd() as u64];
    expect(query(ends[0], ends[1]), Ok(0), "the ends of a pipe");
    expect(
        query(first, 1 << 32 | copy),
        Ok(1),
        "the argument is an int",
    );
    for closed in [1000, u64::from(u32::MAX)] {
        expect(query(first, closed), Err(EBADF), "the other is closed");
        expect(query(closed, first), Err(EBADF), "the one is closed");
    }
}
