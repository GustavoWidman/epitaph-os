//! A pipe size that cannot round up to a power of two in an unsigned int.

use std::io::pipe;
use std::os::fd::AsRawFd;

use cases::identity::{become_user, expect, must};
use cases::raw::{call, Sys, EINVAL};

fn main() {
    const F_SETPIPE_SZ: u64 = 1031;
    become_user(1000, 1000, &[]);
    let (_reader, writer) = must(pipe(), "pipe");
    let args = [writer.as_raw_fd() as u64, F_SETPIPE_SZ, (1 << 31) + 1];
    expect(call(Sys::fcntl, args), Err(EINVAL), "oversized pipe");
}
