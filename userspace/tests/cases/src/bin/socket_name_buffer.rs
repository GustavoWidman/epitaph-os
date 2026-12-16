//! A null getsockname buffer is valid only when the caller offers no space.

use std::net::UdpSocket;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EFAULT};

fn main() {
    let sock = must(UdpSocket::bind("127.0.0.1:0"), "bind");
    let mut len = 16i32;
    let args = [sock.as_raw_fd() as u64, 0, &raw mut len as u64];
    expect(call(Sys::getsockname, args), Err(EFAULT), "null buffer");
    len = 0;
    must(
        call(Sys::getsockname, [args[0], 0, &raw mut len as u64]),
        "probe address size",
    );
    expect(len, 16, "IPv4 address size");
}
