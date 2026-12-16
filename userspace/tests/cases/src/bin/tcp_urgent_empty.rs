//! A TCP stream with no urgent byte rejects an out-of-band receive.

use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

fn main() {
    let listener = must(TcpListener::bind("127.0.0.1:0"), "listen");
    let stream = must(
        TcpStream::connect(must(listener.local_addr(), "address")),
        "connect",
    );
    let _peer = must(listener.accept(), "accept");
    let mut byte = 0u8;
    let args = [stream.as_raw_fd() as u64, &raw mut byte as u64, 1, 1, 0, 0];
    expect(
        call(Sys::recvfrom, args),
        Err(EINVAL),
        "MSG_OOB without urgent data",
    );
}
