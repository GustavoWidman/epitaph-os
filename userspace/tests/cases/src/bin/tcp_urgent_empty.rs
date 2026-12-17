//! A TCP stream with no urgent byte rejects an out-of-band receive, and is
//! not at the mark of one.

use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EFAULT, EINVAL};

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

    const SIOCATMARK: u64 = 0x8905;
    let at_mark = |answer: *mut i32| {
        let socket = stream.as_raw_fd() as u64;
        call(Sys::ioctl, [socket, SIOCATMARK, answer as u64])
    };
    let mut answer = -1;
    expect(at_mark(&raw mut answer), Ok(0), "SIOCATMARK");
    expect(answer, 0, "its answer");
    let nowhere = at_mark(std::ptr::null_mut());
    expect(nowhere, Err(EFAULT), "an answer with no place to go");
}
