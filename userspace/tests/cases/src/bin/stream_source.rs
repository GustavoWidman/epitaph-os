//! TCP recvfrom reports a source address of length zero, even at end of stream.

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
    drop(must(listener.accept(), "accept"));
    let mut byte = 0u8;
    let mut name = [0u8; 16];
    for mut len in [-1i32, 16] {
        let args = [
            stream.as_raw_fd() as u64,
            &raw mut byte as u64,
            1,
            0,
            name.as_mut_ptr() as u64,
            &raw mut len as u64,
        ];
        if len < 0 {
            expect(
                call(Sys::recvfrom, args),
                Err(EINVAL),
                "negative address length",
            );
        } else {
            expect(call(Sys::recvfrom, args), Ok(0), "end of file");
            expect(len, 0, "no address");
        }
    }
}
