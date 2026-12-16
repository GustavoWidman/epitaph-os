//! recvmsg checks the address length and vector count before receiving.

use std::net::UdpSocket;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::net::MsgHdr;
use cases::raw::{call, Sys, EINVAL, EMSGSIZE};

fn main() {
    let socket = must(UdpSocket::bind("127.0.0.1:0"), "bind");
    let mut header = MsgHdr::new(std::ptr::null_mut(), None);
    let mut name = [0u8; 16];
    header.name = name.as_mut_ptr().cast();
    for (len, count, error) in [(u32::MAX, 0, EINVAL), (16, 1025, EMSGSIZE)] {
        header.namelen = len;
        header.iovlen = count;
        let args = [socket.as_raw_fd() as u64, &raw mut header as u64, 0x40];
        expect(
            call(Sys::recvmsg, args),
            Err(error),
            "invalid message bounds",
        );
    }
}
