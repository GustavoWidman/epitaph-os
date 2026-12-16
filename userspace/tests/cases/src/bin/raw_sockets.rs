//! A raw socket gets every datagram of its protocol that arrives, besides
//! whoever else it is for: those of TCP and UDP too.

use std::ffi::c_int;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;

use cases::identity::{expect, must};
use cases::net::{poll_one, recv, socket_of, AF_INET, AF_INET6, POLLIN, SOCK_RAW};

const TCP: c_int = 6;
const UDP: c_int = 17;
const SYN: u8 = 2;

/// The next datagram, from the header of TCP or UDP on, that `wanted` picks.
/// One of IPv4 comes with its IP header.
fn next(socket: &OwnedFd, family: c_int, what: &str, wanted: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut data = [0; 2048];
    loop {
        expect(must(poll_one(socket, POLLIN, 2000), what), POLLIN, what);
        let length = must(recv(socket, &mut data, 0), what);
        let start = if family == AF_INET {
            expect(data[0], 0x45, "the version and length of its header");
            20
        } else {
            0
        };
        if wanted(&data[start..length]) {
            return data[start..length].to_vec();
        }
    }
}

fn main() {
    for (family, address) in [(AF_INET, "127.0.0.1:0"), (AF_INET6, "[::1]:0")] {
        let to_port = |port: u16| move |data: &[u8]| data[2..4] == port.to_be_bytes();

        let tap = must(socket_of(family, SOCK_RAW, UDP), "a raw socket");
        let there = must(UdpSocket::bind(address), "bind");
        let to = must(there.local_addr(), "its address");
        must(there.send_to(b"hello", to), "send");
        let seen = next(&tap, family, "a datagram", to_port(to.port()));
        expect(&seen[8..], b"hello", "what the raw socket has");
        let mut data = [0; 16];
        expect(must(there.recv(&mut data), "recv"), 5, "what the other has");

        // Nobody has the port, and the raw socket sees it all the same.
        drop(there);
        let here = must(UdpSocket::bind(address), "bind");
        must(here.send_to(b"hello", to), "send");
        next(&tap, family, "one for nobody", to_port(to.port()));

        let tap = must(socket_of(family, SOCK_RAW, TCP), "a raw socket");
        let listener = must(TcpListener::bind(address), "listen");
        let to = must(listener.local_addr(), "its address");
        let _stream = must(TcpStream::connect(to), "connect");
        let syn = next(&tap, family, "a segment", to_port(to.port()));
        expect(syn[13] & 0x3f, SYN, "the flags of the first segment");
    }
}
