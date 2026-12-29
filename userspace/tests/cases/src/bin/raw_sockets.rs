//! A raw socket gets every datagram of its protocol that arrives, besides
//! whoever else it is for: those of TCP and UDP too. What it sends of those
//! gets to their sockets, with an IP header from the kernel or from the
//! program, and from an address of the machine.

use std::ffi::c_int;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::net::{bind, connect, local_addr, poll_one, recv, send, socket_of};
use cases::net::{AF_INET, AF_INET6, POLLIN, SOCK_RAW};

const TCP: c_int = 6;
const UDP: c_int = 17;
const SYN: u8 = 2;
const ACK: u8 = 16;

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

/// Fills in the checksum at `at` of `upper`, which goes from `lo` to `lo`.
fn summed(family: c_int, protocol: c_int, mut upper: Vec<u8>, at: usize) -> Vec<u8> {
    let address: &[u8] = match family {
        AF_INET => &[127, 0, 0, 1],
        _ => &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    };
    let length = (upper.len() as u16).to_be_bytes();
    let mut bytes = [address, address, &[0, protocol as u8], &length, &upper].concat();
    bytes.resize(bytes.len().next_multiple_of(2), 0);
    let words = bytes.chunks(2);
    let mut sum: u32 = words
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    upper[at..at + 2].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    upper
}

/// Sends `upper` to a socket of this machine by a raw socket, once below a
/// header that the kernel makes and, for IPv4, once below its own.
fn by_hand(to: SocketAddr, protocol: c_int, upper: &[u8], mut arrived: impl FnMut()) {
    /// `IPPROTO_RAW`
    const WHOLE: c_int = 255;
    let family = if to.is_ipv4() { AF_INET } else { AF_INET6 };
    let raw = must(socket_of(family, SOCK_RAW, protocol), "a raw socket");
    must(connect(&raw, to), "connect");
    must(send(&raw, upper, 0), "a header by the kernel");
    arrived();
    if family == AF_INET {
        let mut header = [0; 20];
        header[0] = 0x45;
        header[8] = 64;
        header[9] = protocol as u8;
        header[16..].copy_from_slice(&[127, 0, 0, 1]);
        let raw = must(socket_of(family, SOCK_RAW, WHOLE), "a raw socket");
        must(connect(&raw, to), "connect");
        must(send(&raw, &[&header, upper].concat(), 0), "its own header");
        arrived();
    }
}

fn main() {
    hears();
    speaks();
    bound_to_many();
}

/// A raw socket bound to an address of many machines sends from its own.
fn bound_to_many() {
    let there = must(UdpSocket::bind("127.0.0.1:0"), "bind");
    let patience = Some(Duration::from_secs(2));
    must(there.set_read_timeout(patience), "a timeout");
    let to = must(there.local_addr(), "its address");
    let mut datagram = [9u16.to_be_bytes(), to.port().to_be_bytes()].concat();
    datagram.extend([0, 13, 0, 0]);
    datagram.extend(b"hello");
    for many in ["127.255.255.255:0", "224.0.0.1:0"] {
        let raw = must(socket_of(AF_INET, SOCK_RAW, UDP), "a raw socket");
        let address: SocketAddr = many.parse().unwrap();
        must(bind(&raw, address), many);
        expect(must(local_addr(&raw), many).ip(), address.ip(), many);
        must(connect(&raw, to), "connect");
        must(
            send(&raw, &summed(AF_INET, UDP, datagram.clone(), 6), 0),
            many,
        );
        let (_, from) = must(there.recv_from(&mut [0; 16]), many);
        expect(from, "127.0.0.1:9".parse().unwrap(), many);
    }
}

fn speaks() {
    for (family, address) in [(AF_INET, "127.0.0.1:0"), (AF_INET6, "[::1]:0")] {
        let there = must(UdpSocket::bind(address), "bind");
        let patience = Some(Duration::from_secs(2));
        must(there.set_read_timeout(patience), "a timeout");
        let to = must(there.local_addr(), "its address");
        let mut datagram = [9u16.to_be_bytes(), to.port().to_be_bytes()].concat();
        datagram.extend([0, 13, 0, 0]);
        datagram.extend(b"hello");
        by_hand(to, UDP, &summed(family, UDP, datagram, 6), || {
            let mut data = [0; 16];
            let length = must(there.recv(&mut data), "a datagram");
            expect(&data[..length], b"hello", "what a raw socket sent");
        });

        let listener = must(TcpListener::bind(address), "listen");
        let to = must(listener.local_addr(), "its address");
        let tap = must(socket_of(family, SOCK_RAW, TCP), "a raw socket");
        const FROM: [u8; 2] = 9u16.to_be_bytes();
        let mut segment = [FROM, to.port().to_be_bytes()].concat();
        segment.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, SYN, 1, 0, 0, 0, 0, 0]);
        by_hand(to, TCP, &summed(family, TCP, segment, 16), || {
            let answers = |data: &[u8]| data[2..4] == FROM;
            let answer = next(&tap, family, "an answer", answers);
            expect(answer[13] & 0x3f, SYN | ACK, "the flags of an answer");
        });
    }
}

fn hears() {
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
