//! Landlock: what the limits on TCP ports say of an address is what the
//! socket would do with it, for every family and length.

use std::net::TcpListener;

use cases::identity::{expect, must};
use cases::landlock::{limited, Rules, BIND_TCP, CONNECT_TCP};
use cases::net::{AF_INET, SOCK_STREAM};
use cases::raw::{call, Sys, EACCES, EINVAL};
use cases::supervise::close;

const EAFNOSUPPORT: i32 = 97;
const AF_UNSPEC: u16 = 0;
const INET: u16 = AF_INET as u16;
const INET6: u16 = 10;
const PORT: u16 = 7777;
const ANY: [u8; 4] = [0; 4];
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

/// An address of IPv4 in the first bytes of one of IPv6.
fn address(family: u16, port: u16, ip: [u8; 4]) -> [u8; 28] {
    let mut bytes = [0; 28];
    bytes[..2].copy_from_slice(&family.to_ne_bytes());
    bytes[2..4].copy_from_slice(&port.to_be_bytes());
    bytes[4..8].copy_from_slice(&ip);
    bytes
}

/// What `request` says of `address`, and the port the socket has then.
fn ask(sys: Sys, family: u16, address: [u8; 28], len: u64) -> Result<u16, i32> {
    let kind = SOCK_STREAM as u64;
    let socket = must(call(Sys::socket, [family.into(), kind, 0]), "socket");
    let result = call(sys, [socket, address.as_ptr() as u64, len]);
    let (mut own, mut size) = ([0u8; 28], 28u32);
    let args = [socket, own.as_mut_ptr() as u64, &raw mut size as u64];
    must(call(Sys::getsockname, args), "getsockname");
    close(socket as i32);
    result.map(|_| u16::from_be_bytes([own[2], own[3]]))
}

/// The errors that an address has for itself come before the limits.
fn wrong(port: u16) {
    let bind = |family, address, len| ask(Sys::bind, family, address, len);
    let unspecified = address(AF_UNSPEC, PORT, LOOPBACK);
    let got = bind(INET, unspecified, 16);
    expect(got, Err(EAFNOSUPPORT), "bind to no family but an address");
    expect(bind(INET, unspecified, 2), Err(EINVAL), "bind to no more");
    let (four, six) = (address(INET, PORT, ANY), address(INET6, PORT, ANY));
    expect(bind(INET6, four, 16), Err(EINVAL), "bind IPv6 to IPv4");
    expect(bind(INET, six, 28), Err(EINVAL), "bind IPv4 to IPv6");
    let connect = |family, address, len| ask(Sys::connect, family, address, len);
    let (four, six) = (address(INET, port, LOOPBACK), address(INET6, port, ANY));
    expect(
        connect(INET6, four, 16),
        Err(EINVAL),
        "connect IPv6 to IPv4",
    );
    expect(connect(INET, six, 28), Err(EINVAL), "connect IPv4 to IPv6");
}

fn main() {
    let listener = must(TcpListener::bind("127.0.0.1:0").map_err(|_| 0), "listen");
    let port = must(listener.local_addr().map_err(|_| 0), "its address").port();
    let anywhere = address(AF_UNSPEC, PORT, ANY);
    limited("a rule for another port", || {
        Rules::new(0, BIND_TCP, 0).port(0, BIND_TCP).enforce();
        let got = ask(Sys::bind, INET, anywhere, 16);
        expect(got, Err(EACCES), "bind a port without a family");
    });
    limited("a rule for the port", || {
        Rules::new(0, BIND_TCP, 0).port(PORT, BIND_TCP).enforce();
        let got = ask(Sys::bind, INET, anywhere, 16);
        expect(got, Ok(PORT), "bind the port of a rule without a family");
    });
    limited("wrong addresses", || {
        Rules::new(0, BIND_TCP | CONNECT_TCP, 0).enforce();
        wrong(port);
    });
}
