//! Sockets of `network` of each kind that programs gave extended attributes, by
//! which systemd and others know them.

use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};

use cases::identity::{expect, must};
use cases::net::SOCK_RAW;
use cases::netlink::{self, NETLINK_ROUTE};
use cases::packet::bound;
use cases::raw::ENODATA;
use cases::socket_xattrs::{get, names, remove, set};
use disk::written::Rng;

use super::streams::Look;
use super::{Socket, LOCALHOST, LOCALHOST6, OSPF};

pub const CASES: [fn(&mut Rng) -> Look; 1] = [labeled];

/// How many bytes the longest value has.
const LONG: usize = 60_000;

/// Each has an empty attribute and a long one, in this order, and can lose and
/// get some under the next kernel. The two ends of a connection have others.
fn labeled(rng: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x9208;
    let listener = must(TcpListener::bind((LOCALHOST, 0)), "a listener");
    let to = must(listener.local_addr(), "its address");
    let client = must(TcpStream::connect(to), "a connection");
    let (server, _) = must(listener.accept(), "accept");
    let sockets: [(&str, OwnedFd, &[u8]); 9] = [
        ("a listener", listener.into(), b"TCP\0"),
        ("a client", client.into(), b"TCP\0"),
        ("a server", server.into(), b"TCP\0"),
        ("one of TCP", Socket::new(LOCALHOST6).0, b"TCPv6\0"),
        ("one of UDP", Socket::datagrams(LOCALHOST).0, b"UDP\0"),
        ("a raw one", Socket::raw(LOCALHOST, OSPF).0, b"RAW\0"),
        ("one for echoes", Socket::pings(LOCALHOST6).0, b"PINGv6\0"),
        ("one for frames", bound(SOCK_RAW, PROTOCOL, 0), b"PACKET\0"),
        (
            "one of netlink",
            netlink::open_of(NETLINK_ROUTE, 0),
            b"NETLINK\0",
        ),
    ];
    let all = sockets.map(|(what, socket, protocol)| {
        let fd = socket.as_raw_fd() as u64;
        let long = rng.bytes(LONG);
        for (name, value) in [
            ("user.gone", b"".as_slice()),
            ("user.role", b""),
            ("user.long", &long),
        ] {
            must(set(fd, name, value, 0), what);
        }
        must(remove(fd, "user.gone"), what);
        (what, socket, protocol, long)
    });
    Box::new(move || {
        for (what, socket, protocol, long) in all {
            let fd = socket.as_raw_fd() as u64;
            names(fd, b"user.role\0user.long\0system.sockprotoname\0");
            expect(get(fd, "user.role"), Ok(Vec::new()), what);
            expect(get(fd, "user.long") == Ok(long), true, what);
            let name = get(fd, "system.sockprotoname");
            expect(name, Ok(protocol.to_vec()), what);
            must(set(fd, "user.role", b"another", 0), what);
            must(remove(fd, "user.long"), what);
            expect(get(fd, "user.role"), Ok(b"another".to_vec()), what);
            expect(get(fd, "user.long"), Err(ENODATA), what);
        }
    })
}
