//! `SO_COOKIE` tells every socket from all others, whatever its family and
//! however often and through which descriptor it is asked, and
//! `SO_NETNS_COOKIE` the network it is in. Both are 64 bits, with room for no
//! less. A service manager names what it starts for a connection so, even
//! when the other end has left.

use std::collections::HashSet;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

use cases::identity::{expect, must};
use cases::net::{
    get_opt, set_opt, socket_of, AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, SOCK_DGRAM, SOCK_RAW,
    SOCK_STREAM, SOL_SOCKET,
};
use cases::networks::Machine;
use cases::raw::{call, Sys};
use cases::unix::{AF_UNIX, SOCK_SEQPACKET};

const SO_COOKIE: i32 = 57;
const SO_NETNS_COOKIE: i32 = 71;
const EINVAL: i32 = 22;
const ENOPROTOOPT: i32 = 92;

fn cookie(socket: &impl AsRawFd, name: i32) -> u64 {
    must(get_opt(socket, SOL_SOCKET, name), "a cookie")
}

/// The error of asking for option `name` with room for `length` bytes, or the
/// length that comes back.
fn room(socket: &OwnedFd, name: i32, length: u32) -> Result<u32, i32> {
    let (mut value, mut length) = ([0u64; 4], length);
    let args = [
        socket.as_raw_fd() as u64,
        SOL_SOCKET as u64,
        name as u64,
        &raw mut value as u64,
        &raw mut length as u64,
    ];
    call(Sys::getsockopt, args).map(|_| length)
}

fn main() {
    let kinds = [
        (AF_INET, SOCK_STREAM, 0),
        (AF_INET, SOCK_DGRAM, 0),
        (AF_INET, SOCK_RAW, 253),
        (AF_INET6, SOCK_STREAM, 0),
        (AF_INET6, SOCK_DGRAM, 0),
        (AF_UNIX, SOCK_STREAM, 0),
        (AF_UNIX, SOCK_DGRAM, 0),
        (AF_UNIX, SOCK_SEQPACKET, 0),
        (AF_NETLINK, SOCK_RAW, 0),
        (AF_PACKET, SOCK_RAW, 0),
    ];
    let network = cookie(&must(UnixStream::pair(), "a pair").0, SO_NETNS_COOKIE);
    let mut seen = HashSet::from([0]);
    let mut sockets = Vec::new();
    for (family, kind, protocol) in kinds {
        let what = format!("socket type {kind} of family {family}");
        let socket = must(socket_of(family, kind, protocol), &what);
        let own = cookie(&socket, SO_COOKIE);
        expect(seen.insert(own), true, &format!("a new cookie of {what}"));
        let copy = must(socket.try_clone(), "a copy");
        expect(cookie(&copy, SO_COOKIE), own, "the cookie of a copy");
        expect(cookie(&socket, SO_NETNS_COOKIE), network, "the network");
        for (name, length, answer) in [
            (SO_COOKIE, 4, Err(EINVAL)),
            (SO_COOKIE, 8, Ok(8)),
            (SO_COOKIE, 16, Ok(8)),
            (SO_NETNS_COOKIE, 4, Err(EINVAL)),
            (SO_NETNS_COOKIE, 8, Ok(8)),
            (SO_NETNS_COOKIE, 16, Err(EINVAL)),
        ] {
            let what = format!("option {name} of {what} with {length} bytes of room");
            expect(room(&socket, name, length), answer, &what);
        }
        for name in [SO_COOKIE, SO_NETNS_COOKIE] {
            let set = set_opt(&socket, SOL_SOCKET, name, &5u64);
            let error = set.map_err(|error| error.raw_os_error());
            expect(error, Err(Some(ENOPROTOOPT)), "setting a cookie");
        }
        sockets.push(socket);
    }

    let elsewhere = Machine::new();
    let socket = elsewhere.on(|| must(socket_of(AF_INET, SOCK_DGRAM, 0), "a socket"));
    let other = cookie(&socket, SO_NETNS_COOKIE);
    expect(other != network && other != 0, true, "another network");

    let name = must(SocketAddr::from_abstract_name(b"cookies"), "a name");
    let listener = must(UnixListener::bind_addr(&name), "a listener");
    drop(must(UnixStream::connect_addr(&name), "a client"));
    let (server, _) = must(listener.accept(), "the connection");
    expect(
        must(server.peer_addr(), "its peer").is_unnamed(),
        true,
        "its peer",
    );
    let own = cookie(&server, SO_COOKIE);
    expect(seen.insert(own), true, "a cookie of an accepted connection");
    expect(cookie(&listener, SO_COOKIE) == own, false, "the listener's");
}
