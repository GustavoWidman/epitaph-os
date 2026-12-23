//! `connect` gives a socket that is bound to a wildcard one address of its own,
//! and no traffic to another gets to it any more. When a UDP socket is no longer
//! connected, it is bound to what the program chose again.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use cases::identity::{expect, must};
use cases::net::*;
use cases::networks::Machine;
use cases::raw::{call, Sys};

const SO_BINDTODEVICE: i32 = 25;
const IP_MULTICAST_IF: i32 = 32;
const IP_ADD_MEMBERSHIP: i32 = 35;

const ANY: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const ANY6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const HERE6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const ELSEWHERE: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const ELSEWHERE6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9));
const PORT: u16 = 7100;

fn open(kind: i32, reuse: bool, address: IpAddr, port: u16) -> io::Result<OwnedFd> {
    let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
    let socket = must(socket(family, kind), "socket");
    must(
        set_int(&socket, SOL_SOCKET, SO_REUSEADDR, reuse.into()),
        "reuse",
    );
    bind(&socket, SocketAddr::new(address, port)).map(|()| socket)
}

fn udp(reuse: bool, address: IpAddr, port: u16) -> UdpSocket {
    let socket = UdpSocket::from(must(open(SOCK_DGRAM, reuse, address, port), "bind"));
    let wait = socket.set_read_timeout(Some(Duration::from_millis(50)));
    must(wait, "a timeout");
    socket
}

/// `connect` to no family.
fn disconnect(socket: &UdpSocket) {
    let nobody = [0u8; 16];
    let fd = socket.as_raw_fd() as u64;
    let done = call(Sys::connect, [fd, nobody.as_ptr() as u64, 16]);
    expect(done.is_ok(), true, "connect to nobody");
}

fn name(socket: &impl AsRawFd) -> (IpAddr, u16) {
    let address = must(local_addr(socket), "an address");
    (address.ip().to_canonical(), address.port())
}

fn gets(socket: &UdpSocket) -> bool {
    socket.recv(&mut [0; 8]).is_ok()
}

/// A socket bound to `any` that is connected to a peer at `here`, beside one
/// that takes the rest.
fn narrow(any: IpAddr, here: IpAddr, elsewhere: IpAddr) {
    let what = |what: &str| format!("{any} connected to {here}: {what}");
    let peer = udp(false, here, 0);
    let to = must(peer.local_addr(), "an address");
    let mapped = match (any, to.ip()) {
        (IpAddr::V6(_), IpAddr::V4(v4)) => IpAddr::V6(v4.to_ipv6_mapped()),
        (_, ip) => ip,
    };
    let to = SocketAddr::new(mapped, to.port());
    let other = udp(true, any, PORT);
    let socket = udp(true, any, PORT);
    // The one that came last gets all.
    must(peer.send_to(b"one", (elsewhere, PORT)), "send");
    expect(
        [gets(&socket), gets(&other)],
        [true, false],
        &what("before"),
    );
    must(connect(&socket, to), "connect");
    expect(name(&socket), (here, PORT), &what("its name"));
    for (address, gets_it) in [(here, true), (elsewhere, false)] {
        must(peer.send_to(b"one", (address, PORT)), "send");
        let got = [gets(&socket), gets(&other)];
        expect(got, [gets_it, !gets_it], &what(&format!("to {address}")));
    }
    // The port is free at the other address for one that does not share it.
    drop(other);
    let free = |address| open(SOCK_DGRAM, false, address, PORT).is_ok();
    expect(
        [free(here), free(elsewhere)],
        [false, true],
        &what("the port"),
    );
    // Another peer does not bring another address.
    let next = SocketAddr::new(to.ip(), to.port() ^ 1);
    must(connect(&socket, next), "connect again");
    expect(name(&socket), (here, PORT), &what("its name after another"));
    disconnect(&socket);
    expect(name(&socket), (any, PORT), &what("its name without a peer"));
    must(peer.send_to(b"one", (elsewhere, PORT)), "send");
    expect(gets(&socket), true, &what("without a peer"));
    let taken = [free(here), free(elsewhere)];
    expect(taken, [false, false], &what("the port without a peer"));
}

/// What is left of what the program did not choose once the peer is gone.
fn chosen() {
    let peer = udp(false, HERE, 0);
    let to = must(peer.local_addr(), "an address");
    for (address, port) in [(ANY, PORT), (ANY, 0), (HERE, PORT), (HERE, 0)] {
        let what = |what: &str| format!("bound to {address}:{port}: {what}");
        let socket = udp(false, address, port);
        let device = set_opt(&socket, SOL_SOCKET, SO_BINDTODEVICE, b"lo\0");
        must(device, "a device");
        let (_, had) = name(&socket);
        must(connect(&socket, to), "connect");
        expect(name(&socket), (HERE, had), &what("connected"));
        disconnect(&socket);
        expect(name(&socket), (address, port), &what("no longer"));
        let device: [u8; 16] = must(get_opt(&socket, SOL_SOCKET, SO_BINDTODEVICE), "a device");
        expect(device, [0; 16], &what("its device"));
        must(peer.send_to(b"one", (HERE, had)), "send");
        expect(gets(&socket), port != 0, &what("whether it has the port"));
        // The peer was told that nobody has it.
        let _ = peer.take_error();
        let again = bind(&socket, SocketAddr::new(HERE, PORT + 1));
        expect(again.is_ok(), port == 0, &what("another bind"));
        if port == 0 {
            must(peer.send_to(b"one", (HERE, PORT + 1)), "send");
            expect(gets(&socket), true, &what("after another bind"));
        }
    }
}

/// A connected socket has no traffic to a group either.
fn group() {
    let group = Ipv4Addr::new(239, 1, 2, 3);
    let here = Ipv4Addr::LOCALHOST;
    let peer = udp(false, HERE, 0);
    must(
        set_opt(&peer, 0, IP_MULTICAST_IF, &here.octets()),
        "an interface",
    );
    let socket = udp(false, ANY, PORT);
    let request: [[u8; 4]; 2] = [group.octets(), here.octets()];
    must(set_opt(&socket, 0, IP_ADD_MEMBERSHIP, &request), "join");
    for connected in [false, true] {
        if connected {
            let to = must(peer.local_addr(), "an address");
            must(connect(&socket, to), "connect");
        }
        must(peer.send_to(b"one", (group, PORT)), "send to a group");
        expect(
            gets(&socket),
            !connected,
            "whether a group's member gets it",
        );
    }
}

/// A TCP connection has the port at its own address alone.
fn stream() {
    let listener = must(open(SOCK_STREAM, false, HERE, 0), "bind");
    must(listen(&listener, 1), "listen");
    let to = must(local_addr(&listener), "an address");
    let socket = must(open(SOCK_STREAM, false, ANY, PORT), "bind");
    let free = |address| open(SOCK_STREAM, false, address, PORT).is_ok();
    expect(
        [free(HERE), free(ELSEWHERE)],
        [false, false],
        "before connect",
    );
    must(connect(&socket, to), "connect");
    expect(name(&socket), (HERE, PORT), "a connection's name");
    expect(
        [free(HERE), free(ELSEWHERE)],
        [false, true],
        "a connection's port",
    );
    // A connection that nobody took leaves the socket as it was bound.
    drop(socket);
    drop(listener);
    let socket = must(open(SOCK_STREAM, false, ANY, PORT + 2), "bind");
    expect(connect(&socket, to).is_err(), true, "connect to nobody");
    let free = |address| open(SOCK_STREAM, false, address, PORT + 2).is_ok();
    expect(
        [free(HERE), free(ELSEWHERE)],
        [false, false],
        "after a connection that nobody took",
    );
}

fn main() {
    let machine = Machine::new();
    machine.address("lo", "fd00::9/128");
    machine.on(|| {
        narrow(ANY, HERE, ELSEWHERE);
        narrow(ANY6, HERE, ELSEWHERE);
        narrow(ANY6, HERE6, ELSEWHERE6);
        group();
        chosen();
        stream();
    });
}
