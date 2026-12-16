//! How far what goes to a multicast group may go is an option of its own:
//! one hop unless the socket says otherwise, whatever it has for single
//! machines. A router solicitation counts only with 255. Over IPv4 the
//! sender's address or the interface it names says where it goes when no
//! route does.

use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};

use cases::identity::expect;
use cases::namespaces::must;
use cases::net::{
    get_opt, if_index, set_opt, socket_of, AF_INET, AF_INET6, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM,
    SOL_SOCKET,
};
use cases::networks::{send_with, Machine};
use cases::packet::{bound, receive, ETH_P_ALL, WAIT_MS};

const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;
const IPPROTO_ICMPV6: i32 = 58;
const IP_TTL: i32 = 2;
const IP_MULTICAST_TTL: i32 = 33;
const IPV6_UNICAST_HOPS: i32 = 16;
const IPV6_MULTICAST_HOPS: i32 = 18;
const IPV6_HOPLIMIT: i32 = 52;
const SO_BINDTODEVICE: i32 = 25;
const EINVAL: i32 = 22;
const ENETUNREACH: i32 = 101;
const ENOPROTOOPT: i32 = 92;

const V4: (i32, i32) = (IPPROTO_IP, IP_MULTICAST_TTL);
const V6: (i32, i32) = (IPPROTO_IPV6, IPV6_MULTICAST_HOPS);

fn set(socket: &impl AsRawFd, (level, name): (i32, i32), value: i32) -> Result<(), i32> {
    set_opt(socket, level, name, &value).map_err(|error| error.raw_os_error().unwrap())
}

fn get(socket: &impl AsRawFd, (level, name): (i32, i32)) -> i32 {
    must(get_opt(socket, level, name), "getsockopt")
}

/// What the socket options take and tell.
fn options() {
    for (family, option, refusal) in [(AF_INET, V4, EINVAL), (AF_INET6, V6, ENOPROTOOPT)] {
        let socket = must(socket_of(family, SOCK_DGRAM, 0), "a socket");
        expect(get(&socket, option), 1, "the hops of a new socket");
        for (value, told) in [(0, 0), (255, 255), (-1, 1), (32, 32)] {
            expect(set(&socket, option, value), Ok(()), "a number of hops");
            expect(get(&socket, option), told, "the hops that were set");
        }
        for value in [-2, 256] {
            expect(
                set(&socket, option, value),
                Err(EINVAL),
                "no number of hops",
            );
        }
        expect(get(&socket, option), 32, "the hops after a wrong number");
        let stream = must(socket_of(family, SOCK_STREAM, 0), "a stream socket");
        expect(set(&stream, option, 5), Err(refusal), "hops for a stream");
    }
}

/// The hops left in the next packet on `wire` that carries `data` at its end.
fn hops(wire: &OwnedFd, data: &[u8]) -> u8 {
    let Some((frame, _)) = receive(wire, WAIT_MS, |frame| frame.ends_with(data)) else {
        cases::fail(format!("{data:?} never came"));
    };
    match frame[12..14] {
        [0x08, 0x00] => frame[22],
        _ => frame[21],
    }
}

/// The way out that the sender chooses, on a machine whose routes lead only
/// to the networks of its two interfaces.
fn ways(near: &Machine, far: &Machine) {
    near.join("w0", far, "w1");
    near.address("w0", "198.51.100.1/24");
    let wires = ["v1", "w1"].map(|name| far.on(|| bound(SOCK_RAW, ETH_P_ALL, if_index(name))));
    let came = |wire: &OwnedFd, end: &[u8]| {
        let frame = receive(wire, WAIT_MS, |frame| frame.ends_with(end));
        frame
            .unwrap_or_else(|| cases::fail(format!("{end:?} never came")))
            .0
    };
    near.on(|| {
        let anybody = must(UdpSocket::bind("0.0.0.0:0"), "a socket");
        for group in ["224.0.0.1:9000", "239.1.2.3:9000"] {
            let sent = anybody.send_to(b"nowhere", group);
            let error = sent.map_err(|error| error.raw_os_error());
            expect(error, Err(Some(ENETUNREACH)), "a group without a route");
        }

        for (address, wire) in [("192.0.2.1", &wires[0]), ("198.51.100.1", &wires[1])] {
            let socket = must(UdpSocket::bind((address, 0)), address);
            must(socket.set_broadcast(true), "SO_BROADCAST");
            for to in ["224.0.0.1", "239.1.2.3", "255.255.255.255"] {
                let data = format!("from {address} to {to}");
                must(socket.send_to(data.as_bytes(), (to, 9000)), &data);
                came(wire, data.as_bytes());
            }
        }

        let device = *b"w0\0\0";
        must(
            set_opt(&anybody, SOL_SOCKET, SO_BINDTODEVICE, &device),
            "SO_BINDTODEVICE",
        );
        for to in ["224.0.0.1", "239.1.2.3"] {
            let data = format!("by w0 to {to}");
            must(anybody.send_to(data.as_bytes(), (to, 9000)), &data);
            let frame = came(&wires[1], data.as_bytes());
            expect(&frame[26..30], &[198, 51, 100, 1][..], "the sender");
        }
        must(anybody.send_to(b"hello", "203.0.113.9:9000"), "a stranger");
        let asks = |frame: &[u8]| frame[12..14] == [8, 6] && frame[38..42] == [203, 0, 113, 9];
        let asked = receive(&wires[1], WAIT_MS, asks).is_some();
        expect(asked, true, "asking for a stranger on the link");
    });
}

fn main() {
    options();

    let (near, far) = (Machine::new(), Machine::new());
    near.join("v0", &far, "v1");
    near.address("v0", "192.0.2.1/24");
    near.address("v0", "2001:db8::1/64");
    let index = near.index("v0");
    let wire = far.on(|| bound(SOCK_RAW, ETH_P_ALL, if_index("v1")));
    near.on(|| {
        let group = |text: &str| -> SocketAddr { text.parse().unwrap() };
        for (local, to, one, many, asked) in [
            (
                "192.0.2.1:0",
                group("224.0.0.1:9000"),
                (IPPROTO_IP, IP_TTL),
                V4,
                (IPPROTO_IP, IP_TTL),
            ),
            (
                "[2001:db8::1]:0",
                group(&format!("[ff02::1%{index}]:9000")),
                (IPPROTO_IPV6, IPV6_UNICAST_HOPS),
                V6,
                (IPPROTO_IPV6, IPV6_HOPLIMIT),
            ),
        ] {
            let socket = must(UdpSocket::bind(local), local);
            expect(set(&socket, one, 77), Ok(()), "the hops to one machine");
            must(socket.send_to(b"by default", to), "a datagram");
            expect(hops(&wire, b"by default"), 1, "the hops by default");
            expect(set(&socket, many, 9), Ok(()), "the hops to a group");
            must(socket.send_to(b"as set", to), "a datagram");
            expect(hops(&wire, b"as set"), 9, "the hops that were set");
            let five = 5i32.to_ne_bytes();
            must(
                send_with(&socket, to, asked, &five, b"as asked"),
                "a datagram",
            );
            expect(
                hops(&wire, b"as asked"),
                5,
                "the hops asked for one datagram",
            );
        }

        let raw = must(
            socket_of(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6),
            "a raw socket",
        );
        expect(set(&raw, V6, 255), Ok(()), "the hops of a solicitation");
        let solicitation = [133, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7];
        let routers = group(&format!("[ff02::2%{index}]:0"));
        let raw = UdpSocket::from(raw);
        must(raw.send_to(&solicitation, routers), "a solicitation");
        expect(
            hops(&wire, &solicitation[8..]),
            255,
            "the hops of a solicitation",
        );
    });
    ways(&near, &far);
}
