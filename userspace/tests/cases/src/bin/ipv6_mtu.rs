//! What a program has a say in of how long the packets of IPv6 are, as DNS
//! servers use it: the longest fragments with `IPV6_MTU`, none at all with
//! `IPV6_DONTFRAG` or `IPV6_MTU_DISCOVER`, and with `IPV6_RECVPATHMTU` what
//! would have gone.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::OwnedFd;
use std::time::Duration;

use cases::identity::expect;
use cases::net::*;
use cases::networks::*;

const IPPROTO_ICMPV6: i32 = 58;
const IP_MTU_DISCOVER: i32 = 10;
const IP_MTU: i32 = 14;
const IPV6_MTU_DISCOVER: i32 = 23;
const IPV6_MTU: i32 = 24;
const IPV6_RECVPATHMTU: i32 = 60;
const IPV6_PATHMTU: i32 = 61;
const IPV6_DONTFRAG: i32 = 62;
const IPV6_TCLASS: i32 = 67;
const PMTUDISC_WANT: i32 = 1;
const PMTUDISC_DO: i32 = 2;

const EINVAL: i32 = 22;
const EMSGSIZE: i32 = 90;

const PORT: u16 = 7000;
/// The headers of IPv6 and UDP.
const HEADERS: usize = 48;

fn far() -> IpAddr {
    "fd01::2".parse().unwrap()
}

/// Two machines on one link.
struct Network {
    near: Machine,
    far: Machine,
}

impl Network {
    fn new() -> Network {
        let net = Network {
            near: Machine::new(),
            far: Machine::new(),
        };
        net.near.join("up", &net.far, "up");
        net.near.address("up", "fd01::1/64");
        net.near.address("up", "10.1.0.1/24");
        net.far.address("up", "fd01::2/64");
        net.far.address("up", "10.1.0.2/24");
        net.near.set("ipv4/ping_group_range", "0 0");
        net
    }

    fn sender(&self) -> UdpSocket {
        let any = Ipv6Addr::UNSPECIFIED;
        must(self.near.on(|| UdpSocket::bind((any, 0))), "a socket")
    }

    fn receiver(&self) -> UdpSocket {
        let any = Ipv6Addr::UNSPECIFIED;
        let socket = must(self.far.on(|| UdpSocket::bind((any, PORT))), "a socket");
        let limit = Some(Duration::from_secs(5));
        must(socket.set_read_timeout(limit), "a timeout");
        socket
    }
}

fn set(socket: &OwnedFd, option: i32, value: i32) -> Option<i32> {
    let set = set_int(socket, IPPROTO_IPV6, option, value);
    set.err().and_then(|error| error.raw_os_error())
}

fn get(socket: &OwnedFd, option: i32) -> Result<i32, i32> {
    let got = get_int(socket, IPPROTO_IPV6, option);
    got.map_err(|error| error.raw_os_error().unwrap())
}

fn give(socket: &UdpSocket, option: i32, value: i32) {
    must(set_int(socket, IPPROTO_IPV6, option, value), "an option");
}

/// The error of a send of `length` bytes, if it has one.
fn sent(socket: &UdpSocket, to: IpAddr, length: usize) -> Option<i32> {
    let sent = socket.send_to(&vec![1; length], (to, PORT));
    sent.err().and_then(|error| error.raw_os_error())
}

/// What each option takes and gives, on every kind of socket.
fn options(net: &Network) {
    for (kind, protocol) in [
        (SOCK_STREAM, 0),
        (SOCK_DGRAM, 0),
        (SOCK_RAW, IPPROTO_ICMPV6),
        (SOCK_RAW, 89),
        (SOCK_DGRAM, IPPROTO_ICMPV6),
    ] {
        let open = || socket_of(AF_INET6, kind, protocol);
        let socket = &must(net.near.on(open), "a socket");
        let what = |option: i32, value: i32| {
            format!("option {option}, value {value}, socket type {kind} of protocol {protocol}")
        };
        for (option, value, error) in [
            (IPV6_MTU, 1280, None),
            (IPV6_MTU, 1279, Some(EINVAL)),
            (IPV6_MTU, 1, Some(EINVAL)),
            (IPV6_MTU, -1, Some(EINVAL)),
            (IPV6_MTU, i32::MAX, None),
            (IPV6_MTU, 0, None),
            (IPV6_MTU_DISCOVER, -1, Some(EINVAL)),
            (IPV6_MTU_DISCOVER, 6, Some(EINVAL)),
            (IPV6_TCLASS, 256, Some(EINVAL)),
            (IPV6_TCLASS, -2, Some(EINVAL)),
        ] {
            expect(set(socket, option, value), error, &what(option, value));
        }
        expect(
            get(socket, IPV6_MTU),
            Err(ENOTCONN),
            "the MTU without a peer",
        );
        expect(
            get(socket, IPV6_MTU_DISCOVER),
            Ok(PMTUDISC_WANT),
            "at first",
        );
        for value in 0..=5 {
            expect(set(socket, IPV6_MTU_DISCOVER, value), None, "a way");
            expect(get(socket, IPV6_MTU_DISCOVER), Ok(value), "the way");
        }
        for option in [IPV6_DONTFRAG, IPV6_RECVPATHMTU] {
            let what = what(option, 5);
            expect(get(socket, option), Ok(0), &what);
            expect(set(socket, option, 5), None, &what);
            expect(get(socket, option), Ok(1), &what);
        }
        // Bits 0 and 1 are for the stream itself to say.
        let class = if kind == SOCK_STREAM { 0xfc } else { 0xff };
        expect(set(socket, IPV6_TCLASS, 0xff), None, "a class");
        expect(get(socket, IPV6_TCLASS), Ok(class), "the class");
        expect(set(socket, IPV6_TCLASS, -1), None, "the usual class");
        expect(get(socket, IPV6_TCLASS), Ok(0), "the usual class");

        // All of these want a whole number, and what is left of one that is
        // cut off is none.
        for option in [16, 23, 24, 25, 26, 49, 51, 60, 66, 67, 74, 75, 78] {
            let short = set_opt(socket, IPPROTO_IPV6, option, &1u8);
            must_fail(short, EINVAL, &what(option, 1));
        }
        let short = set_opt(socket, IPPROTO_IPV6, IPV6_DONTFRAG, &1u8);
        must(short, "a byte");
        expect(get(socket, IPV6_DONTFRAG), Ok(0), "a byte");
    }

    // The two families are told apart.
    let socket = net.sender();
    must(
        set_int(&socket, IPPROTO_IP, IP_MTU_DISCOVER, PMTUDISC_DO),
        "IPv4",
    );
    let six = must(get_int(&socket, IPPROTO_IPV6, IPV6_MTU_DISCOVER), "IPv6");
    expect(six, PMTUDISC_WANT, "how IPv6 goes");
}

/// The MTU of a path is that of its link, whatever a socket sends.
fn paths(net: &Network) {
    let loopback = IpAddr::from(Ipv6Addr::LOCALHOST);
    for (to, mtu) in [(far(), 1500), (loopback, LOOPBACK_MTU)] {
        let socket = net.sender();
        must(socket.connect((to, PORT)), "a peer");
        give(&socket, IPV6_MTU, 1280);
        for (level, option) in [(IPPROTO_IPV6, IPV6_MTU), (IPPROTO_IP, IP_MTU)] {
            expect(must(get_int(&socket, level, option), "MTU"), mtu, "MTU");
        }
        let mut info = [0u8; 32];
        info[28..].copy_from_slice(&mtu.to_ne_bytes());
        let got: [u8; 32] = must(get_opt(&socket, IPPROTO_IPV6, IPV6_PATHMTU), "the path");
        expect(got, info, "the path");
        let short = get_opt::<[u8; 31]>(&socket, IPPROTO_IPV6, IPV6_PATHMTU);
        expect(
            short.err().and_then(|error| error.raw_os_error()),
            Some(EINVAL),
            "too little room for the path",
        );
    }
}

/// How many pieces datagrams go in, and what is refused.
fn cuts(net: &Network) {
    let (near, far_end) = (net.sender(), net.receiver());
    let mut bytes = [0; 9000];
    for (limit, length, pieces) in [
        (0, 1500 - HEADERS, 0),
        // What the link takes goes whole all the same.
        (1280, 1500 - HEADERS, 0),
        (1280, 1500 - HEADERS + 1, 2),
        (1280, 2800, 3),
        (9000, 2800, 2),
        (0, 2800, 2),
    ] {
        give(&near, IPV6_MTU, limit);
        let before = net.far.fragments();
        let what = format!("{length} bytes with an MTU of {limit}");
        expect(sent(&near, far(), length), None, &what);
        let got = must(far_end.recv(&mut bytes), &what);
        expect(got, length, &what);
        expect(net.far.fragments() - before, pieces, &what);
    }
    give(&near, IPV6_MTU_DISCOVER, PMTUDISC_DO);
    let loopback = IpAddr::from(Ipv6Addr::LOCALHOST);
    for (to, limit, longest) in [
        (far(), 1280, 1280),
        (far(), 9000, 1500),
        (far(), 0, 1500),
        (loopback, 1280, 1280),
    ] {
        give(&near, IPV6_MTU, limit);
        let what = format!("to {to} with an MTU of {limit}");
        expect(sent(&near, to, longest - HEADERS), None, &what);
        let error = sent(&near, to, longest - HEADERS + 1);
        expect(error, Some(EMSGSIZE), &what);
    }
}

/// Datagrams that are not to be cut, and what a receive tells of them.
fn whole(net: &Network) {
    let socket = net.sender();
    must(socket.set_nonblocking(true), "O_NONBLOCK");
    let long = 1500 - HEADERS + 1;
    let nothing = |what: &str| {
        let error = socket.recv(&mut [0; 8]).map_err(|error| error.kind());
        expect(error, Err(ErrorKind::WouldBlock), what);
    };
    give(&socket, IPV6_DONTFRAG, 1);
    expect(sent(&socket, far(), long - 1), None, "one that fits");
    expect(sent(&socket, far(), long), Some(EMSGSIZE), "one to cut");
    nothing("a socket that did not ask");
    give(&socket, IPV6_RECVPATHMTU, 1);
    nothing("what was before it asked");

    for mtu in [1500u32, 1280] {
        give(&socket, IPV6_MTU, mtu as i32);
        expect(sent(&socket, far(), long), Some(EMSGSIZE), "one to cut");
        expect(sent(&socket, far(), 5000), Some(EMSGSIZE), "another");
        let message = must(read_message(&socket, &mut [0; 8], 0), "the MTU");
        expect(message.length, 0, "a datagram");
        expect(message.from, Some(SocketAddr::new(far(), 0)), "whose MTU");
        let told = message.told(IPPROTO_IPV6, IPV6_PATHMTU).expect("the MTU");
        let IpAddr::V6(to) = far() else {
            unreachable!()
        };
        let mut want = vec![0; 8];
        want[..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
        want.extend(to.octets());
        want.extend([0; 4]);
        want.extend(mtu.to_ne_bytes());
        expect(told, &want[..], "the MTU");
        nothing("it is told once");
    }
    give(&socket, IPV6_MTU, 0);

    // One datagram may ask for itself.
    let which = (IPPROTO_IPV6, IPV6_DONTFRAG);
    let to = SocketAddr::new(far(), PORT);
    let ask = |value: i32| {
        let sent = send_with(&socket, to, which, &value.to_ne_bytes(), &vec![1; long]);
        sent.err().and_then(|error| error.raw_os_error())
    };
    expect(ask(0), None, "one that may be cut");
    expect(ask(2), Some(EINVAL), "neither");
    give(&socket, IPV6_DONTFRAG, 0);
    expect(ask(1), Some(EMSGSIZE), "one that may not");
    expect(sent(&socket, far(), long), None, "any other");

    // Without the option there is nothing to tell, nor over IPv4.
    must(socket.recv(&mut [0; 8]), "the MTU");
    give(&socket, IPV6_MTU_DISCOVER, PMTUDISC_DO);
    expect(sent(&socket, far(), long), Some(EMSGSIZE), "one to cut");
    nothing("another option forbade it");
    give(&socket, IPV6_DONTFRAG, 1);
    let mapped = "::ffff:10.1.0.2".parse().unwrap();
    expect(sent(&socket, mapped, 3000), None, "one over IPv4");

    // Of the other protocols only ICMPv6 minds.
    for (protocol, error) in [(IPPROTO_ICMPV6, Some(EMSGSIZE)), (89, None)] {
        let open = || socket_of(AF_INET6, SOCK_RAW, protocol);
        let raw = UdpSocket::from(must(net.near.on(open), "a raw socket"));
        give(&raw, IPV6_DONTFRAG, 1);
        let failed = raw.send_to(&[128; 3000], (far(), 0));
        let failed = failed.err().and_then(|error| error.raw_os_error());
        expect(failed, error, &format!("protocol {protocol}"));
    }
}

fn main() {
    let net = Network::new();
    options(&net);
    paths(&net);
    cuts(&net);
    whole(&net);
}
