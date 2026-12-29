//! The error queue of UDP, raw and ping sockets: with `IP_RECVERR` or
//! `IPV6_RECVERR` it tells what the routers and hosts on the way said of a
//! datagram, and with what MTU the socket itself refused one, as `ping` and
//! `tracepath` read it.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use cases::identity::expect;
use cases::net::*;
use cases::networks::*;

const IPPROTO_ICMP: i32 = 1;
const IPPROTO_UDP: i32 = 17;
const IPPROTO_ICMPV6: i32 = 58;
const IP_MTU_DISCOVER: i32 = 10;
const IP_RECVERR: i32 = 11;
const IP_RECVTTL: i32 = 12;
const IPV6_UNICAST_HOPS: i32 = 16;
const IPV6_MTU_DISCOVER: i32 = 23;
const IPV6_RECVERR: i32 = 25;
const IPV6_RECVHOPLIMIT: i32 = 51;
const IPV6_HOPLIMIT: i32 = 52;
const PMTUDISC_WANT: i32 = 1;
const PMTUDISC_DO: i32 = 2;
const PMTUDISC_PROBE: i32 = 3;
const MSG_ERRQUEUE: i32 = 0x2000;

const ORIGIN_LOCAL: u8 = 1;
const ORIGIN_ICMP: u8 = 2;
const ORIGIN_ICMP6: u8 = 3;

const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;
const EMSGSIZE: i32 = 90;
const ENOPROTOOPT: i32 = 92;
const ECONNREFUSED: i32 = 111;
const EHOSTUNREACH: i32 = 113;

const PORT: u16 = 7000;

/// A client and a server with a router between them, over IPv4 or IPv6.
struct Network {
    client: Machine,
    router: Machine,
    server: Machine,
    v6: bool,
}

impl Network {
    fn new(v6: bool) -> Network {
        let [client, router, server] = [Machine::new(), Machine::new(), Machine::new()];
        client.join("up", &router, "near");
        router.join("far", &server, "up");
        let (near, far, default, length) = match v6 {
            true => ("fd01::", "fd02::", "default6", 64),
            false => ("10.1.0.", "10.2.0.", "default", 24),
        };
        client.address("up", &format!("{near}2/{length}"));
        router.address("near", &format!("{near}1/{length}"));
        router.address("far", &format!("{far}1/{length}"));
        server.address("up", &format!("{far}2/{length}"));
        client.route(default, &format!("{near}1"));
        server.route(default, &format!("{far}1"));
        for (setting, value) in [
            ("ipv4/ip_forward", 1),
            ("ipv6/conf/all/forwarding", 1),
            ("ipv4/icmp_ratelimit", 0),
            ("ipv6/icmp/ratelimit", 0),
        ] {
            router.set(setting, value);
        }
        client.set("ipv4/ping_group_range", "0 0");
        Network {
            client,
            router,
            server,
            v6,
        }
    }

    /// The address of host `host` on the client's network or the server's.
    fn at(&self, far: bool, host: u8) -> IpAddr {
        let text = match (self.v6, far) {
            (true, false) => format!("fd01::{host:x}"),
            (true, true) => format!("fd02::{host:x}"),
            (false, false) => format!("10.1.0.{host}"),
            (false, true) => format!("10.2.0.{host}"),
        };
        text.parse().unwrap()
    }

    fn set(&self, socket: &UdpSocket, [v4, v6]: [i32; 2], value: i32) {
        let set = match self.v6 {
            true => set_int(socket, IPPROTO_IPV6, v6, value),
            false => set_int(socket, IPPROTO_IP, v4, value),
        };
        must(set, "an option");
    }

    fn headers(&self) -> usize {
        8 + if self.v6 { 40 } else { 20 }
    }
}

/// How a socket sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Udp,
    Raw,
    Ping,
}

const KINDS: [Kind; 3] = [Kind::Udp, Kind::Raw, Kind::Ping];

/// A socket of the client that asked for errors.
fn open(net: &Network, kind: Kind) -> UdpSocket {
    let (domain, icmp) = match net.v6 {
        true => (AF_INET6, IPPROTO_ICMPV6),
        false => (AF_INET, IPPROTO_ICMP),
    };
    let (kind, protocol) = match kind {
        Kind::Udp => (SOCK_DGRAM, IPPROTO_UDP),
        Kind::Raw => (SOCK_RAW, icmp),
        Kind::Ping => (SOCK_DGRAM, icmp),
    };
    let socket = must(net.client.on(|| socket_of(domain, kind, protocol)), "open");
    let socket = UdpSocket::from(socket);
    net.set(&socket, [IP_RECVERR, IPV6_RECVERR], 1);
    socket
}

/// What `kind` sends to carry `length` bytes of its own: an echo request
/// begins with its header.
fn message(net: &Network, kind: Kind, length: usize) -> Vec<u8> {
    let data = vec![7; length];
    let request = if net.v6 { 128 } else { 8 };
    match kind {
        Kind::Udp => data,
        _ => [&[request, 0, 0, 0, 0, 9, 0, 1][..], &data].concat(),
    }
}

fn send(net: &Network, kind: Kind, socket: &UdpSocket, to: IpAddr, length: usize) -> Option<i32> {
    let port = if kind == Kind::Udp { PORT } else { 0 };
    let sent = socket.send_to(&message(net, kind, length), (to, port));
    sent.err().and_then(|error| error.raw_os_error())
}

/// An entry of the error queue.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    error: i32,
    /// `ee_origin`, `ee_type` and `ee_code`.
    reason: [u8; 3],
    info: u32,
    /// Who said so: nobody of an error of the socket's own.
    offender: Option<IpAddr>,
    /// Where the datagram went.
    to: SocketAddr,
    /// How many of its bytes came back.
    length: usize,
    /// The hop limit of the message, if it was asked for.
    hops: Option<i32>,
}

/// Takes an entry from the error queue of `socket`.
fn next(socket: &UdpSocket) -> std::io::Result<Entry> {
    let message = read_message(socket, &mut [0; 2048], MSG_ERRQUEUE)?;
    expect(message.flags, MSG_ERRQUEUE, "the flags of the message");
    let word = |data: &[u8]| i32::from_ne_bytes(data[..4].try_into().unwrap());
    let (mut hops, mut entry) = (None, None);
    for (which, data) in &message.controls {
        match *which {
            (IPPROTO_IP, IP_TTL) | (IPPROTO_IPV6, IPV6_HOPLIMIT) => hops = Some(word(data)),
            (IPPROTO_IP, IP_RECVERR) | (IPPROTO_IPV6, IPV6_RECVERR) => {
                let offender = &data[16..];
                let family = u16::from_ne_bytes([offender[0], offender[1]]);
                entry = Some(Entry {
                    error: word(data),
                    reason: data[4..7].try_into().unwrap(),
                    info: word(&data[8..]) as u32,
                    offender: match family.into() {
                        AF_INET => {
                            let octets: [u8; 4] = offender[4..8].try_into().unwrap();
                            Some(octets.into())
                        }
                        AF_INET6 => {
                            let octets: [u8; 16] = offender[8..24].try_into().unwrap();
                            Some(octets.into())
                        }
                        _ => None,
                    },
                    to: message.from.expect("where it went"),
                    length: message.length,
                    hops: None,
                });
            }
            other => cases::fail(format!("control message {other:?}")),
        }
    }
    let entry = entry.expect("an error");
    Ok(Entry { hops, ..entry })
}

/// The next entry of the error queue, once there is one.
fn hear(socket: &UdpSocket, what: &str) -> Entry {
    if must(poll_one(socket, 0, 8000), "poll") & POLLERR == 0 {
        cases::fail(format!("{what}: no error"));
    }
    must(next(socket), what)
}

/// The options on every kind of socket, before anything is sent.
fn options() {
    for (domain, level, option, other) in [
        (AF_INET, IPPROTO_IP, IP_RECVERR, IPPROTO_ICMP),
        (AF_INET6, IPPROTO_IPV6, IPV6_RECVERR, IPPROTO_ICMPV6),
    ] {
        let machine = Machine::new();
        machine.set("ipv4/ping_group_range", "0 0");
        for (kind, protocol) in [
            (SOCK_STREAM, 0),
            (SOCK_DGRAM, 0),
            (SOCK_RAW, other),
            (SOCK_RAW, 89),
            (SOCK_DGRAM, other),
        ] {
            let what = format!("socket({domain}, {kind}, {protocol})");
            let socket = must(machine.on(|| socket_of(domain, kind, protocol)), &what);
            expect(get_int(&socket, level, option).ok(), Some(0), &what);
            must(set_int(&socket, level, option, 5), &what);
            expect(get_int(&socket, level, option).ok(), Some(1), &what);
            must(set_int(&socket, level, option, 0), &what);
            expect(get_int(&socket, level, option).ok(), Some(0), &what);
            let socket = UdpSocket::from(socket);
            let empty = next(&socket).err().and_then(|error| error.raw_os_error());
            expect(empty, Some(EAGAIN), "an empty queue");
            let short = set_opt(&socket, level, option, &1u8);
            match domain {
                AF_INET6 => must_fail(short, EINVAL, "a short value"),
                _ => must(short, "a byte"),
            }
        }
    }
    let raw = must(
        socket_of(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6),
        "a raw socket",
    );
    let set = set_int(&raw, IPPROTO_IP, IP_RECVERR, 1);
    must_fail(set, ENOPROTOOPT, "an option of IPv4 on a raw one of IPv6");
}

/// What a router says of a datagram that passed as many as it may.
fn hops(net: &Network) {
    for kind in KINDS {
        let socket = open(net, kind);
        let from = net.at(false, 1);
        let to = net.at(true, 2);
        net.set(&socket, [IP_TTL, IPV6_UNICAST_HOPS], 1);
        net.set(&socket, [IP_RECVTTL, IPV6_RECVHOPLIMIT], 1);
        expect(send(net, kind, &socket, to, 56), None, "a send");
        let what = format!("{kind:?} past its hop limit");
        let entry = hear(&socket, &what);
        let want = Entry {
            error: EHOSTUNREACH,
            reason: match net.v6 {
                true => [ORIGIN_ICMP6, 3, 0],
                false => [ORIGIN_ICMP, 11, 0],
            },
            info: 0,
            offender: Some(from),
            to: SocketAddr::new(to, if kind == Kind::Udp { PORT } else { 0 }),
            length: message(net, kind, 56).len(),
            hops: Some(64),
        };
        expect(entry, want, &what);
        expect(must(poll_one(&socket, 0, 0), "poll"), 0, "one error");
        let error = must(get_int(&socket, SOL_SOCKET, SO_ERROR), "SO_ERROR");
        expect(error, 0, "an error that was taken");
    }
}

/// A host that is not there: the router says so of one on its other link, the
/// machine itself of one on its own.
fn nobody(net: &Network) {
    let sent: Vec<_> = KINDS
        .iter()
        .flat_map(|&kind| [(kind, true), (kind, false)])
        .map(|(kind, far)| {
            let socket = open(net, kind);
            let to = net.at(far, 99);
            // A raw one hears of what others sent to its peer alone.
            must(socket.connect((to, PORT)), "a peer");
            expect(send(net, kind, &socket, to, 10), None, "a send");
            (kind, far, to, socket)
        })
        .collect();
    for (kind, far, to, socket) in sent {
        let what = format!("{kind:?} to nobody, far: {far}");
        let entry = hear(&socket, &what);
        expect(entry.error, EHOSTUNREACH, &what);
        let reason = match net.v6 {
            true => [ORIGIN_ICMP6, 1, 3],
            false => [ORIGIN_ICMP, 3, 1],
        };
        expect(entry.reason, reason, &what);
        let from = net.at(false, if far { 1 } else { 2 });
        expect(entry.offender, Some(from), &what);
        expect(entry.to.ip(), to, &what);
    }
}

/// A port where nobody listens, and what a connected socket hears without the
/// option.
fn refused(net: &Network) {
    let socket = open(net, Kind::Udp);
    let to = net.at(true, 2);
    expect(send(net, Kind::Udp, &socket, to, 4), None, "a send");
    let entry = hear(&socket, "a closed port");
    let want = Entry {
        error: ECONNREFUSED,
        reason: match net.v6 {
            true => [ORIGIN_ICMP6, 1, 4],
            false => [ORIGIN_ICMP, 3, 3],
        },
        info: 0,
        offender: Some(to),
        to: SocketAddr::new(to, PORT),
        length: 4,
        hops: None,
    };
    expect(entry, want, "a closed port");

    // Off, it leaves nothing to read, but the error stays.
    expect(send(net, Kind::Udp, &socket, to, 4), None, "a send");
    let ready = must(poll_one(&socket, 0, 8000), "poll");
    assert!(ready & POLLERR != 0, "an error");
    net.set(&socket, [IP_RECVERR, IPV6_RECVERR], 0);
    let gone = next(&socket).err().map(|error| error.kind());
    expect(
        gone,
        Some(ErrorKind::WouldBlock),
        "a queue that was dropped",
    );
    let error = must(get_int(&socket, SOL_SOCKET, SO_ERROR), "SO_ERROR");
    expect(error, ECONNREFUSED, "the error");
}

/// Datagrams too long for the link behind the router: the router says so of
/// the first, the socket itself of the next.
fn sizes(net: &Network) {
    net.router.mtu("far", 1300);
    net.server.mtu("up", 1300);
    // What arrives is not to have an answer of its own.
    let any = Ipv6Addr::UNSPECIFIED;
    let _far = must(net.server.on(|| UdpSocket::bind((any, PORT))), "a server");
    for (host, kind) in (2..).zip(KINDS) {
        // Each has a destination of its own, whose path is not known yet.
        let length = if net.v6 { 64 } else { 24 };
        if host > 2 {
            net.server
                .address("up", &format!("{}/{length}", net.at(true, host)));
        }
        let to = net.at(true, host);
        let socket = open(net, kind);
        net.set(&socket, [IP_MTU_DISCOVER, IPV6_MTU_DISCOVER], PMTUDISC_DO);
        let fits = 1500 - net.headers();
        expect(send(net, kind, &socket, to, fits), None, "a send");
        let what = format!("{kind:?} too big for a router");
        let entry = hear(&socket, &what);
        expect((entry.error, entry.info), (EMSGSIZE, 1300), &what);
        let reason = match net.v6 {
            true => [ORIGIN_ICMP6, 2, 0],
            false => [ORIGIN_ICMP, 3, 4],
        };
        expect(entry.reason, reason, &what);
        expect(entry.offender, Some(net.at(false, 1)), &what);

        let what = format!("{kind:?} too big for the socket");
        let error = send(net, kind, &socket, to, 1300 - net.headers() + 1);
        expect(error, Some(EMSGSIZE), &what);
        let mut entry = hear(&socket, &what);
        if kind != Kind::Udp {
            // Linux has the type of the message in its place.
            entry.to.set_port(0);
        }
        let want = Entry {
            error: EMSGSIZE,
            reason: [ORIGIN_LOCAL, 0, 0],
            info: 1300,
            offender: None,
            // An IPv4 socket tells the port of its peer, and this has none.
            to: match (net.v6, kind) {
                (true, Kind::Udp) => SocketAddr::new(to, PORT),
                _ => SocketAddr::new(to, 0),
            },
            length: 0,
            hops: None,
        };
        expect(entry, want, &what);
        let fits = 1300 - net.headers();
        expect(send(net, kind, &socket, to, fits), None, "one that fits");

        // What the socket itself is not told of the path still goes.
        net.set(
            &socket,
            [IP_MTU_DISCOVER, IPV6_MTU_DISCOVER],
            PMTUDISC_PROBE,
        );
        expect(send(net, kind, &socket, to, 1301), None, "a probe");
        expect(hear(&socket, "a probe").info, 1300, "the answer to a probe");
        net.set(&socket, [IP_MTU_DISCOVER, IPV6_MTU_DISCOVER], PMTUDISC_WANT);
        expect(send(net, kind, &socket, to, 3000), None, "one to cut");

        // What no packet holds. The echo requests have a header of their own.
        for length in [if net.v6 { 65_528 } else { 65_524 }, 128_000] {
            let what = format!("{kind:?} with {length} bytes");
            expect(send(net, kind, &socket, to, length), Some(EMSGSIZE), &what);
            let whole = if kind == Kind::Udp {
                length
            } else {
                length + 8
            };
            if whole <= 65_535 || net.v6 && kind != Kind::Ping {
                let entry = hear(&socket, &what);
                expect((entry.error, entry.info), (EMSGSIZE, 1300), &what);
            }
            let more = must(poll_one(&socket, 0, 0), "poll");
            expect(more & POLLERR, 0, &what);
        }
    }
}

/// Datagrams that are cut on their way come whole.
fn fragments(net: &Network) {
    let to = net.at(true, 2);
    let far = must(net.server.on(|| UdpSocket::bind((to, PORT))), "a server");
    let limit = Some(Duration::from_secs(5));
    must(far.set_read_timeout(limit), "a timeout");
    let near = open(net, Kind::Udp);
    for length in [1000, 1301, 4000, 20000, 60000] {
        let data = pattern(9, length);
        must(near.send_to(&data, (to, PORT)), "a send");
        let mut bytes = vec![0; 65536];
        let (got, _) = must(far.recv_from(&mut bytes), "a datagram in fragments");
        expect(got, length, "its length");
        assert!(bytes[..got] == data[..], "its bytes");
    }
    let ping = open(net, Kind::Ping);
    must(ping.set_read_timeout(limit), "a timeout");
    expect(send(net, Kind::Ping, &ping, to, 4000), None, "a long ping");
    let mut bytes = vec![0; 65536];
    let (got, _) = must(ping.recv_from(&mut bytes), "a reply in fragments");
    expect(got, 4008, "its length");
}

fn all_by(v6: bool) {
    type Part = fn(&Network);
    let parts = [
        ("hops", hops as Part),
        ("nobody", nobody),
        ("refused", refused),
        ("sizes", sizes),
        ("fragments", fragments),
    ];
    let net = Network::new(v6);
    for (name, part) in parts {
        let start = std::time::Instant::now();
        part(&net);
        println!("{name}, IPv6 {v6}: {} ms", start.elapsed().as_millis());
    }
}

/// Each family waits for seconds.
fn main() {
    at_once(&[
        ("options", options),
        ("IPv4", || all_by(false)),
        ("IPv6", || all_by(true)),
    ]);
}
