//! Raw sockets of `network`, and those for echo requests, in the states that
//! they can be in as a kernel starts the next.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

use cases::identity::{expect, must};
use cases::net::MSG_DONTWAIT;
use disk::objects::{self, IN};
use disk::written::Rng;

use super::datagrams::{address, forget_all, has_nothing, send_to, take};
use super::streams::Look;
use super::{Socket, ICMP6, IPV6, LOCALHOST, LOCALHOST6, OSPF, UDP};

pub const CASES: [fn(&mut Rng) -> Look; 5] = [
    |rng| with_one_ident(LOCALHOST, rng),
    |rng| with_one_ident(LOCALHOST6, rng),
    with_types,
    with_checksums,
    of_others,
];

/// Lets root have sockets for echo requests, which nobody may have at first.
pub fn allow_pings() {
    let path = "/proc/sys/net/ipv4/ping_group_range";
    must(std::fs::write(path, "0 0"), path);
}

/// It has the calls of a socket of UDP.
fn plain(socket: Socket) -> UdpSocket {
    socket.0.into()
}

/// An echo request over the family of `host`.
fn request(host: IpAddr, payload: &[u8]) -> Vec<u8> {
    let kind = if host.is_ipv4() { 8 } else { 128 };
    [&[kind, 0, 0, 0, 0, 0, 0, 7], payload].concat()
}

/// The payload of the next message that `socket` has, whose header takes `header`
/// bytes and starts with the `kind` of the message.
fn receive(socket: &UdpSocket, kind: u8, header: usize, what: &str) -> Vec<u8> {
    expect(objects::poll(socket, IN), Ok(IN), what);
    let (data, _) = take(socket, MSG_DONTWAIT);
    expect(data[0], kind, what);
    data[header..].to_vec()
}

/// Of two sockets whose requests have one number the last gets all replies, and
/// another one has a number and a peer of its own.
fn with_one_ident(host: IpAddr, rng: &mut Rng) -> Look {
    const HEADER: usize = 8;
    let reply = if host.is_ipv4() { 0 } else { 129 };
    let ident = 1 + rng.below(60_000) as u16;
    let open = |port| plain(Socket::pings(host).bound(host, port));
    let (first, last, apart) = (open(ident), open(ident), open(0));
    let to = SocketAddr::from((host, 0));
    must(apart.connect(to), "connect");
    let ask_all = move |[first, last, apart]: [&UdpSocket; 3], payloads: &[Vec<u8>; 3]| {
        for (socket, payload) in [first, last].into_iter().zip(payloads) {
            send_to(socket, &request(host, payload), to);
        }
        must(apart.send(&request(host, &payloads[2])), "send");
    };
    let payloads = [0, 9, 1000].map(|length| rng.bytes(length));
    ask_all([&first, &last, &apart], &payloads);
    for socket in [&last, &apart] {
        expect(objects::poll(socket, IN), Ok(IN), "a reply");
    }
    Box::new(move || {
        let get_all = |what| {
            for (socket, payload) in [&last, &last, &apart].into_iter().zip(&payloads) {
                let came = receive(socket, reply, HEADER, what);
                expect(came == *payload, true, what);
            }
            for socket in [&first, &last, &apart] {
                has_nothing(socket, "a socket that has read all replies");
            }
        };
        get_all("a reply that waited");
        expect(address(&last).port(), ident, "the number of requests");
        ask_all([&first, &last, &apart], &payloads);
        get_all("a new reply");
    })
}

/// One gets only some types of messages of ICMPv6.
fn with_types(_: &mut Rng) -> Look {
    const REPLY: usize = 129;
    let mut types = [!0u32; 8];
    types[REPLY / 32] &= !(1 << (REPLY % 32));
    let socket = Socket::raw(LOCALHOST6, ICMP6);
    socket.set((ICMP6, 1), &types);
    let socket = plain(socket.bound(LOCALHOST6, 0));
    let to = SocketAddr::from((LOCALHOST6, 0));
    // The number of its requests is nobody else's, as those are above 0.
    let ask = move |socket: &UdpSocket| send_to(socket, &request(LOCALHOST6, b"types"), to);
    // Those of others come here too.
    let get = |socket: &UdpSocket, what| {
        while receive(socket, REPLY as u8, 8, what) != b"types" {}
    };
    ask(&socket);
    Box::new(move || {
        get(&socket, "the types that waited");
        ask(&socket);
        get(&socket, "the types that come");
    })
}

/// The kernel puts a checksum into all that one sends, and looks at that of all
/// that it receives.
fn with_checksums(rng: &mut Rng) -> Look {
    /// `IPV6_CHECKSUM`
    const CHECKSUM: super::Name = (IPV6, 7);
    let socket = Socket::raw(LOCALHOST6, OSPF);
    socket.set(CHECKSUM, &2);
    let socket = plain(socket.bound(LOCALHOST6, 0));
    let careless = plain(Socket::raw(LOCALHOST6, OSPF));
    let to = SocketAddr::from((LOCALHOST6, 0));
    let data = [vec![1, 2, 0, 0], rng.bytes(500)].concat();
    let get = |socket: &UdpSocket, data: &[u8], what| {
        let (came, _) = take(socket, 0);
        expect(came.len(), data.len(), what);
        expect(came[..2] == data[..2] && came[4..] == data[4..], true, what);
        expect(came[2..4] != [0; 2], true, "a checksum");
        has_nothing(socket, "one that takes no wrong checksums");
    };
    send_to(&careless, &data, to);
    send_to(&socket, &data, to);
    Box::new(move || {
        get(&socket, &data, "what waited with a checksum");
        send_to(&careless, &data, to);
        send_to(&socket, &data, to);
        get(&socket, &data, "what comes with a checksum");
    })
}

/// One reads what a socket of UDP gets.
fn of_others(_: &mut Rng) -> Look {
    /// The headers of IPv4 and UDP.
    const HEADERS: usize = 28;
    let host = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let tap = plain(Socket::raw(host, UDP).bound(host, 0));
    // Until it had its address it got what anybody sent.
    forget_all(&tap);
    let socket = must(UdpSocket::bind((host, 0)), "bind");
    let sender = must(UdpSocket::bind((LOCALHOST, 0)), "bind");
    send_to(&sender, b"for both", address(&socket));
    Box::new(move || {
        for what in ["what waited for both", "what comes for both"] {
            let came = receive(&tap, 0x45, HEADERS, what);
            expect(came, b"for both".to_vec(), what);
            expect(take(&socket, 0).0, b"for both".to_vec(), what);
            has_nothing(&tap, "one that has read what another got");
            send_to(&sender, b"for both", address(&socket));
        }
    })
}
