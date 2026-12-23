//! Ping sockets: only the groups of `ping_group_range` may have one, its
//! echo requests carry its own ident and a right checksum, and it reads the
//! replies to them and nothing else. The errors of routers reach a
//! connected one, and who gets an echo request for a group of IPv6 answers.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use cases::identity::{expect, isolated};
use cases::net::*;
use cases::networks::*;

const IPPROTO_ICMP: i32 = 1;
const IPPROTO_ICMPV6: i32 = 58;
const SOL_RAW: i32 = 255;
const ICMP_FILTER: i32 = 1;
const IPV6_MULTICAST_IF: i32 = 17;
const IPV6_MULTICAST_LOOP: i32 = 19;
const ICMPV6_FILTER: i32 = 1;

const EACCES: i32 = 13;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;
const EPROTONOSUPPORT: i32 = 93;
const ENOPROTOOPT: i32 = 92;
const EADDRINUSE: i32 = 98;

fn main() {
    allowed();
    idents();
    exchange("127.0.0.1", IPPROTO_ICMP, 8, 0);
    exchange("::1", IPPROTO_ICMPV6, 128, 129);
    routed();
    grouped();
}

fn range(machine: &Machine, range: &str) {
    machine.set("ipv4/ping_group_range", range);
}

/// A ping socket of the family of `protocol`.
fn open(protocol: i32) -> std::io::Result<UdpSocket> {
    let domain = if protocol == IPPROTO_ICMP {
        AF_INET
    } else {
        AF_INET6
    };
    let socket = UdpSocket::from(socket_of(domain, SOCK_DGRAM, protocol)?);
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    Ok(socket)
}

fn at(address: &str, port: u16) -> SocketAddr {
    SocketAddr::new(address.parse().expect("an address"), port)
}

fn request(kind: u8, ident: u16, payload: &[u8]) -> Vec<u8> {
    let ident = ident.to_be_bytes();
    let header = [kind, 0, 0xba, 0xad, ident[0], ident[1], 0, 7];
    [&header, payload].concat()
}

fn allowed() {
    let machine = Machine::new();
    expect(
        machine.get("ipv4/ping_group_range"),
        "1\t0".to_string(),
        "nobody's range",
    );
    machine.on(|| {
        must_fail(open(IPPROTO_ICMP), EACCES, "nobody may");
        must_fail(open(IPPROTO_ICMPV6), EACCES, "nobody may, over IPv6");
    });
    range(&machine, "0 0");
    machine.on(|| {
        must(open(IPPROTO_ICMP), "the group of the caller");
        must(open(IPPROTO_ICMPV6), "the same over IPv6");
        let other = socket_of(AF_INET6, SOCK_DGRAM, IPPROTO_ICMP);
        must_fail(other, EPROTONOSUPPORT, "ICMP over IPv6");
        isolated(|| {
            // SAFETY: plain calls.
            let dropped = unsafe { setgid(1000) == 0 && setuid(1000) == 0 };
            assert!(dropped, "another user");
            must_fail(open(IPPROTO_ICMP), EACCES, "a group outside");
        });
    });
    range(&machine, "900 1100");
    machine.on(|| {
        isolated(|| {
            // SAFETY: plain calls.
            let dropped = unsafe { setgid(1000) == 0 && setuid(1000) == 0 };
            assert!(dropped, "another user");
            must(open(IPPROTO_ICMP), "a group inside, without privilege");
        });
    });
}

extern "C" {
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
}

fn idents() {
    let machine = Machine::new();
    range(&machine, "0 0");
    machine.on(|| {
        let first = must(open(IPPROTO_ICMP), "a socket");
        let port = |socket: &UdpSocket| must(socket.local_addr(), "its address").port();
        expect(port(&first), 0, "no ident yet");
        must(bind(&first, at("127.0.0.1", 77)), "a low ident");
        let name = must(first.local_addr(), "its address");
        expect(name, at("127.0.0.1", 77), "where it is bound");
        must_fail(bind(&first, at("127.0.0.1", 78)), EINVAL, "bound twice");
        let second = must(open(IPPROTO_ICMP), "another");
        let shares = must(get_int(&second, SOL_SOCKET, SO_REUSEADDR), "SO_REUSEADDR");
        expect(shares, 1, "idents may be shared");
        must(
            set_int(&second, SOL_SOCKET, SO_REUSEADDR, 0),
            "SO_REUSEADDR",
        );
        must_fail(
            bind(&second, at("0.0.0.0", 77)),
            EADDRINUSE,
            "the ident of another",
        );
        must(bind(&second, at("0.0.0.0", 0)), "any ident");
        assert!(port(&second) != 0, "an ident");
        let third = must(open(IPPROTO_ICMP), "a third");
        must(third.connect(at("127.0.0.1", 9)), "a connection");
        assert!(port(&third) != 0, "an ident from connecting");
        let kind = must(get_int(&first, SOL_SOCKET, SO_TYPE), "SO_TYPE");
        expect(kind, SOCK_DGRAM, "the type");
        let filter = set_int(&first, SOL_RAW, ICMP_FILTER, 0);
        must_fail(filter, ENOPROTOOPT, "the filter of a raw socket");
        let sixth = must(open(IPPROTO_ICMPV6), "one of IPv6");
        let filter = set_opt(&sixth, IPPROTO_ICMPV6, ICMPV6_FILTER, &[0u32; 8]);
        must_fail(filter, ENOPROTOOPT, "the filter of a raw socket");
    });
}

/// Pings `address` with messages of type `ask`, which `answer` answers.
fn exchange(address: &str, protocol: i32, ask: u8, answer: u8) {
    let machine = Machine::new();
    range(&machine, "0 0");
    machine.on(|| {
        let socket = must(open(protocol), "a socket");
        let other = must(open(protocol), "another");
        must(other.connect(at(address, 0)), "connected");
        must(other.set_nonblocking(true), "nonblocking");
        let raw = must(
            socket_of(
                if protocol == IPPROTO_ICMP {
                    AF_INET
                } else {
                    AF_INET6
                },
                SOCK_RAW,
                protocol,
            ),
            "a raw socket",
        );

        let payload = pattern(3, 1000);
        let to = at(address, 4242);
        let sent = must(socket.send_to(&request(ask, 1, &payload), to), "a request");
        expect(sent, payload.len() + 8, "its length");
        let mut reply = [0u8; 2000];
        let (length, from) = must(socket.recv_from(&mut reply), "a reply");
        expect(from, at(address, 0), "who answers");
        let ident = must(socket.local_addr(), "its address").port();
        assert!(ident != 0 && ident != 1, "an ident of its own");
        expect(length, payload.len() + 8, "the reply's length");
        expect(reply[0], answer, "its type");
        expect(&reply[4..6], &ident.to_be_bytes()[..], "its ident");
        expect(&reply[6..8], &[0, 7][..], "its sequence number");
        assert!(reply[8..length] == payload[..], "the payload");
        assert!(must(poll_one(&raw, POLLIN, 1000), "poll") & POLLIN != 0);

        let mut none = [0u8; 8];
        must_fail(other.recv(&mut none), EAGAIN, "another's reply");
        for (what, message) in [
            ("a short message", request(ask, 0, &[])[..7].to_vec()),
            ("a reply", request(answer, 0, &[])),
            ("a code", [&[ask, 1][..], &[0; 6]].concat()),
        ] {
            must_fail(socket.send_to(&message, to), EINVAL, what);
        }
        must(other.send(&request(ask, 9, b"x")), "to the peer");
        must(other.set_nonblocking(false), "blocking");
        expect(must(other.recv(&mut none), "cut short"), 8, "its header");
    });
}

/// A router that prohibits what goes past it.
fn routed() {
    let (here, router) = (Machine::new(), Machine::new());
    here.join("a", &router, "b");
    here.address("a", "10.5.0.1/24");
    router.address("b", "10.5.0.2/24");
    here.route("0.0.0.0/0", "10.5.0.2");
    router.set("ipv4/ip_forward", 1);
    const RTN_UNREACHABLE: u8 = 7;
    const RTN_PROHIBIT: u8 = 8;
    let prohibit = router.try_route(RTN_PROHIBIT, "10.6.0.0/16", "", &[]);
    expect(prohibit, 0, "a prohibited network");
    let unreachable = router.try_route(RTN_UNREACHABLE, "10.7.0.0/16", "", &[]);
    expect(unreachable, 0, "an unreachable network");
    range(&here, "0 0");
    let socket = here.on(|| must(open(IPPROTO_ICMP), "a socket"));
    must(socket.connect(at("10.5.0.2", 0)), "the router");
    let name = must(socket.local_addr(), "its address");
    expect(
        name.ip(),
        at("10.5.0.1", 0).ip(),
        "the address it sends from",
    );
    let mut buffer = [0u8; 64];
    must(socket.send(&request(8, 0, b"hello")), "a request");
    expect(must(socket.recv(&mut buffer), "a reply"), 13, "its length");
    let raised = |to: &str| {
        must(socket.connect(at(to, 0)), to);
        must(socket.send(&request(8, 0, b"hello")), "a request");
        must(poll_one(&socket, POLLIN, 300), "poll")
    };
    assert!(raised("10.6.0.1") & POLLERR != 0, "prohibited");
    let error = must(get_int(&socket, SOL_SOCKET, SO_ERROR), "SO_ERROR");
    const EHOSTUNREACH: i32 = 113;
    expect(error, EHOSTUNREACH, "what the router says");
    expect(raised("10.7.0.1"), 0, "what may pass is no error");
}

/// Two machines on a link, which the settings let answer what goes to a group
/// or to an anycast address, or not.
fn grouped() {
    let (near, far) = (Machine::new(), Machine::new());
    near.join("up", &far, "up");
    for (machine, address) in [(&near, "fd01::1/64"), (&far, "fd01::2/64")] {
        machine.address("up", address);
        // Its link-local address.
        eventually("an address", || ipv6_ready(machine, "up", 2));
    }
    // A router has the anycast address of its networks.
    far.set("ipv6/conf/all/forwarding", 1);
    range(&near, "0 0");
    let index = near.index("up");
    let ping = |to: &str, limit: Duration| {
        let socket = must(near.on(|| open(IPPROTO_ICMPV6)), "a socket");
        for (option, value) in [(IPV6_MULTICAST_IF, index), (IPV6_MULTICAST_LOOP, 0)] {
            must(set_int(&socket, IPPROTO_IPV6, option, value), "an option");
        }
        must(socket.set_read_timeout(Some(limit)), "a timeout");
        must(socket.send_to(&request(128, 0, b"hello"), at(to, 0)), to);
        socket
            .recv_from(&mut [0; 64])
            .ok()
            .map(|(_, from)| from.ip())
    };
    let local = ipv6_addresses(&far, "up");
    let local = local
        .iter()
        .find(|(address, _)| address.is_unicast_link_local());
    let (local, _) = local.expect("a link-local address");
    let own = at("fd01::2", 0).ip();
    let within = |millis: u64| {
        let limit = Duration::from_millis(millis);
        ["fd01::2", "ff02::1", "fd01::"].map(|to| ping(to, limit))
    };
    let answers = || within(300);
    let all = [Some(own), Some((*local).into()), Some(own)];
    // Linux waits up to 800 ms before it gives an anycast address away.
    expect(within(5000), all, "at first");
    for (setting, left) in [
        ("echo_ignore_all", [None; 3]),
        ("echo_ignore_multicast", [all[0], None, all[2]]),
        ("echo_ignore_anycast", [all[0], all[1], None]),
    ] {
        let path = format!("ipv6/icmp/{setting}");
        expect(far.get(&path), "0".to_string(), setting);
        far.set(&path, 1);
        expect(answers(), left, setting);
        far.set(&path, 0);
    }
    far.set("ipv4/icmp_echo_ignore_all", 1);
    expect(answers(), all, "a setting of IPv4");
}
