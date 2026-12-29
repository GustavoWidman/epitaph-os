//! Tunnels that carry IP: what can be set of them, what a machine between
//! their ends sees, what becomes of errors on the way, and packets that are
//! wrapped over and over.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::expect;
use cases::namespaces::{must, turns, unshare, CLONE_NEWNET, CLONE_NEWUSER};
use cases::net::*;
use cases::netlink::*;
use cases::networks::*;
use cases::nftables::{masquerade, out_by, Batch, ACCEPT, POSTROUTING};
use cases::packet::{self, ETH_P_IP, ETH_P_IPV6, QUIET_MS, WAIT_MS};
use cases::raw::{call, Sys};
use cases::sys;
use cases::tunnel::{carries, checksum, datagram, Tunnel, IFF_NO_PI, IFF_TUN};
use cases::turns::is_epitaph;

const IFLA_BROADCAST: u16 = 2;
const IFLA_STATS64: u16 = 23;
const IFLA_LINK_NETNSID: u16 = 37;

const LINK: u16 = 1;
const LOCAL: u16 = 2;
const REMOTE: u16 = 3;
const TTL: u16 = 4;
const TOS: u16 = 5;
const ENCAP_LIMIT: u16 = 6;
const FLOWINFO: u16 = 7;
const FLAGS: u16 = 8;
const PROTO: u16 = 9;
const PMTUDISC: u16 = 10;
const RD_PREFIX: u16 = 11;
const RD_RELAY_PREFIX: u16 = 12;
const RD_PREFIX_LEN: u16 = 13;
const RD_RELAY_PREFIX_LEN: u16 = 14;
const ENCAP_TYPE: u16 = 15;
const ENCAP_FLAGS: u16 = 16;
const ENCAP_SPORT: u16 = 17;
const ENCAP_DPORT: u16 = 18;

/// The attributes of tunnels with a header of GRE.
mod gre {
    pub const IFLAGS: u16 = 2;
    pub const OFLAGS: u16 = 3;
    pub const IKEY: u16 = 4;
    pub const OKEY: u16 = 5;
    pub const LOCAL: u16 = 6;
    pub const REMOTE: u16 = 7;
    pub const TTL: u16 = 8;
    pub const ENCAP_TYPE: u16 = 14;
    pub const ENCAP_FLAGS: u16 = 15;
    pub const ENCAP_DPORT: u16 = 17;
    /// The protocol number.
    pub const PROTOCOL: u8 = 47;
    /// A checksum, a key and a sequence number.
    pub const ALL: [u8; 2] = [0xb0, 0];
}

/// The UDP ports that packets of other protocols come to.
mod fou {
    pub const ADD: u8 = 1;
    pub const DEL: u8 = 2;
    pub const GET: u8 = 3;
    pub const PORT: u16 = 1;
    pub const AF: u16 = 2;
    pub const PROTOCOL: u16 = 3;
    pub const TYPE: u16 = 4;
    pub const LOCAL_V4: u16 = 6;
    pub const PEER_V4: u16 = 8;
    pub const PEER_PORT: u16 = 10;
    pub const INTERFACE: u16 = 11;
    /// The packet follows the header of UDP at once.
    pub const DIRECT: [u8; 1] = [1];
}

const IFF_POINTOPOINT: u32 = 0x10;
const IFF_NOARP: u32 = 0x80;
const ARPHRD_TUNNEL: u16 = 768;
const ARPHRD_SIT: u16 = 776;
const ARPHRD_TUNNEL6: u16 = 769;
const RTNH_F_ONLINK: u32 = 4;
const RTA_OIF: u16 = 4;

const IGNORE_LIMIT: u32 = 0x1;
const INHERIT_CLASS: u32 = 0x2;
/// What the ends can do: send and receive.
const ABLE: u32 = 0x3_0000;

const IP_RECVERR: i32 = 11;
const IPV6_RECVERR: i32 = 25;

const ESRCH: i32 = 3;
const EADDRINUSE: i32 = 98;
const EADDRNOTAVAIL: i32 = 99;
const EAFNOSUPPORT: i32 = 97;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const EHOSTUNREACH: i32 = 113;

const IPIP: u8 = 4;
const TCP: u8 = 6;
const UDP: u8 = 17;
const IPV6: u8 = 41;
const SOON: Duration = Duration::from_secs(3);

/// How many bytes go through a tunnel in place of `usual`. An emulated CPU takes
/// seconds for a megabyte. A quarter is still more than fits a super-segment,
/// and has to come in some where a test counts them.
fn stream(usual: usize) -> usize {
    match cases::emulated() {
        true => usual / 4,
        false => usual,
    }
}

const LEFT: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 1);
const RIGHT: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 1);
const NOBODY: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
/// Their addresses in the tunnel.
const INNER_LEFT: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
const INNER_RIGHT: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);

/// Two machines with a router between them.
struct Path {
    left: Machine,
    router: Machine,
    right: Machine,
}

impl Path {
    fn new() -> Path {
        let [left, router, right] = [Machine::new(), Machine::new(), Machine::new()];
        left.join("up", &router, "left");
        right.join("up", &router, "right");
        left.address("up", &format!("{LEFT}/24"));
        router.address("left", "10.0.1.2/24");
        router.address("right", "10.0.2.2/24");
        right.address("up", &format!("{RIGHT}/24"));
        router.set("ipv4/ip_forward", 1);
        left.route("10.0.2.0/24", "10.0.1.2");
        right.route("10.0.1.0/24", "10.0.2.2");
        Path {
            left,
            router,
            right,
        }
    }

    /// Gives it IPv6 as well.
    fn add_v6(&self) {
        let Path {
            left,
            router,
            right,
        } = self;
        left.address("up", &format!("{LEFT_V6}/64"));
        router.address("left", "fd00:1::2/64");
        router.address("right", "fd00:2::2/64");
        right.address("up", &format!("{RIGHT_V6}/64"));
        router.set("ipv6/conf/all/forwarding", 1);
        left.route("fd00:2::/64", "fd00:1::2");
        right.route("fd00:1::/64", "fd00:2::2");
    }

    /// A path with a tunnel `t` from end to end.
    fn with_tunnel() -> Path {
        let path = Path::new();
        tunnel(&path.left, "t", LEFT, RIGHT);
        path.left.address("t", &format!("{INNER_LEFT}/24"));
        tunnel(&path.right, "t", RIGHT, LEFT);
        path.right.address("t", &format!("{INNER_RIGHT}/24"));
        path
    }

    fn passes(&self) -> bool {
        self.passes_to([&INNER_LEFT.to_string(), &INNER_RIGHT.to_string()])
    }

    /// Whether datagrams get to both of the addresses, which are those of the
    /// left and the right.
    fn passes_to(&self, [left, right]: [&str; 2]) -> bool {
        self.left.reaches(&self.right, right, SOON) && self.right.reaches(&self.left, left, SOON)
    }

    /// Everything of IP that the router gets from the left.
    fn watch(&self) -> OwnedFd {
        let index = self.router.index("left");
        self.router
            .on(|| packet::bound(SOCK_DGRAM, ETH_P_IP, index))
    }
}

/// The attributes with the ends of a tunnel of `kind`.
fn ends(kind: &str, local: impl Into<IpAddr>, remote: impl Into<IpAddr>) -> [(u16, Vec<u8>); 2] {
    let numbers = match kind.contains("gre") {
        true => [gre::LOCAL, gre::REMOTE],
        false => [LOCAL, REMOTE],
    };
    [(numbers[0], local.into()), (numbers[1], remote.into())].map(|(kind, end)| match end {
        IpAddr::V4(end) => (kind, end.octets().to_vec()),
        IpAddr::V6(end) => (kind, end.octets().to_vec()),
    })
}

/// Asks for a tunnel, with other settings in `more`.
fn try_tunnel(
    machine: &Machine,
    name: &str,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    more: &[(u16, &[u8])],
) -> i32 {
    try_kind(machine, ("ipip", name), local, remote, more)
}

fn try_kind(
    machine: &Machine,
    (kind, name): (&str, &str),
    local: impl Into<IpAddr>,
    remote: impl Into<IpAddr>,
    more: &[(u16, &[u8])],
) -> i32 {
    let ends = ends(kind, local, remote);
    let mut data: Vec<(u16, &[u8])> = ends.iter().map(|(kind, end)| (*kind, &end[..])).collect();
    data.extend(more);
    machine.add(kind, name, &data, &[])
}

fn tunnel(machine: &Machine, name: &str, local: Ipv4Addr, remote: Ipv4Addr) {
    let made = try_tunnel(machine, name, local, remote, &[]);
    expect(made, 0, "a tunnel");
    machine.raise(name);
}

/// Sets tunnel `t` anew.
fn retune(machine: &Machine, local: Ipv4Addr, remote: Ipv4Addr, more: &[(u16, &[u8])]) -> i32 {
    let ends = ends("ipip", local, remote);
    let mut data: Vec<(u16, &[u8])> = ends.iter().map(|(kind, end)| (*kind, &end[..])).collect();
    data.extend(more);
    let info = nest(&[(INFO_KIND, b"ipip"), (INFO_DATA, &nest(&data))]);
    machine.change("t", &[(IFLA_LINKINFO, &info)])
}

fn told(machine: &Machine, name: &str, attribute: u16) -> Vec<u8> {
    machine
        .link(name)
        .attr(16, attribute)
        .expect("an attribute")
}

fn mtu_of(machine: &Machine, name: &str) -> u32 {
    u32::from_ne_bytes(told(machine, name, IFLA_MTU).try_into().unwrap())
}

/// A counter of `struct rtnl_link_stats64`, by its place.
fn count(machine: &Machine, name: &str, at: usize) -> u64 {
    let counters = told(machine, name, IFLA_STATS64);
    u64::from_ne_bytes(counters[8 * at..][..8].try_into().unwrap())
}

const RX_PACKETS: usize = 0;
const TX_PACKETS: usize = 1;
const RX_ERRORS: usize = 4;
const TX_ERRORS: usize = 5;

/// The setting `kind` of a tunnel.
fn set(machine: &Machine, name: &str, kind: u16) -> Vec<u8> {
    let within = |body, kind| {
        let nested = Message {
            kind: 0,
            flags: 0,
            seq: 0,
            body,
        };
        nested.attr(0, kind).expect("a setting")
    };
    within(within(told(machine, name, IFLA_LINKINFO), INFO_DATA), kind)
}

/// What can be set of a tunnel, and what is told of it.
fn settings() {
    let machine = Machine::new();
    expect(try_tunnel(&machine, "t", LEFT, RIGHT, &[]), 0, "a tunnel");
    let link = machine.link("t");
    let kind = u16::from_ne_bytes([link.body[2], link.body[3]]);
    expect(kind, ARPHRD_TUNNEL, "the type of the hardware");
    let both = IFF_NOARP | IFF_POINTOPOINT;
    expect(machine.flags("t") & both, both, "its flags");
    let its = |attribute| told(&machine, "t", attribute);
    expect(its(IFLA_ADDRESS), LEFT.octets().to_vec(), "this end");
    expect(its(IFLA_BROADCAST), RIGHT.octets().to_vec(), "the other");
    expect(mtu_of(&machine, "t"), 1480, "its MTU");

    let again = try_tunnel(&machine, "u", LEFT, RIGHT, &[]);
    expect(again, -EEXIST, "a tunnel with the same ends");
    let other = try_tunnel(&machine, "u", LEFT, NOBODY, &[]);
    expect(other, 0, "a tunnel to anywhere");
    expect(machine.flags("u") & both, IFF_NOARP, "its flags");
    let udp = try_tunnel(&machine, "v", RIGHT, LEFT, &[(PROTO, &[17])]);
    expect(udp, -EINVAL, "a tunnel for UDP");

    let set = |kind| set(&machine, "t", kind);
    expect(set(REMOTE), RIGHT.octets().to_vec(), "the other end");
    expect((set(TTL), set(TOS)), (vec![0], vec![0]), "as inside");
    expect(set(PMTUDISC), vec![1], "nobody cuts it");
    let more: [(u16, &[u8]); 2] = [(TTL, &[33]), (TOS, &[1])];
    expect(retune(&machine, LEFT, RIGHT, &more), 0, "other settings");
    expect((set(TTL), set(TOS)), (vec![33], vec![1]), "as set");
    let there = Ipv4Addr::new(10, 0, 3, 1);
    expect(try_tunnel(&machine, "v", LEFT, there, &[]), 0, "a tunnel");
    let taken = retune(&machine, LEFT, there, &[]);
    expect(taken, -EEXIST, "the ends of another");
    let open = retune(&machine, LEFT, NOBODY, &[]);
    expect(open, -EINVAL, "one that leads anywhere, as another does");
    expect(machine.remove("u"), 0, "a tunnel that goes");
    let open = retune(&machine, LEFT, NOBODY, &[]);
    expect(open, -EINVAL, "one to somewhere that leads anywhere");
    expect(set(REMOTE), RIGHT.octets().to_vec(), "the other end");
    expect(machine.remove("t"), 0, "a tunnel that goes");
    let anew = try_tunnel(&machine, "t", LEFT, RIGHT, &[]);
    expect(anew, 0, "the ends of one that is gone");
}

/// What comes out, and what the router between the ends sees.
fn way() {
    let path = Path::with_tunnel();
    expect(path.passes(), true, "from end to end");
    let Path { left, right, .. } = &path;
    left.streams(right, &INNER_RIGHT.to_string(), stream(3 << 20));
    right.streams(left, &INNER_LEFT.to_string(), stream(3 << 20));

    let wire = path.watch();
    let socket = left.on(|| UdpSocket::bind((INNER_LEFT, 0)));
    let socket = must(socket, "a socket");
    must(set_int(&socket, IPPROTO_IP, IP_TOS, 0x28), "IP_TOS");
    must(socket.set_ttl(17), "IP_TTL");
    let seen = |what: &str| {
        must(socket.send_to(what.as_bytes(), (INNER_RIGHT, 9)), "send");
        let ours = |bytes: &[u8]| carries(&bytes[20..], what.as_bytes());
        let seen = packet::receive(&wire, WAIT_MS, ours);
        let (bytes, _) = seen.unwrap_or_else(|| fail(format!("{what}: nothing passes")));
        expect(bytes[..1].to_vec(), vec![0x45], "a header");
        expect(checksum(&bytes[..20]), 0, "its checksum");
        expect(bytes[9], IPIP, "its protocol");
        expect(bytes[12..16].to_vec(), LEFT.octets().to_vec(), "its source");
        expect(bytes[16..20].to_vec(), RIGHT.octets().to_vec(), "its end");
        expect(bytes[21], 0x28, "the class inside");
        expect(bytes[28], 17, "the TTL inside");
        let dont_fragment = bytes[6] & 0x40 != 0;
        (bytes[8], bytes[1], dont_fragment)
    };
    expect(seen("as inside"), (17, 0, true), "TTL, class and DF");
    let more: [(u16, &[u8]); 2] = [(TTL, &[33]), (TOS, &[1])];
    expect(retune(left, LEFT, RIGHT, &more), 0, "other settings");
    expect(seen("its own TTL"), (33, 0x28, true), "TTL, class and DF");
    let more: [(u16, &[u8]); 2] = [(PMTUDISC, &[0]), (TOS, &[0x40])];
    expect(retune(left, LEFT, RIGHT, &more), 0, "other settings");
    // The packet inside is not to be cut, so neither is this one.
    expect(seen("its own class"), (17, 0x40, true), "TTL, class and DF");
}

/// Waits until `socket` is told that nobody is where it sends to.
fn is_told(socket: &UdpSocket) {
    eventually("an error", || match socket.send(b"there?") {
        Ok(_) => false,
        // The port was closed as long as there was a way.
        Err(error) if error.kind() == ErrorKind::ConnectionRefused => false,
        Err(error) => {
            expect(error.raw_os_error(), Some(EHOSTUNREACH), "the error");
            true
        }
    });
}

/// A way that takes less in the middle than at its ends, and one that ends.
fn narrow() {
    let path = Path::with_tunnel();
    let Path {
        left,
        router,
        right,
    } = &path;
    expect(path.passes(), true, "from end to end");
    router.mtu("right", 1300);
    right.mtu("up", 1300);
    left.streams(right, &INNER_RIGHT.to_string(), stream(1 << 20));
    right.streams(left, &INNER_LEFT.to_string(), stream(1 << 20));

    // Nobody is there any more: who sends is told.
    let socket = left.on(|| UdpSocket::bind((INNER_LEFT, 0)));
    let socket = must(socket, "a socket");
    must(set_int(&socket, IPPROTO_IP, IP_RECVERR, 1), "IP_RECVERR");
    must(socket.connect((INNER_RIGHT, 9)), "connect");
    expect(router.forget("10.0.2.0/24"), 0, "a route that goes");
    is_told(&socket);
}

/// A tunnel whose outer packets are of another machine than the inner ones.
fn moved() {
    let path = Path::with_tunnel();
    let Path { left, right, .. } = path;
    let inside = Machine::new();
    let there = inside.fd().to_ne_bytes();
    let gone = left.change("t", &[(IFLA_NET_NS_FD, &there)]);
    expect(gone, 0, "a tunnel that moves");
    expect(left.names().contains(&"t".into()), false, "still there");
    inside.address("t", &format!("{INNER_LEFT}/24"));
    inside.raise("t");
    let link = inside.link("t");
    let from = link.attr(16, IFLA_LINK_NETNSID);
    expect(from.is_some(), true, "where its outer packets are");
    let passes = || inside.reaches(&right, &INNER_RIGHT.to_string(), SOON);
    expect(passes(), true, "from another machine");
    inside.streams(&right, &INNER_RIGHT.to_string(), stream(1 << 20));
    right.streams(&inside, &INNER_LEFT.to_string(), stream(1 << 20));
    // It is found there by who wants one with its ends here.
    let again = try_tunnel(&left, "u", LEFT, RIGHT, &[]);
    expect(again, -EEXIST, "a tunnel with the same ends");

    drop(left);
    eventually("the end of its outer side", || {
        !inside.names().contains(&"t".into())
    });
}

/// Tunnels that lead into themselves and into each other.
fn rings() {
    let machine = Machine::new();
    machine.address("lo", "10.1.0.1/32");
    let own = Ipv4Addr::new(10, 1, 0, 1);
    let far = |last| Ipv4Addr::new(10, 7, 0, last);
    for (name, last) in [("t", 1), ("a", 2), ("b", 3)] {
        tunnel(&machine, name, own, far(last));
    }
    let lead = |last: u8, name: &str| {
        let index = machine.index(name).to_ne_bytes();
        let route = machine.try_route(
            RTN_UNICAST,
            &format!("10.7.0.{last}/32"),
            "",
            &[(RTA_OIF, &index)],
        );
        expect(route, 0, "a route");
    };
    lead(1, "t");
    lead(2, "b");
    lead(3, "a");
    let socket = must(machine.on(|| UdpSocket::bind((own, 0))), "a socket");
    for last in 1..4 {
        // Whether the send says so is another matter.
        let _ = socket.send_to(b"round and round", (far(last), 9));
    }
    eventually("a tunnel into itself", || {
        count(&machine, "t", TX_ERRORS) > 0
    });
    let sent = || ["a", "b"].map(|name| count(&machine, name, TX_PACKETS));
    let settled = || {
        let before = sent();
        thread::sleep(Duration::from_millis(100));
        before == sent()
    };
    eventually("an end to going round", settled);
    expect(sent().iter().sum::<u64>() < 100, true, "how often");
    expect(
        machine.reaches(&machine, "10.1.0.1", SOON),
        true,
        "all well",
    );
}

/// What others send into a tunnel.
fn strangers() {
    let path = Path::with_tunnel();
    let Path { left, right, .. } = &path;
    let index = left.index("t");
    let inside = left.on(|| packet::bound(SOCK_DGRAM, ETH_P_IP, index));
    let raw = |class: i32| {
        let raw = right.on(|| socket_of(AF_INET, SOCK_RAW, IPIP.into()));
        let raw = must(raw, "a raw socket");
        must(connect(&raw, SocketAddr::from((LEFT, 0))), "connect");
        must(set_int(&raw, IPPROTO_IP, IP_TOS, class), "IP_TOS");
        raw
    };
    let calm = raw(0);
    let marked = raw(3);
    let inner = |class: u8, data: &[u8]| {
        let mut packet = datagram((INNER_RIGHT, 7), (INNER_LEFT, 7), data);
        packet[1] = class;
        packet[10..12].fill(0);
        let sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet
    };
    let comes = |data: &[u8], wait| {
        let seen = packet::receive(&inside, wait, |bytes| carries(bytes, data));
        seen.map(|(bytes, _)| bytes[1])
    };

    // A router that could not hold more marks a packet. That gets lost
    // unless who sent what is inside can be told.
    must(send(&calm, &inner(0x28, b"calm"), 0), "send");
    expect(comes(b"calm", WAIT_MS), Some(0x28), "one without a mark");
    must(send(&marked, &inner(0x2a, b"marked"), 0), "send");
    expect(comes(b"marked", WAIT_MS), Some(0x2b), "one with a mark");
    let errors = count(left, "t", RX_ERRORS);
    must(send(&marked, &inner(0x28, b"lost"), 0), "send");
    expect(comes(b"lost", QUIET_MS), None, "one that cannot be marked");
    expect(count(left, "t", RX_ERRORS), errors + 1, "the errors");

    // No packets, and pieces of some.
    let bad = inner(0, b"bad");
    let mut longer = bad.clone();
    longer[2..4].copy_from_slice(&1000u16.to_be_bytes());
    let mut v7 = bad.clone();
    v7[0] = 0x75;
    for bad in [&[][..], &[0x45], &bad[..19], &longer, &v7] {
        must(send(&calm, bad, 0), "send");
    }
    must(send(&calm, &inner(0, b"whole"), 0), "send");
    expect(comes(b"whole", WAIT_MS), Some(0), "a packet after those");

    // Many layers. Each takes a turn behind all else that waits, or is lost
    // if too much does.
    let socket = must(left.on(|| UdpSocket::bind((INNER_LEFT, 7))), "a socket");
    must(socket.set_read_timeout(Some(SOON)), "a timeout");
    let packet = stack(&inner(0, b"deep"));
    must(set_int(&calm, SOL_SOCKET, SO_SNDBUF, 1 << 20), "SO_SNDBUF");
    let mut bytes = [0; 16];
    let comes = (0..5).any(|_| {
        must(send(&calm, &packet, 0), "send");
        let length = socket.recv(&mut bytes);
        length.is_ok_and(|length| &bytes[..length] == b"deep")
    });
    expect(comes, true, "what is innermost");
}

/// `packet` in 200 others from the right to the left.
fn stack(packet: &[u8]) -> Vec<u8> {
    let headers = (1..=200).rev().flat_map(|layer| {
        let mut header = vec![0x45, 0];
        header.extend(((20 * layer + packet.len()) as u16).to_be_bytes());
        header.extend([0, 0, 0, 0, 64, IPIP, 0, 0]);
        header.extend(RIGHT.octets());
        header.extend(LEFT.octets());
        let sum = checksum(&header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        header
    });
    headers.chain(packet.iter().copied()).collect()
}

/// A tunnel with as many other ends as there are routes that name one.
fn many() {
    let path = Path::new();
    let Path { left, right, .. } = &path;
    tunnel(left, "t", LEFT, NOBODY);
    left.address("t", &format!("{INNER_LEFT}/32"));
    tunnel(right, "t", RIGHT, LEFT);
    right.address("t", &format!("{INNER_RIGHT}/24"));
    let mut body = rtmsg(AF_INET as u8, 32);
    body[6] = 0;
    body[8..12].copy_from_slice(&RTNH_F_ONLINK.to_ne_bytes());
    let attributes: [(u16, &[u8]); 3] = [
        (RTA_DST, &INNER_RIGHT.octets()),
        (RTA_GATEWAY, &RIGHT.octets()),
        (RTA_OIF, &left.index("t").to_ne_bytes()),
    ];
    let route = left.ask(RTM_NEWROUTE, CREATE, &body, &attributes);
    expect(route, 0, "a route to an end");
    expect(path.passes(), true, "from end to end");
}

/// A tunnel to all who are in a group.
fn group() {
    let [left, right] = [Machine::new(), Machine::new()];
    left.join("up", &right, "up");
    let group = Ipv4Addr::new(239, 1, 2, 3);
    let near = Ipv4Addr::new(10, 0, 1, 2);
    let ends = [(&left, LEFT, INNER_LEFT), (&right, near, INNER_RIGHT)];
    let members = ends.map(|(machine, own, inner)| {
        machine.address("up", &format!("{own}/24"));
        let index = machine.index("up").to_ne_bytes();
        let made = try_tunnel(machine, "t", own, group, &[(LINK, &index)]);
        expect(made, 0, "a tunnel to a group");
        machine.raise("t");
        machine.address("t", &format!("{inner}/24"));
        let member = must(machine.on(|| UdpSocket::bind((NOBODY, 0))), "a socket");
        must(member.join_multicast_v4(&group, &own), "a member");
        member
    });
    let there = left.reaches(&right, &INNER_RIGHT.to_string(), SOON);
    expect(there, true, "to a member of the group");
    let back = right.reaches(&left, &INNER_LEFT.to_string(), SOON);
    expect(back, true, "back to the other");
    drop(members);
}

/// IPv6 over a network that has none.
fn sit() {
    let path = Path::new();
    let Path {
        left,
        router,
        right,
    } = &path;
    let inner = ["fd09::1", "fd09::2"];
    for (machine, local, remote, address) in [
        (left, LEFT, RIGHT, inner[0]),
        (right, RIGHT, LEFT, inner[1]),
    ] {
        let made = try_kind(machine, ("sit", "t"), local, remote, &[]);
        expect(made, 0, "a tunnel");
        machine.raise("t");
        machine.address("t", &format!("{address}/64"));
    }
    let link = left.link("t");
    let kind = u16::from_ne_bytes([link.body[2], link.body[3]]);
    expect(kind, ARPHRD_SIT, "the type of the hardware");
    expect(mtu_of(left, "t"), 1480, "its MTU");
    let own = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xa00, 0x101);
    let addresses = ipv6_addresses(left, "t");
    let has = addresses.iter().any(|(address, _)| *address == own);
    expect(has, true, "an address made of that of the end");
    let short = left.change("t", &[(IFLA_MTU, &1279u32.to_ne_bytes())]);
    expect(short, -EINVAL, "an MTU that is too short for IPv6");

    expect(path.passes_to(inner), true, "from end to end");
    let wire = path.watch();
    let socket = left.on(|| UdpSocket::bind((inner[0], 0)));
    let socket = must(socket, "a socket");
    must(
        set_int(&socket, IPPROTO_IPV6, IPV6_RECVERR, 1),
        "IPV6_RECVERR",
    );
    must(socket.connect((inner[1], 9)), "connect");
    must(socket.send(b"six"), "send");
    let ours = |bytes: &[u8]| bytes.ends_with(b"six");
    let (bytes, _) = packet::receive(&wire, WAIT_MS, ours).expect("a packet");
    expect((bytes[8], bytes[9]), (64, 41), "TTL and protocol");
    expect(bytes[6] & 0x40 != 0, true, "nobody cuts it");
    left.streams(right, inner[1], stream(3 << 20));
    right.streams(left, inner[0], stream(3 << 20));

    // Less than IPv6 needs: what goes in is cut on the way instead.
    router.mtu("right", 1200);
    right.mtu("up", 1200);
    left.streams(right, inner[1], stream(1 << 20));
    right.streams(left, inner[0], stream(1 << 20));

    // Linux tells nobody on the machine: what it says is from the router, so
    // from an address of IPv4, and it takes no such packet of IPv6.
    if is_epitaph() {
        expect(router.forget("10.0.2.0/24"), 0, "a route that goes");
        is_told(&socket);
    }
}

/// Tunnels whose other ends are in the addresses of what they carry.
fn embedded() {
    let path = Path::new();
    let Path { left, right, .. } = &path;
    // Those of RFC 3056 are 2002: and the address of the end.
    let inner = ["2002:a00:101::1", "2002:a00:201::1"];
    for (machine, local, address) in [(left, LEFT, inner[0]), (right, RIGHT, inner[1])] {
        let made = try_kind(machine, ("sit", "t"), local, NOBODY, &[]);
        expect(made, 0, "a tunnel");
        machine.raise("t");
        machine.address("t", &format!("{address}/16"));
    }
    expect(path.passes_to(inner), true, "from end to end");
    let own = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0xa00, 0x101);
    let addresses = ipv6_addresses(left, "t");
    let has = addresses.iter().any(|(address, _)| *address == own);
    expect(has, true, "a compatible address");

    // Somebody says to be another end.
    let raw = right.on(|| socket_of(AF_INET, SOCK_RAW, IPV6.into()));
    let raw = must(raw, "a raw socket");
    must(connect(&raw, SocketAddr::from((LEFT, 0))), "connect");
    let mut packet = vec![0x60, 0, 0, 0, 0, 0, 59, 64];
    let from: Ipv6Addr = "2002:a00:102::1".parse().unwrap();
    packet.extend(from.octets());
    let to: Ipv6Addr = inner[0].parse().unwrap();
    packet.extend(to.octets());
    let errors = count(left, "t", RX_ERRORS);
    must(send(&raw, &packet, 0), "send");
    eventually("an error", || count(left, "t", RX_ERRORS) == errors + 1);

    // Linux has the rest only if it was built with it, and ignores the
    // settings otherwise.
    if !is_epitaph() {
        return;
    }

    // A prefix of a provider, whose customers are all in 10.0.0.0/8.
    let prefix = |text: &str| text.parse::<Ipv6Addr>().unwrap().octets();
    let provider = prefix("2001:db8::");
    let rapid: [(u16, &[u8]); 4] = [
        (RD_PREFIX, &provider),
        (RD_PREFIX_LEN, &32u16.to_ne_bytes()),
        (RD_RELAY_PREFIX, &[10, 0, 0, 0]),
        (RD_RELAY_PREFIX_LEN, &8u16.to_ne_bytes()),
    ];
    let inner = ["2001:db8:1:100::1", "2001:db8:2:100::1"];
    for (machine, local, address) in [(left, LEFT, inner[0]), (right, RIGHT, inner[1])] {
        expect(machine.remove("t"), 0, "a tunnel that goes");
        let made = try_kind(machine, ("sit", "t"), local, NOBODY, &rapid);
        expect(made, 0, "a tunnel");
        machine.raise("t");
        machine.address("t", &format!("{address}/32"));
    }
    expect(set(left, "t", RD_PREFIX), provider.to_vec(), "the prefix");
    let length = set(left, "t", RD_RELAY_PREFIX_LEN);
    expect(length, 8u16.to_ne_bytes().to_vec(), "what is left out");
    expect(path.passes_to(inner), true, "from end to end");
    let spare: [(u16, &[u8]); 2] = [(RD_PREFIX, &provider), (RD_PREFIX_LEN, &[16, 0])];
    let made = try_kind(left, ("sit", "u"), RIGHT, NOBODY, &spare);
    expect(made, -EINVAL, "a prefix that is longer than it says");
}

/// Packets behind a header of GRE with everything that one can have.
fn with_gre() {
    let path = Path::new();
    let Path {
        left,
        router,
        right,
    } = &path;
    let keys = [7u32.to_be_bytes(), 9u32.to_be_bytes()];
    for (machine, local, remote, at) in [(left, LEFT, RIGHT, 0), (right, RIGHT, LEFT, 1)] {
        let more: [(u16, &[u8]); 4] = [
            (gre::IFLAGS, &gre::ALL),
            (gre::OFLAGS, &gre::ALL),
            (gre::IKEY, &keys[at]),
            (gre::OKEY, &keys[1 - at]),
        ];
        let made = try_kind(machine, ("gre", "t"), local, remote, &more);
        expect(made, 0, "a tunnel");
        // One without a key is another one.
        let made = try_kind(machine, ("gre", "plain"), local, remote, &[]);
        expect(made, 0, "a tunnel without a key");
        let again = try_kind(machine, ("gre", "u"), local, remote, &more);
        expect(again, -EEXIST, "a tunnel with the same key");
        machine.raise("t");
        machine.raise("plain");
    }
    let routes: [(u16, &[u8]); 1] = [(gre::IFLAGS, &[0x40, 0])];
    let refused = try_kind(left, ("gre", "u"), RIGHT, LEFT, &routes);
    expect(refused, -EINVAL, "a header with a route in it");
    let link = left.link("t");
    let kind = u16::from_ne_bytes([link.body[2], link.body[3]]);
    expect(kind, 778, "the type of the hardware");
    expect(mtu_of(left, "t"), 1500 - 20 - 16, "its MTU");
    expect(mtu_of(left, "plain"), 1500 - 20 - 4, "that of the other");
    expect(set(left, "t", gre::IKEY), keys[0].to_vec(), "the key");
    expect(set(left, "t", gre::OFLAGS), gre::ALL.to_vec(), "the flags");
    // This is what RFC 5214 makes of 10.0.1.1.
    let own = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0x5efe, 0xa00, 0x101);
    let addresses = ipv6_addresses(left, "t");
    let has = addresses.iter().any(|(address, _)| *address == own);
    expect(has, true, "an address made of that of the end");

    let fours = [INNER_LEFT, INNER_RIGHT].map(|address| address.to_string());
    let fours = [&fours[0][..], &fours[1]];
    let sixes = ["fd09::1", "fd09::2"];
    let plain = ["10.8.0.1", "10.8.0.2"];
    for (at, machine) in [left, right].into_iter().enumerate() {
        machine.address("t", &format!("{}/24", fours[at]));
        machine.address("t", &format!("{}/64", sixes[at]));
        machine.address("plain", &format!("{}/24", plain[at]));
    }
    for inner in [fours, sixes, plain] {
        expect(path.passes_to(inner), true, "from end to end");
        left.streams(right, inner[1], stream(3 << 20));
        right.streams(left, inner[0], stream(3 << 20));
    }

    let wire = path.watch();
    let socket = must(left.on(|| UdpSocket::bind((INNER_LEFT, 0))), "a socket");
    let seen = |what: &str| {
        must(socket.send_to(what.as_bytes(), (INNER_RIGHT, 9)), "send");
        let ours = |bytes: &[u8]| bytes.ends_with(what.as_bytes());
        let seen = packet::receive(&wire, WAIT_MS, ours);
        let (bytes, _) = seen.unwrap_or_else(|| fail(format!("{what}: nothing passes")));
        expect(bytes[9], gre::PROTOCOL, "its protocol");
        bytes[20..].to_vec()
    };
    let first = seen("odd");
    expect(
        first[..4].to_vec(),
        vec![0xb0, 0, 8, 0],
        "what the header has",
    );
    expect(first[8..12].to_vec(), keys[1].to_vec(), "its key");
    expect(first[16], 0x45, "the packet inside");
    let number = |bytes: &[u8]| u32::from_be_bytes(bytes[12..16].try_into().unwrap());
    let second = seen("even");
    expect(number(&second), number(&first) + 1, "the next number");

    // The other end hears nothing of what is broken, late, or for somebody
    // else. So the checksums above were right, which Linux leaves to the card.
    // What it has yet to send itself would be late too.
    right.lower("t");
    let raw = right.on(|| socket_of(AF_INET, SOCK_RAW, gre::PROTOCOL.into()));
    let raw = must(raw, "a raw socket");
    must(connect(&raw, SocketAddr::from((LEFT, 0))), "connect");
    let index = left.index("t");
    let inside = left.on(|| packet::bound(SOCK_DGRAM, ETH_P_IP, index));
    let comes = |sequence: u32, key: [u8; 4], broken: u8, data: &[u8]| {
        let mut packet = vec![0xb0, 0, 8, 0, 0, 0, 0, 0];
        packet.extend(key);
        packet.extend(sequence.to_be_bytes());
        packet.extend(datagram((INNER_RIGHT, 7), (INNER_LEFT, 7), data));
        let sum = checksum(&packet);
        packet[4..6].copy_from_slice(&sum.to_be_bytes());
        packet[5] ^= broken;
        must(send(&raw, &packet, 0), "send");
        let wait = if data == b"good" { WAIT_MS } else { QUIET_MS };
        packet::receive(&inside, wait, |bytes| carries(bytes, data)).is_some()
    };
    let far = 1 << 30;
    expect(comes(far, keys[0], 0, b"good"), true, "a good packet");
    expect(comes(far + 1, keys[0], 1, b"bad"), false, "a broken one");
    expect(comes(far + 1, keys[1], 0, b"key"), false, "another key");
    let errors = count(left, "t", RX_ERRORS);
    expect(comes(far, keys[0], 0, b"late"), false, "a late one");
    expect(count(left, "t", RX_ERRORS), errors + 1, "the errors");
    for bad in [
        &[][..],
        &[0xb0],
        &[0xb0, 0, 8, 0],
        &[0x40, 0, 8, 0, 0, 0, 0, 0],
    ] {
        must(send(&raw, bad, 0), "send");
    }
    expect(comes(far + 1, keys[0], 0, b"good"), true, "one after those");

    // Fewer bytes in front leave more behind them.
    let ends = ends("gre", LEFT, RIGHT);
    let data = ends.each_ref().map(|(kind, end)| (*kind, &end[..]));
    let mut data = data.to_vec();
    data.extend([(gre::IFLAGS, &gre::ALL[..]), (gre::IKEY, &keys[0])]);
    let info = nest(&[(INFO_KIND, b"gre"), (INFO_DATA, &nest(&data))]);
    expect(left.change("t", &[(IFLA_LINKINFO, &info)]), 0, "settings");
    expect(mtu_of(left, "t"), 1476, "the MTU without anything");

    router.mtu("right", 1300);
    right.mtu("up", 1300);
    left.streams(right, plain[1], stream(1 << 20));
    right.streams(left, plain[0], stream(1 << 20));
}

/// Frames behind a header of GRE, over both protocols: a wire between two
/// switches.
fn frames() {
    let path = Path::new();
    path.add_v6();
    let Path {
        left,
        router,
        right,
    } = &path;
    let stations = [Machine::new(), Machine::new()];
    for (at, (machine, station)) in [left, right].into_iter().zip(&stations).enumerate() {
        expect(machine.add("bridge", "br", &[], &[]), 0, "a bridge");
        machine.raise("br");
        station.join("eth0", machine, "port");
        machine.enslave("port", "br");
        station.address("eth0", &format!("10.7.0.{}/24", 3 + at));
        station.address("eth0", &format!("fd07::{}/64", 3 + at));
        machine.address("br", &format!("10.7.0.{}/24", 1 + at));
    }
    let nobody = try_kind(left, ("gretap", "t"), LEFT, NOBODY, &[]);
    expect(nobody, -EINVAL, "one to nobody");
    let of_v4: [IpAddr; 2] = [LEFT.into(), RIGHT.into()];
    let of_v6: [IpAddr; 2] = [LEFT_V6.into(), RIGHT_V6.into()];
    let kinds = [
        ("gretap", of_v4, 1500 - 38),
        ("ip6gretap", of_v6, 1500 - 66),
    ];
    for (kind, [from, to], mtu) in kinds {
        for (machine, local, remote) in [(left, from, to), (right, to, from)] {
            let made = try_kind(machine, (kind, "t"), local, remote, &[]);
            expect(made, 0, kind);
            expect(mtu_of(machine, "t"), mtu, "its MTU");
            let link = machine.link("t");
            let hardware = u16::from_ne_bytes([link.body[2], link.body[3]]);
            expect(hardware, 1, "the type of the hardware");
            expect(told(machine, "t", IFLA_ADDRESS).len(), 6, "its address");
            machine.enslave("t", "br");
            machine.raise("t");
        }
        // The switches take as much as the tunnel does, and so must the
        // stations, whom nobody tells.
        for station in &stations {
            station.mtu("eth0", mtu);
        }
        let [near, far] = &stations;
        for (address, back) in [("10.7.0.4", "10.7.0.3"), ("fd07::4", "fd07::3")] {
            expect(near.reaches(far, address, SOON), true, "a station");
            near.streams(far, address, stream(2 << 20));
            far.streams(near, back, stream(2 << 20));
        }
        expect(left.reaches(far, "10.7.0.4", SOON), true, "from the switch");

        let socket = must(near.on(|| UdpSocket::bind(("10.7.0.3", 0))), "a socket");
        let what = format!("by {kind}");
        let (protocol, header) = match kind {
            "gretap" => (ETH_P_IP, 20),
            _ => (ETH_P_IPV6, 48),
        };
        let index = router.index("left");
        let wire = router.on(|| packet::bound(SOCK_DGRAM, protocol, index));
        must(socket.send_to(what.as_bytes(), ("10.7.0.4", 9)), "send");
        let ours = |bytes: &[u8]| bytes.ends_with(what.as_bytes());
        let (bytes, _) = packet::receive(&wire, WAIT_MS, ours).expect("a frame");
        let inside = vec![0, 0, 0x65, 0x58];
        expect(bytes[header..header + 4].to_vec(), inside, "a frame inside");
        let ethertype = bytes[header + 16..header + 18].to_vec();
        expect(ethertype, vec![8, 0], "what the frame has");
        for machine in [left, right] {
            expect(machine.remove("t"), 0, "a tunnel that goes");
        }

        // The router says that nothing gets to the other end. The switch keeps
        // that to itself.
        let made = try_kind(left, (kind, "t"), from, to, &[(gre::TTL, &[1])]);
        expect(made, 0, kind);
        left.enslave("t", "br");
        left.raise("t");
        let socket = must(near.on(|| UdpSocket::bind(("10.7.0.3", 0))), "a socket");
        must(set_int(&socket, IPPROTO_IP, IP_RECVERR, 1), "IP_RECVERR");
        must(socket.connect(("10.7.0.4", 9)), "connect");
        for _ in 0..4 {
            must(socket.send(what.as_bytes()), "send");
            thread::sleep(Duration::from_millis(50));
        }
        let error = must(socket.take_error(), "SO_ERROR");
        expect(error.map(|error| error.raw_os_error()), None, &what);
        expect(left.remove("t"), 0, "a tunnel that goes");
    }
}

/// Packets behind a header of GRE over IPv6.
fn gre_over_v6() {
    let path = Path::new();
    path.add_v6();
    let Path { left, right, .. } = &path;
    let key = 5u32.to_be_bytes();
    let more: [(u16, &[u8]); 4] = [
        (gre::IFLAGS, &gre::ALL),
        (gre::OFLAGS, &gre::ALL),
        (gre::IKEY, &key),
        (gre::OKEY, &key),
    ];
    let fours = [INNER_LEFT, INNER_RIGHT].map(|address| address.to_string());
    let fours = [&fours[0][..], &fours[1]];
    let sixes = ["fd09::1", "fd09::2"];
    let ends = [(left, LEFT_V6, RIGHT_V6), (right, RIGHT_V6, LEFT_V6)];
    for (at, (machine, local, remote)) in ends.into_iter().enumerate() {
        let made = try_kind(machine, ("ip6gre", "t"), local, remote, &more);
        expect(made, 0, "a tunnel");
        machine.raise("t");
        machine.address("t", &format!("{}/24", fours[at]));
        machine.address("t", &format!("{}/64", sixes[at]));
    }
    let link = left.link("t");
    let kind = u16::from_ne_bytes([link.body[2], link.body[3]]);
    expect(kind, 823, "the type of the hardware");
    expect(mtu_of(left, "t"), 1500 - 40 - 8 - 16, "its MTU");
    for inner in [fours, sixes] {
        expect(path.passes_to(inner), true, "from end to end");
        left.streams(right, inner[1], stream(2 << 20));
        right.streams(left, inner[0], stream(2 << 20));
    }
}

const LEFT_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 1, 0, 0, 0, 0, 0, 1);
const RIGHT_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 2, 0, 0, 0, 0, 0, 1);

/// Both protocols in IPv6.
fn over_v6() {
    let path = Path::new();
    let Path {
        left,
        router,
        right,
    } = &path;
    path.add_v6();
    let make = |machine, name, more: &[(u16, &[u8])]| {
        try_kind(machine, ("ip6tnl", name), LEFT_V6, RIGHT_V6, more)
    };
    expect(make(left, "t", &[]), 0, "a tunnel");
    let again = make(left, "u", &[]);
    expect(again, -EEXIST, "a tunnel with the same ends");
    let udp = try_kind(left, ("ip6tnl", "u"), RIGHT_V6, LEFT_V6, &[(PROTO, &[17])]);
    expect(udp, -EINVAL, "a tunnel for UDP");
    let made = try_kind(right, ("ip6tnl", "t"), RIGHT_V6, LEFT_V6, &[]);
    expect(made, 0, "a tunnel");

    let link = left.link("t");
    let kind = u16::from_ne_bytes([link.body[2], link.body[3]]);
    expect(kind, ARPHRD_TUNNEL6, "the type of the hardware");
    let both = IFF_NOARP | IFF_POINTOPOINT;
    expect(left.flags("t") & both, both, "its flags");
    expect(mtu_of(left, "t"), 1500 - 40 - 8, "its MTU");
    let number = |kind| u32::from_ne_bytes(set(left, "t", kind).try_into().unwrap());
    expect(number(FLAGS), ABLE, "what it can do");
    let end = RIGHT_V6.octets().to_vec();
    expect(set(left, "t", REMOTE), end, "the other end");

    let fours = [INNER_LEFT, INNER_RIGHT].map(|address| address.to_string());
    let fours = [&fours[0][..], &fours[1]];
    let sixes = ["fd09::1", "fd09::2"];
    for (at, machine) in [left, right].into_iter().enumerate() {
        machine.raise("t");
        machine.address("t", &format!("{}/24", fours[at]));
        machine.address("t", &format!("{}/64", sixes[at]));
    }
    let near = |machine| {
        let addresses = ipv6_addresses(machine, "t");
        let near = |(address, _): &(Ipv6Addr, u32)| address.is_unicast_link_local();
        addresses.iter().any(near)
    };
    expect(near(left), true, "an address for the link");
    for inner in [fours, sixes] {
        expect(path.passes_to(inner), true, "from end to end");
        left.streams(right, inner[1], stream(3 << 20));
        right.streams(left, inner[0], stream(3 << 20));
    }

    let index = router.index("left");
    let wire = router.on(|| packet::bound(SOCK_DGRAM, ETH_P_IPV6, index));
    let sockets = [fours, sixes].map(|[from, to]| {
        let socket = must(left.on(|| UdpSocket::bind((from, 0))), "a socket");
        must(socket.connect((to, 9)), "connect");
        socket
    });
    must(set_int(&sockets[0], IPPROTO_IP, IP_TOS, 0x28), "IP_TOS");
    let sent = |socket: &UdpSocket, what: &str| {
        // The error about an earlier one takes the place of a call.
        let sent = (0..3).any(|_| socket.send(what.as_bytes()).is_ok());
        expect(sent, true, "send");
        let ours = |bytes: &[u8]| bytes.ends_with(what.as_bytes());
        let seen = packet::receive(&wire, WAIT_MS, ours);
        let (bytes, _) = seen.unwrap_or_else(|| fail(format!("{what}: nothing passes")));
        bytes
    };
    let limited = |protocol: u8, limit: u8| vec![protocol, 0, 4, 1, limit, 1, 1];
    let bytes = sent(&sockets[0], "four");
    // Linux makes a label of the packet inside.
    expect((bytes[0], bytes[1] & 0xf0), (0x60, 0), "the class");
    expect((bytes[6], bytes[7]), (60, 64), "a header and the hop limit");
    expect(bytes[40..47].to_vec(), limited(IPIP, 0), "a limit");
    expect(bytes[48], 0x45, "the packet inside");
    let bytes = sent(&sockets[1], "six");
    expect(bytes[40..47].to_vec(), limited(IPV6, 0), "a limit");

    let retune = |more: &[(u16, &[u8])]| {
        let ends = ends("ip6tnl", LEFT_V6, RIGHT_V6);
        let mut data: Vec<(u16, &[u8])> =
            ends.iter().map(|(kind, end)| (*kind, &end[..])).collect();
        data.extend(more);
        let info = nest(&[(INFO_KIND, b"ip6tnl"), (INFO_DATA, &nest(&data))]);
        expect(left.change("t", &[(IFLA_LINKINFO, &info)]), 0, "settings");
    };
    retune(&[
        (TTL, &[33]),
        (ENCAP_LIMIT, &[3]),
        (FLOWINFO, &[2, 0x81, 2, 3]),
    ]);
    let bytes = sent(&sockets[0], "as set");
    let first = vec![0x62, 0x81, 2, 3];
    expect(bytes[..4].to_vec(), first, "class and label");
    expect(bytes[7], 33, "the hop limit");
    expect(bytes[40..47].to_vec(), limited(IPIP, 3), "a limit");
    let flags = (IGNORE_LIMIT | INHERIT_CLASS).to_ne_bytes();
    retune(&[(FLAGS, &flags)]);
    let bytes = sent(&sockets[0], "as inside");
    expect((bytes[0], bytes[1] & 0xf0), (0x62, 0x80), "the class");
    expect((bytes[6], bytes[40]), (IPIP, 0x45), "no limit");
    let told = number(FLAGS);
    expect(told, ABLE | IGNORE_LIMIT | INHERIT_CLASS, "its flags");

    // A packet that may not enter another tunnel, and one that may.
    let raw = |limit: u8| {
        let mut packet = vec![0x60, 0, 0, 0, 0, 16, 60, 64];
        for end in sixes {
            packet.extend(end.parse::<Ipv6Addr>().unwrap().octets());
        }
        packet.extend([59, 0, 4, 1, limit, 1, 1, 0]);
        packet.extend(b"a limit.");
        packet
    };
    let place = left.index("t");
    let out = left.on(|| packet::bound(SOCK_DGRAM, ETH_P_IPV6, place));
    let inside = |limit| {
        let packet = raw(limit);
        must(send(&out, &packet, 0), "send");
        packet
    };
    let packet = inside(4);
    let ours = |bytes: &[u8]| bytes.ends_with(&packet);
    let (bytes, _) = packet::receive(&wire, WAIT_MS, ours).expect("a packet");
    expect(bytes[40..47].to_vec(), limited(IPV6, 3), "one less");
    let packet = inside(0);
    let ours = |bytes: &[u8]| bytes.ends_with(&packet);
    let seen = packet::receive(&wire, QUIET_MS, ours);
    expect(seen.is_none(), true, "one that may not enter a tunnel");

    // Less in the middle than at the ends. Linux loses what is inside if a
    // packet of 1280 bytes does not fit with the headers.
    router.mtu("right", 1400);
    right.mtu("up", 1400);
    for inner in [fours, sixes] {
        left.streams(right, inner[1], stream(1 << 20));
        right.streams(left, inner[0], stream(1 << 20));
    }

    let [four, six] = &sockets;
    must(set_int(four, IPPROTO_IP, IP_RECVERR, 1), "IP_RECVERR");
    let hears = set_int(six, IPPROTO_IPV6, IPV6_RECVERR, 1);
    must(hears, "IPV6_RECVERR");
    expect(router.forget("fd00:2::/64"), 0, "a route that goes");
    is_told(four);
    is_told(six);
}

const SIOCGETTUNNEL: u64 = 0x89f0;
const SIOCADDTUNNEL: u64 = 0x89f1;
const SIOCDELTUNNEL: u64 = 0x89f2;
const SIOCCHGTUNNEL: u64 = 0x89f3;

/// A `struct ip_tunnel_parm` with the TTL `ttl`.
fn parm(name: &str, protocol: u8, local: Ipv4Addr, remote: Ipv4Addr, ttl: u8) -> Vec<u8> {
    let mut parm = vec![0; 32];
    parm[..name.len()].copy_from_slice(name.as_bytes());
    parm.extend([0x45, 0, 0, 0, 0, 0, 0, 0, ttl, protocol, 0, 0]);
    parm.extend(local.octets());
    parm.extend(remote.octets());
    parm
}

/// The calls that `ip tunnel` makes.
fn calls() {
    let machine = Machine::new();
    let made = try_tunnel(&machine, "t", LEFT, RIGHT, &[]);
    expect(made, 0, "a tunnel");
    let socket = must(machine.on(|| UdpSocket::bind("0.0.0.0:0")), "a socket");
    let ask = |what: u64, name: &str, parm: &mut Vec<u8>| ask_by(&socket, what, name, parm);
    let mut told = vec![0; 52];
    must(ask(SIOCGETTUNNEL, "t", &mut told), "SIOCGETTUNNEL");
    let mut expected = parm("t", IPIP, LEFT, RIGHT, 0);
    // Nobody cuts what it sends.
    expected[38] = 0x40;
    expect(&told, &expected, "what the tunnel is");

    // One of a kind makes others.
    let there = Ipv4Addr::new(10, 0, 3, 1);
    let mut other = parm("u", IPIP, LEFT, there, 9);
    must(ask(SIOCADDTUNNEL, "t", &mut other), "SIOCADDTUNNEL");
    expect(
        set(&machine, "u", REMOTE),
        there.octets().to_vec(),
        "its end",
    );
    expect(set(&machine, "u", TTL), vec![9], "its TTL");
    let wrong = ask(SIOCADDTUNNEL, "t", &mut parm("v", 17, RIGHT, LEFT, 0));
    expect(wrong, Err(EINVAL), "a tunnel for UDP");
    let mut next = parm("u", IPIP, LEFT, there, 33);
    must(ask(SIOCCHGTUNNEL, "u", &mut next), "SIOCCHGTUNNEL");
    expect(set(&machine, "u", TTL), vec![33], "its TTL");
    must(ask(SIOCDELTUNNEL, "u", &mut next), "SIOCDELTUNNEL");
    expect(machine.names().contains(&"u".into()), false, "still there");

    // Linux without a `tunl0` does not find other tunnels of that kind.
    for (name, remote) in [("six", RIGHT), ("seven", there)] {
        let made = try_kind(&machine, ("sit", name), LEFT, remote, &[]);
        expect(made, 0, "a tunnel");
    }
    let mut taken = parm("seven", IPV6, LEFT, RIGHT, 0);
    let taken = ask(SIOCCHGTUNNEL, "seven", &mut taken);
    expect(taken, Err(EEXIST), "the ends of another");
}

/// Call `what` for the interface `name` of the machine of `socket`.
fn ask_by(socket: &UdpSocket, what: u64, name: &str, parm: &mut [u8]) -> Result<(), i32> {
    let mut request = [0u8; 40];
    request[..name.len()].copy_from_slice(name.as_bytes());
    request[16..24].copy_from_slice(&(parm.as_mut_ptr() as u64).to_ne_bytes());
    let arguments = [socket.as_raw_fd() as u64, what, request.as_ptr() as u64];
    call(Sys::ioctl, arguments).map(|_| ())
}

/// Somebody who may change only the machine that has the outer packets of a
/// tunnel makes no interfaces on the one that the tunnel is on.
fn calls_from_below() {
    let above = Machine::new();
    let socket = must(above.on(|| UdpSocket::bind("0.0.0.0:0")), "a socket");
    let (own, others) = turns();
    let pid = sys::spawn(|| {
        must(unshare(CLONE_NEWUSER | CLONE_NEWNET), "unshare");
        others.pass();
        let there = Ipv4Addr::new(10, 0, 3, 1);
        let made = ask_by(
            &socket,
            SIOCADDTUNNEL,
            "t",
            &mut parm("u", IPIP, LEFT, there, 0),
        );
        expect(made, Ok(()), "a tunnel by way of another");
        let gone = ask_by(
            &socket,
            SIOCDELTUNNEL,
            "t",
            &mut parm("", IPIP, LEFT, RIGHT, 0),
        );
        expect(gone, Ok(()), "that one goes");
        others.pass();
        0
    });
    own.take();
    let below = Machine::of(pid);
    let made = try_tunnel(&below, "t", LEFT, RIGHT, &[]);
    expect(made, 0, "a tunnel");
    let there = above.fd().to_ne_bytes();
    let moved = below.change("t", &[(IFLA_NET_NS_FD, &there)]);
    expect(moved, 0, "a tunnel that moves");
    own.pass();
    expect(above.names(), vec!["lo".to_string()], "what is above");
    expect(below.names().contains(&"u".into()), true, "the one below");
    own.give();
    expect(sys::wait(pid), 0, "the other");
}

/// What a machine has of the family `fou` of generic netlink.
struct Ports {
    socket: OwnedFd,
    family: u16,
}

impl Ports {
    fn of(machine: &Machine) -> Ports {
        const NETLINK_GENERIC: i32 = 16;
        const CONTROLLER: u16 = 16;
        const GET_FAMILY: u8 = 3;
        const FAMILY_ID: u16 = 1;
        const FAMILY_NAME: u16 = 2;
        let socket = machine.on(|| open_of(NETLINK_GENERIC, 0));
        Request::new(CONTROLLER, 0, 1, &[GET_FAMILY, 1, 0, 0])
            .attr(FAMILY_NAME, b"fou\0")
            .send(&socket);
        let family = receive(&socket).pop().expect("the family fou");
        let id = family.attr(4, FAMILY_ID).expect("its number");
        let family = u16::from_ne_bytes([id[0], id[1]]);
        Ports { socket, family }
    }

    /// Asks for `command`, and returns the error.
    fn ask(&self, command: u8, attributes: &[(u16, &[u8])]) -> i32 {
        let request = Request::new(self.family, NLM_F_ACK, 2, &[command, 1, 0, 0]);
        ask(&self.socket, with(request, attributes), self.family, 2)
    }

    /// Opens `port` for packets of `protocol`.
    fn open(&self, port: u16, protocol: u8, more: &[(u16, &[u8])]) -> i32 {
        let port = port.to_be_bytes();
        let protocol = [protocol];
        let mut attributes = vec![
            (fou::PORT, &port[..]),
            (fou::PROTOCOL, &protocol),
            (fou::TYPE, &fou::DIRECT),
        ];
        attributes.extend(more);
        self.ask(fou::ADD, &attributes)
    }

    fn all(&self) -> Vec<Message> {
        let request = Request::new(self.family, NLM_F_DUMP, 3, &[fou::GET, 1, 0, 0]);
        dump(&self.socket, request, self.family, 3)
    }
}

const FOU_PORT: u16 = 5555;

/// The ports, and what is told of them.
fn ports() {
    let machine = Machine::new();
    machine.address("lo", &format!("{LEFT}/32"));
    let ports = Ports::of(&machine);
    let number = FOU_PORT.to_be_bytes();
    expect(ports.all().len(), 0, "the ports");
    expect(ports.open(FOU_PORT, IPIP, &[]), 0, "a port");
    let again = ports.open(FOU_PORT, IPIP, &[]);
    expect(again, -EADDRINUSE, "the same port");
    let bind = |port| machine.on(|| UdpSocket::bind((NOBODY, port)));
    let taken = bind(FOU_PORT).map_err(|error| error.raw_os_error());
    expect(taken.err(), Some(Some(EADDRINUSE)), "a socket on it");
    let of_v6 = ports.open(FOU_PORT, IPIP, &[(fou::AF, &[10])]);
    expect(of_v6, 0, "the port of IPv6");
    let shown = ports.all();
    expect(shown.len(), 2, "the ports");
    let of_kind = |message: &Message, kind| message.attr(4, kind).expect("an attribute");
    for family in [2, 10] {
        let its = |port: &&Message| of_kind(port, fou::AF) == [family];
        let port = shown.iter().find(its).expect("a port of each");
        expect(of_kind(port, fou::PORT), number.to_vec(), "the port");
        expect(of_kind(port, fou::PROTOCOL), vec![IPIP], "what is in it");
        expect(of_kind(port, fou::TYPE), fou::DIRECT.to_vec(), "how");
    }

    // One for a part of what comes.
    let own = LEFT.octets();
    let other = RIGHT.octets();
    let peer: [(u16, &[u8]); 2] = [(fou::PEER_V4, &own), (fou::PEER_PORT, &[0, 9])];
    let local: [(u16, &[u8]); 1] = [(fou::LOCAL_V4, &own)];
    let whole = [&local[..], &peer].concat();
    expect(ports.open(7, IPIP, &whole), 0, "one between two ends");
    let shown = ports.all();
    let one = shown.iter().find(|port| of_kind(port, fou::PORT) == [0, 7]);
    let has = |kind| of_kind(one.expect("the new port"), kind);
    expect(has(fou::LOCAL_V4), own.to_vec(), "its address");
    expect(has(fou::PEER_V4), own.to_vec(), "its peer");
    expect(has(fou::PEER_PORT), vec![0, 9], "the peer's port");
    let stranger = ports.open(8, IPIP, &[(fou::LOCAL_V4, &other)]);
    expect(stranger, -EADDRNOTAVAIL, "an address of another machine");

    let wrong = |more: &[(u16, &[u8])]| ports.open(9, IPIP, more);
    expect(wrong(&peer[..1]), -EINVAL, "a peer without a port");
    let index = [1, 0, 0, 0];
    let device = wrong(&[(fou::INTERFACE, &index)]);
    expect(device, -EINVAL, "an interface without an address");
    expect(wrong(&[(fou::AF, &[1])]), -EAFNOSUPPORT, "another family");
    let nothing = ports.ask(fou::ADD, &[(fou::PORT, &[0, 9]), (fou::TYPE, &fou::DIRECT)]);
    expect(nothing, -EINVAL, "a port for nothing");
    let get = |port: u16| ports.ask(fou::GET, &[(fou::PORT, &port.to_be_bytes())]);
    expect((get(0), get(9)), (-EINVAL, -ESRCH), "ports that are not");
    let close = || ports.ask(fou::DEL, &[(fou::PORT, &number)]);
    expect((close(), close()), (0, -EINVAL), "a port that goes");
    must(bind(FOU_PORT), "a socket on it");
}

/// Tunnels whose packets go in datagrams of UDP.
fn in_udp() {
    let path = Path::new();
    path.add_v6();
    let Path {
        left,
        router,
        right,
    } = &path;
    let open = [left, right].map(Ports::of);
    let port = |protocol: u8| FOU_PORT + u16::from(protocol);
    for ports in &open {
        for protocol in [IPIP, IPV6, gre::PROTOCOL] {
            expect(ports.open(port(protocol), protocol, &[]), 0, "a port");
        }
        let of_v6 = ports.open(port(IPIP), IPIP, &[(fou::AF, &[10])]);
        expect(of_v6, 0, "the port of IPv6");
    }
    let to = |protocol| port(protocol).to_be_bytes();
    let direct = 1u16.to_ne_bytes();
    let of_v4: [IpAddr; 2] = [LEFT.into(), RIGHT.into()];
    let of_v6: [IpAddr; 2] = [LEFT_V6.into(), RIGHT_V6.into()];
    let summed = 1u16.to_ne_bytes();
    let (four, six, behind) = (to(IPIP), to(IPV6), to(gre::PROTOCOL));
    type Settings<'a> = Vec<(u16, &'a [u8])>;
    let kinds: [(&str, _, Settings, u32, [&str; 2]); 4] = [
        (
            "ipip",
            of_v4,
            vec![(ENCAP_TYPE, &direct), (ENCAP_DPORT, &four)],
            1500 - 28,
            ["10.9.0.1", "10.9.0.2"],
        ),
        (
            "sit",
            of_v4,
            vec![
                (ENCAP_TYPE, &direct),
                (ENCAP_DPORT, &six),
                (ENCAP_FLAGS, &summed),
                (ENCAP_SPORT, &six),
            ],
            1500 - 28,
            ["fd09::1", "fd09::2"],
        ),
        (
            "gre",
            of_v4,
            vec![(gre::ENCAP_TYPE, &direct), (gre::ENCAP_DPORT, &behind)],
            1500 - 32,
            ["10.8.0.1", "10.8.0.2"],
        ),
        (
            "ip6tnl",
            of_v6,
            vec![(ENCAP_TYPE, &direct), (ENCAP_DPORT, &four)],
            1500 - 48 - 8,
            ["10.7.0.1", "10.7.0.2"],
        ),
    ];
    for (kind, [from, there], settings, mtu, inner) in &kinds {
        for (at, machine, local, remote) in [(0, left, from, there), (1, right, there, from)] {
            let limit: (u16, &[u8]) = (ENCAP_LIMIT, &[4]);
            let mut settings = settings.clone();
            settings.extend((*kind == "ip6tnl").then_some(limit));
            let made = try_kind(machine, (*kind, *kind), *local, *remote, &settings);
            expect(made, 0, kind);
            expect(mtu_of(machine, kind), *mtu, "its MTU");
            machine.raise(kind);
            let length = if inner[at].contains(':') { 64 } else { 24 };
            machine.address(kind, &format!("{}/{length}", inner[at]));
        }
        expect(path.passes_to(*inner), true, kind);
        left.streams(right, inner[1], stream(3 << 20));
        right.streams(left, inner[0], stream(3 << 20));
    }
    let unknown = try_kind(
        left,
        ("ipip", "u"),
        RIGHT,
        LEFT,
        &[(ENCAP_TYPE, &9u16.to_ne_bytes())],
    );
    expect(unknown, -EINVAL, "another header");

    // What is not said again stays.
    expect(set(left, "sit", ENCAP_FLAGS), summed.to_vec(), "a checksum");
    let ends = ends("ipip", LEFT, RIGHT);
    let data = ends.each_ref().map(|(kind, end)| (*kind, &end[..]));
    let info = nest(&[(INFO_KIND, b"ipip"), (INFO_DATA, &nest(&data))]);
    let changed = left.change("ipip", &[(IFLA_LINKINFO, &info)]);
    expect(changed, 0, "settings");
    expect(set(left, "ipip", ENCAP_DPORT), four.to_vec(), "the port");

    // All packets of a connection come from one port, and have no checksum
    // unless that was asked for.
    let wire = path.watch();
    let seen = |socket: &UdpSocket, to: &str, what: &str| {
        must(socket.send_to(what.as_bytes(), (to, 9)), "send");
        let ours = |bytes: &[u8]| bytes.ends_with(what.as_bytes());
        let seen = packet::receive(&wire, WAIT_MS, ours);
        let (bytes, _) = seen.unwrap_or_else(|| fail(format!("{what}: nothing passes")));
        expect(bytes[9], UDP, "its protocol");
        let length = u16::from_be_bytes([bytes[24], bytes[25]]);
        expect(usize::from(length), bytes.len() - 20, "the length");
        bytes[12..].to_vec()
    };
    let socket = |address: &str| must(left.on(|| UdpSocket::bind((address, 0))), "a socket");
    let four_socket = socket("10.9.0.1");
    let first = seen(&four_socket, "10.9.0.2", "one");
    expect(first[10..12].to_vec(), four.to_vec(), "the port it goes to");
    expect(first[14..16].to_vec(), vec![0, 0], "no checksum");
    expect(first[16], 0x45, "the packet inside");
    let second = seen(&four_socket, "10.9.0.2", "another");
    expect(second[8..10].to_vec(), first[8..10].to_vec(), "its port");
    let summed = seen(&socket("fd09::1"), "fd09::2", "summed");
    expect(
        summed[8..10].to_vec(),
        six.to_vec(),
        "the port that was set",
    );
    // The other end took packets with it, so it is right once the card of the
    // sender is done with it.
    expect(summed[14..16] != [0, 0], true, "a checksum");

    // Nonsense for a port, and packets for no tunnel, whose sender hears.
    let stranger = must(right.on(|| UdpSocket::bind((RIGHT, 0))), "a socket");
    for bad in [&[][..], &[0x45], &[0x45; 30], &[0x60; 50], &[0xb0; 6]] {
        for protocol in [IPIP, IPV6, gre::PROTOCOL] {
            must(stranger.send_to(bad, (LEFT, port(protocol))), "send");
        }
    }
    let lost = must(router.on(|| UdpSocket::bind((NOBODY, 0))), "a socket");
    must(lost.connect((LEFT, port(IPIP))), "connect");
    let whole = datagram((INNER_RIGHT, 7), (INNER_LEFT, 7), b"lost");
    eventually("nobody there", || {
        lost.send(&whole)
            .is_err_and(|error| error.kind() == ErrorKind::ConnectionRefused)
    });

    // Errors about the outer packets are for the tunnel.
    router.mtu("right", 1300);
    right.mtu("up", 1300);
    for (_, _, _, _, inner) in &kinds[..2] {
        left.streams(right, inner[1], stream(1 << 20));
        right.streams(left, inner[0], stream(1 << 20));
    }
}

/// Reads the packet `bytes` as the machine at the end of a wire does, and
/// whatever is inside it: every length and every checksum has to be right.
/// Returns the protocol of the innermost and the bytes it has for programs.
fn verified(bytes: &[u8]) -> Result<(u8, usize), String> {
    let wrong = |what: &str| {
        let front: Vec<_> = bytes.iter().take(100).collect();
        Err(format!("{what} of {} bytes: {front:02x?}", bytes.len()))
    };
    let half = |at: usize| usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
    let (addresses, protocol, at) = match bytes.first().map_or(0, |first| first >> 4) {
        4 if bytes.len() >= 20 => {
            if half(2) != bytes.len() || checksum(&bytes[..20]) != 0 {
                return wrong("a header of IPv4");
            }
            (12..20, bytes[9], 20)
        }
        6 if bytes.len() >= 48 => {
            if 40 + half(4) != bytes.len() {
                return wrong("a header of IPv6");
            }
            match bytes[6] {
                // The encapsulation limit.
                60 => (8..40, bytes[40], 48),
                protocol => (8..40, protocol, 40),
            }
        }
        _ => return wrong("a packet of nothing known"),
    };
    let inside = &bytes[at..];
    let is_summed = || {
        let mut all = bytes[addresses.clone()].to_vec();
        all.extend((inside.len() as u32).to_be_bytes());
        all.extend([0, 0, 0, protocol]);
        all.extend(inside);
        checksum(&all) == 0
    };
    match protocol {
        IPIP | IPV6 => verified(inside),
        gre::PROTOCOL => {
            let has = |flag: u8| if inside[0] & flag != 0 { 4 } else { 0 };
            let at = 4 + has(0x80) + has(0x20) + has(0x10);
            if inside[0] & 0x80 != 0 && checksum(inside) != 0 {
                return wrong("the checksum of GRE");
            }
            match inside[2..4] {
                [0x65, 0x58] => match inside[at + 12..at + 14] {
                    [8, 0] | [0x86, 0xdd] => verified(&inside[at + 14..]),
                    _ => Ok((0, 0)),
                },
                _ => verified(&inside[at..]),
            }
        }
        UDP => {
            if half(at + 4) != inside.len() {
                return wrong("a header of UDP");
            }
            if inside[6..8] != [0, 0] && !is_summed() {
                return wrong("the checksum of UDP");
            }
            match half(at + 2) {
                port if port == usize::from(FOU_PORT) => match inside[8] >> 4 {
                    4 | 6 => verified(&inside[8..]),
                    // One of GRE says nothing of itself; it has a key.
                    _ => verified(&inside[8 + 8..]),
                },
                _ => Ok((UDP, inside.len() - 8)),
            }
        }
        TCP => match is_summed() {
            true => Ok((TCP, inside.len() - usize::from(inside[12] >> 4) * 4)),
            false => wrong("the checksum of TCP"),
        },
        _ => Ok((0, 0)),
    }
}

/// What went over a wire that a program is.
#[derive(Default)]
struct Passed {
    /// The wire is cut. A packet that goes over it has this locked.
    is_cut: Mutex<bool>,
    /// The packets of TCP that have data, the bytes in them, and the
    /// datagrams of UDP.
    segments: AtomicUsize,
    bytes: AtomicUsize,
    datagrams: AtomicUsize,
    longest: AtomicUsize,
    wrong: Mutex<Option<String>>,
}

impl Passed {
    /// Looks at everything that `from` sends, and hands it to `to`.
    fn pass(self: &Arc<Self>, from: &Tunnel, to: &Tunnel) {
        let (passed, from, to) = (self.clone(), from.clone(), to.clone());
        thread::spawn(move || {
            while let Ok(packet) = from.read() {
                let is_cut = passed.is_cut.lock().unwrap();
                if *is_cut {
                    continue;
                }
                passed.see(&packet);
                let _ = to.write(&packet);
            }
        });
    }

    fn cut(&self, is_cut: bool) {
        *self.is_cut.lock().unwrap() = is_cut;
    }

    fn see(&self, packet: &[u8]) {
        self.longest.fetch_max(packet.len(), Ordering::Relaxed);
        match verified(packet) {
            Ok((TCP, bytes @ 1..)) => {
                self.segments.fetch_add(1, Ordering::Relaxed);
                self.bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            Ok((UDP, _)) => {
                self.datagrams.fetch_add(1, Ordering::Relaxed);
            }
            Ok(_) => {}
            Err(what) => {
                self.wrong.lock().unwrap().get_or_insert(what);
            }
        }
    }

    /// The segments, their bytes and the datagrams since it was last asked.
    /// All packets were right and had at most `mtu` bytes.
    fn take(&self, mtu: u32, what: &str) -> [usize; 3] {
        if let Some(wrong) = self.wrong.lock().unwrap().take() {
            fail(format!("{what}: {wrong}"));
        }
        let longest = self.longest.swap(0, Ordering::Relaxed);
        let fits = longest <= mtu as usize;
        expect(fits, true, &format!("{what}: {longest} bytes"));
        let counts = [&self.segments, &self.bytes, &self.datagrams];
        counts.map(|count| count.swap(0, Ordering::Relaxed))
    }
}

/// A tunnel for super-segments.
struct Carrier<'a> {
    kind: &'a str,
    settings: Vec<(u16, &'a [u8])>,
    /// The protocol of what the port takes, if it goes in UDP.
    behind: Option<u8>,
    /// Whether IPv4 and IPv6 go in.
    inside: [bool; 2],
    /// Whether it goes by a router that hides the sender.
    can_hide: bool,
}

const UDP_SEGMENT: i32 = 103;

/// The datagrams of [`send_at_once`].
const DATAGRAMS: u8 = 40;
const EACH: usize = 1000;

/// Sends some datagrams at once from `from` to `to`, which routers may cut if
/// `may_cut`.
fn send_at_once(machine: &Machine, from: &str, to: (&str, u16), may_cut: bool) {
    const IP_MTU_DISCOVER: i32 = 10;
    let sender = must(machine.on(|| UdpSocket::bind((from, 0))), "a socket");
    must(set_int(&sender, 17, UDP_SEGMENT, EACH as i32), "a length");
    if may_cut {
        must(set_int(&sender, 0, IP_MTU_DISCOVER, 0), "no discovery");
    }
    let data: Vec<u8> = (0..DATAGRAMS).flat_map(|at| [at; EACH]).collect();
    must(sender.send_to(&data, to), "datagrams");
}

/// Reads them all from `taker`, in any order: a program that is the wire may
/// go on with the next one on another CPU.
fn take_all(taker: &UdpSocket, what: &str) {
    must(taker.set_read_timeout(Some(SOON)), "a timeout");
    let mut came = Vec::new();
    for at in 0..DATAGRAMS {
        let mut data = [0; 2 * EACH];
        let length = must(taker.recv(&mut data), &format!("{what}: datagram {at}"));
        expect(data[..length] == [data[0]; EACH], true, "what is in it");
        came.push(data[0]);
    }
    came.sort_unstable();
    expect(came.into_iter().eq(0..DATAGRAMS), true, what);
}

/// A super-segment goes as one packet to the router, which sends it by a card
/// that has every packet cut and summed for it: what is on that wire is what
/// it would be if the tunnel had cut first. With `hides` the router gives the
/// outer packets another address on the way, and with `narrow` the wire takes
/// less than the tunnels expect until they hear of it.
fn whole(hides: bool, narrow: bool) {
    let [left, router, right] = [Machine::new(), Machine::new(), Machine::new()];
    left.join("up", &router, "left");
    let card = |machine: &Machine| machine.on(|| Tunnel::new("wire", IFF_TUN | IFF_NO_PI));
    let cards = [card(&router), card(&right)];
    let passed = Arc::new(Passed::default());
    passed.pass(&cards[0], &cards[1]);
    passed.pass(&cards[1], &cards[0]);
    let mtu = if narrow { 1400 } else { 1500 };
    router.mtu("wire", mtu);
    router.raise("wire");
    right.raise("wire");
    left.address("up", &format!("{LEFT}/24"));
    left.address("up", &format!("{LEFT_V6}/64"));
    router.address("left", "10.0.1.2/24");
    router.address("left", "fd00:1::2/64");
    router.address("wire", "10.0.2.2/24");
    router.address("wire", "fd00:2::2/64");
    right.address("wire", &format!("{RIGHT}/24"));
    right.address("wire", &format!("{RIGHT_V6}/64"));
    router.set("ipv4/ip_forward", 1);
    router.set("ipv6/conf/all/forwarding", 1);
    left.route("10.0.2.0/24", "10.0.1.2");
    left.route("fd00:2::/64", "fd00:1::2");
    right.route("10.0.1.0/24", "10.0.2.2");
    right.route("fd00:1::/64", "fd00:2::2");
    if hides {
        Batch::new()
            .table()
            .base("after", ("nat", POSTROUTING, 100), ACCEPT)
            .rule("after", &[out_by("wire"), masquerade()])
            .load(&router);
    }

    let direct = 1u16.to_ne_bytes();
    let summed = 1u16.to_ne_bytes();
    let port = FOU_PORT.to_be_bytes();
    let open = [&left, &right].map(Ports::of);
    let key = 5u32.to_be_bytes();
    let has_key = [0x20, 0];
    type Settings<'a> = Vec<(u16, &'a [u8])>;
    let keyed: Settings = vec![
        (gre::IFLAGS, &has_key),
        (gre::OFLAGS, &has_key),
        (gre::IKEY, &key),
        (gre::OKEY, &key),
    ];
    let in_udp: Settings = vec![
        (ENCAP_TYPE, &direct),
        (ENCAP_SPORT, &port),
        (ENCAP_DPORT, &port),
    ];
    let in_summed = [&in_udp[..], &[(ENCAP_FLAGS, &summed)]].concat();
    let gre_in_udp = [
        &keyed[..],
        &[
            (gre::ENCAP_TYPE, &direct),
            (gre::ENCAP_FLAGS, &summed),
            (gre::ENCAP_DPORT, &port),
        ],
    ]
    .concat();
    let carriers = [
        Carrier {
            kind: "ipip",
            settings: vec![],
            behind: None,
            inside: [true, false],
            can_hide: true,
        },
        Carrier {
            kind: "sit",
            settings: vec![],
            behind: None,
            inside: [false, true],
            can_hide: false,
        },
        Carrier {
            kind: "gre",
            settings: keyed.clone(),
            behind: None,
            inside: [true, true],
            can_hide: false,
        },
        Carrier {
            kind: "gretap",
            settings: keyed,
            behind: None,
            inside: [true, true],
            can_hide: false,
        },
        Carrier {
            kind: "ip6tnl",
            settings: vec![],
            behind: None,
            inside: [true, true],
            can_hide: false,
        },
        Carrier {
            kind: "ip6gre",
            settings: vec![],
            behind: None,
            inside: [true, true],
            can_hide: false,
        },
        Carrier {
            kind: "ipip",
            settings: in_udp,
            behind: Some(IPIP),
            inside: [true, false],
            can_hide: true,
        },
        Carrier {
            kind: "ipip",
            settings: in_summed,
            behind: Some(IPIP),
            inside: [true, false],
            // Linux 6.18 changes the sum of UDP as one that is still to be
            // finished if only the one inside is.
            can_hide: is_epitaph(),
        },
        Carrier {
            kind: "gre",
            settings: gre_in_udp,
            behind: Some(gre::PROTOCOL),
            inside: [true, true],
            can_hide: false,
        },
    ];
    // Nothing passes while only one end of a tunnel is there: the last packets
    // of a connection, or what a tunnel of frames says of its groups as it
    // comes up. An error would come back, and the next to send something would
    // hear of it.
    //
    // Each tunnel has addresses of its own inside, so that a connection cannot
    // send its lost last packets again through the next tunnel. With the same
    // ports in UDP the first of them would open the way through the router from
    // the wrong side: the router takes it for itself, has to hide the left
    // behind another port, and gets every answer to the left.
    passed.cut(true);
    for (number, carrier) in carriers.iter().enumerate() {
        let Carrier {
            kind,
            settings,
            behind,
            inside,
            can_hide,
        } = carrier;
        if hides && !can_hide {
            continue;
        }
        let what = format!("{kind} behind {behind:?}");
        let ends: [IpAddr; 2] = match (kind.starts_with("ip6"), hides) {
            (true, _) => [LEFT_V6.into(), RIGHT_V6.into()],
            (false, false) => [LEFT.into(), RIGHT.into()],
            (false, true) => [Ipv4Addr::new(10, 0, 2, 2).into(), RIGHT.into()],
        };
        if let Some(protocol) = behind {
            for ports in &open {
                expect(ports.open(FOU_PORT, *protocol, &[]), 0, "a port");
            }
        }
        let v4 = [1, 2].map(|at| format!("10.9.{number}.{at}"));
        let v6 = [1, 2].map(|at| format!("fd09:{number}::{at}"));
        for (at, machine, local) in [(0, &left, LEFT), (1, &right, RIGHT)] {
            let local = if ends[0].is_ipv6() {
                ends[at]
            } else {
                local.into()
            };
            let made = try_kind(machine, (kind, "t"), local, ends[1 - at], settings);
            expect(made, 0, &what);
            machine.raise("t");
            if inside[0] {
                machine.address("t", &format!("{}/24", v4[at]));
            }
            if inside[1] {
                machine.address("t", &format!("{}/64", v6[at]));
            }
        }
        passed.cut(false);
        for ends in [&v4, &v6] {
            let [own, address] = ends.each_ref().map(String::as_str);
            if !inside[usize::from(own.contains(':'))] {
                continue;
            }
            let what = format!("{what}, {address}");
            // The first to pass opens the way back through the router.
            let reached = left.reaches(&right, address, SOON);
            passed.take(mtu, &what);
            expect(reached, true, &what);
            let before = count(&router, "left", RX_PACKETS);
            // A super-segment has 64 KiB at most.
            let length = stream(512 << 10);
            left.streams(&right, address, length);
            let came = (count(&router, "left", RX_PACKETS) - before) as usize;
            let [segments, bytes, _] = passed.take(mtu, &what);
            let what = format!("{what}: {came} packets, {segments} segments, {bytes} bytes");
            expect(bytes >= length, true, &what);
            // The headers of IPv6 in GRE in IPv6 with an encapsulation limit
            // leave no room in front of a packet.
            let long = *kind == "ip6gre" && own.contains(':') && is_epitaph();
            expect(came < segments || narrow || long, true, &what);

            let taker = must(right.on(|| UdpSocket::bind((address, 0))), "a socket");
            let port = must(taker.local_addr(), "an address").port();
            send_at_once(&left, own, (address, port), false);
            take_all(&taker, &what);
            let [_, _, datagrams] = passed.take(mtu, &what);
            expect(datagrams, usize::from(DATAGRAMS), &what);
        }

        passed.cut(true);
        for (machine, ports) in [&left, &right].into_iter().zip(&open) {
            expect(machine.remove("t"), 0, "a tunnel that goes");
            if behind.is_some() {
                let closed = ports.ask(fou::DEL, &[(fou::PORT, &port)]);
                expect(closed, 0, "a port that goes");
            }
        }
    }
}

fn whole_on_the_way() {
    whole(false, false);
}

fn whole_to_a_narrow_wire() {
    whole(false, true);
}

fn whole_behind_another_address() {
    whole(true, false);
}

/// Where a header is another for each piece, or a tunnel is in another, there
/// is one packet for each from the start.
fn cut_first() {
    let path = Path::new();
    let Path {
        left,
        router,
        right,
    } = &path;
    let watch = path.watch();
    let ends = [(left, LEFT, RIGHT, 1), (right, RIGHT, LEFT, 2)];
    for (machine, local, remote, at) in ends {
        let settings: [(u16, &[u8]); 2] = [(gre::IFLAGS, &[0x90, 0]), (gre::OFLAGS, &[0x90, 0])];
        let made = try_kind(machine, ("gre", "numbered"), local, remote, &settings);
        expect(made, 0, "a tunnel");
        machine.raise("numbered");
        machine.address("numbered", &format!("10.8.0.{at}/24"));
        let [own, other] = [at, 3 - at].map(|at| Ipv4Addr::new(10, 8, 0, at));
        tunnel(machine, "within", own, other);
        machine.address("within", &format!("10.7.0.{at}/24"));
        let made = try_tunnel(machine, "cut", local, remote, &[(PMTUDISC, &[0])]);
        expect(made, 0, "a tunnel whose packets routers may cut");
        machine.raise("cut");
        machine.address("cut", &format!("10.6.0.{at}/24"));
    }
    for address in ["10.8.0.2", "10.7.0.2", "10.6.0.2"] {
        left.streams(right, address, stream(1 << 20));
    }
    let taker = must(right.on(|| UdpSocket::bind(("10.6.0.2", 0))), "a socket");
    let to = ("10.6.0.2", must(taker.local_addr(), "an address").port());
    while packet::receive(&watch, 0, |_| true).is_some() {}
    send_at_once(left, "10.6.0.1", to, true);
    take_all(&taker, "datagrams that may be cut");
    if is_epitaph() {
        // Linux sends them in one packet, with ids that count up.
        let mut ids = Vec::new();
        while let Some((bytes, _)) = packet::receive(&watch, QUIET_MS, |_| true) {
            if bytes[9] == IPIP && bytes[20 + 9] == UDP {
                expect(bytes.len(), 20 + 28 + EACH, "a packet for each");
                ids.push([bytes[4], bytes[5]]);
            }
        }
        ids.sort_unstable();
        ids.dedup();
        expect(ids.len(), usize::from(DATAGRAMS), "ids of their own");
    }
    // Through a link that takes less than one of them, in fragments.
    router.mtu("right", 900);
    right.mtu("up", 900);
    send_at_once(left, "10.6.0.1", to, true);
    take_all(&taker, "datagrams in fragments");
}

/// Programs that take the packets of a tunnel for one see none that never was
/// on a wire. Linux hands them over whole.
fn for_programs() {
    if !is_epitaph() {
        return;
    }
    let path = Path::new();
    let Path { left, right, .. } = &path;
    let direct = 1u16.to_ne_bytes();
    let port = FOU_PORT.to_be_bytes();
    let in_udp: [(u16, &[u8]); 3] = [
        (ENCAP_TYPE, &direct),
        (ENCAP_FLAGS, &direct),
        (ENCAP_DPORT, &port),
    ];
    for (name, at, settings) in [("plain", 8, &[][..]), ("udp", 9, &in_udp)] {
        // The other end is another for each, as both have the same sort.
        let remote = if at == 8 {
            RIGHT
        } else {
            Ipv4Addr::new(10, 0, 2, 9)
        };
        expect(try_tunnel(left, name, LEFT, remote, settings), 0, name);
        left.raise(name);
        left.address(name, &format!("10.{at}.0.1/24"));
    }
    right.address("up", "10.0.2.9/24");
    let raw = right.on(|| socket_of(AF_INET, SOCK_RAW, i32::from(IPIP)));
    let raw = must(raw, "a raw socket");
    let plain = right.on(|| UdpSocket::bind((NOBODY, FOU_PORT)));
    let plain = must(plain, "a socket");
    must(plain.set_read_timeout(Some(SOON)), "a timeout");

    send_at_once(left, "10.8.0.1", ("10.8.0.2", 9), false);
    for at in 0..DATAGRAMS {
        let ready = must(poll_one(&raw, POLLIN, WAIT_MS), "poll");
        expect(ready, POLLIN, "a packet");
        let mut bytes = [0; 2000];
        let length = must(recv(&raw, &mut bytes, 0), "a packet");
        expect(
            verified(&bytes[..length]),
            Ok((UDP, EACH)),
            "a packet of a wire",
        );
        expect(bytes[length - 1], at, "what is in it");
    }
    send_at_once(left, "10.9.0.1", ("10.9.0.2", 9), false);
    for at in 0..DATAGRAMS {
        let mut bytes = [0; 2000];
        let length = must(plain.recv(&mut bytes), "a datagram");
        expect(
            verified(&bytes[..length]),
            Ok((UDP, EACH)),
            "what is inside",
        );
        expect(bytes[length - 1], at, "what is in that");
    }
}

fn main() {
    at_once(&[
        ("settings", settings),
        ("way", way),
        ("narrow", narrow),
        ("moved", moved),
        ("rings", rings),
        ("strangers", strangers),
        ("many", many),
        ("group", group),
        ("sit", sit),
        ("embedded", embedded),
        ("over_v6", over_v6),
        ("with_gre", with_gre),
        ("frames", frames),
        ("gre_over_v6", gre_over_v6),
        ("calls", calls),
        ("calls_from_below", calls_from_below),
        ("ports", ports),
        ("in_udp", in_udp),
        ("whole_on_the_way", whole_on_the_way),
        ("whole_to_a_narrow_wire", whole_to_a_narrow_wire),
        ("whole_behind_another_address", whole_behind_another_address),
        ("cut_first", cut_first),
        ("for_programs", for_programs),
    ]);
}
