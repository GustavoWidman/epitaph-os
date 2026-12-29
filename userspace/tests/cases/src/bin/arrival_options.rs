//! What sockets tell of how packets came, beyond the options of UDP: the
//! priority and the longest fragment of a datagram, and how the SYN of a
//! connection came. Then two options for what raw and other datagram sockets of
//! IPv6 send: where a checksum goes, and the interface to take.

use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;

use cases::identity::{become_user, expect, isolated, GROUP, USER};
use cases::net::*;
use cases::networks::*;

const IPPROTO_ICMPV6: i32 = 58;
/// A protocol that the kernel has nothing of its own for.
const PROTOCOL: i32 = 253;
const SOL_RAW: i32 = 255;

const IP_TOS: i32 = 1;
const IP_TTL: i32 = 2;
const IP_RECVOPTS: i32 = 6;
const IP_RETOPTS: i32 = 7;
const IP_PKTINFO: i32 = 8;
const IP_PKTOPTIONS: i32 = 9;
const IP_RECVTTL: i32 = 12;
const IP_RECVTOS: i32 = 13;
const IP_RECVFRAGSIZE: i32 = 25;
const IPV6_2292PKTINFO: i32 = 2;
const IPV6_2292PKTOPTIONS: i32 = 6;
const IPV6_2292HOPLIMIT: i32 = 8;
const IPV6_CHECKSUM: i32 = 7;
const IPV6_UNICAST_HOPS: i32 = 16;
const IPV6_RECVPKTINFO: i32 = 49;
const IPV6_PKTINFO: i32 = 50;
const IPV6_RECVHOPLIMIT: i32 = 51;
const IPV6_HOPLIMIT: i32 = 52;
const IPV6_RECVTCLASS: i32 = 66;
const IPV6_TCLASS: i32 = 67;
const IPV6_RECVFRAGSIZE: i32 = 77;

const SO_PRIORITY: i32 = 12;
const SO_BINDTODEVICE: i32 = 25;
const SO_RCVPRIORITY: i32 = 82;

const EPERM: i32 = 1;
const EINVAL: i32 = 22;
const ENOPROTOOPT: i32 = 92;
const ENETUNREACH: i32 = 101;

const PORT: u16 = 7000;

/// Two machines on two links.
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
        net.near.join("side", &net.far, "side");
        net.near.join("up", &net.far, "up");
        for (machine, host) in [(&net.near, 1), (&net.far, 2)] {
            machine.address("up", &format!("fd01::{host}/64"));
            machine.address("up", &format!("10.1.0.{host}/24"));
            machine.address("side", &format!("fd02::{host}/64"));
        }
        net
    }
}

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|error| error.raw_os_error())
}

fn give(socket: &impl AsRawFd, level: i32, option: i32, value: i32) {
    let what = format!("option {option} of level {level}");
    must(set_int(socket, level, option, value), &what);
    expect(must(get_int(socket, level, option), &what), value, &what);
}

fn bound(machine: &Machine, address: IpAddr) -> UdpSocket {
    let socket = must(machine.on(|| UdpSocket::bind((address, PORT))), "a socket");
    let limit = Some(Duration::from_secs(5));
    must(socket.set_read_timeout(limit), "a timeout");
    socket
}

/// The longest fragment is told with its header, and nothing of a datagram that
/// came whole.
fn fragments(net: &Network) {
    for (near, far, level, option, longest) in [
        ("10.1.0.1", "10.1.0.2", IPPROTO_IP, IP_RECVFRAGSIZE, 1500),
        ("fd01::1", "fd01::2", IPPROTO_IPV6, IPV6_RECVFRAGSIZE, 1496),
    ] {
        let (near, far) = (address(near), address(far));
        let (sender, receiver) = (bound(&net.near, near), bound(&net.far, far));
        let mut data = vec![0; 4000];
        for (asks, length, told) in [
            (0, 4000, None),
            (1, 4000, Some(longest)),
            (1, 1000, None),
            // The last one is no longer than what is left.
            (1, 1500, Some(longest)),
            (0, 4000, None),
        ] {
            let what = format!("{length} bytes to {far}, option set to {asks}");
            give(&receiver, level, option, asks);
            must(sender.send_to(&data[..length], (far, PORT)), &what);
            let got = must(read_message(&receiver, &mut data, 0), &what);
            expect(got.length, length, &what);
            let size = got.told(level, option).map(<[u8]>::to_vec);
            let want = told.map(|told: i32| told.to_ne_bytes().to_vec());
            expect(size, want, &what);
        }
    }
    let stream = must(socket_of(AF_INET, SOCK_STREAM, 0), "a stream");
    let refused = set_int(&stream, IPPROTO_IP, IP_RECVFRAGSIZE, 1);
    expect(error(refused), Some(EINVAL), "fragments of a stream");
    // No options of IPv4 come, but a program may ask.
    let socket = must(UdpSocket::bind("127.0.0.1:0"), "a socket");
    for option in [IP_RECVOPTS, IP_RETOPTS] {
        for value in [1, 0] {
            give(&socket, IPPROTO_IP, option, value);
        }
    }
}

/// What `option` of `level` tells of `stream`.
fn packet(stream: &TcpStream, level: i32, option: i32) -> Vec<((i32, i32), Vec<u8>)> {
    let told: [u64; 32] = must(get_opt(stream, level, option), "how the SYN came");
    let bytes: Vec<u8> = told.iter().flat_map(|word| word.to_ne_bytes()).collect();
    controls(&bytes)
}

/// A connection from the near machine to `to`: its two ends, the accepted one
/// last. Its SYN has 33 hops and `class`.
fn connect(net: &Network, to: SocketAddr, class: i32) -> (TcpStream, TcpStream) {
    let listener = must(net.far.on(|| TcpListener::bind(to)), "a listener");
    let (level, hops, kind, domain) = match to {
        SocketAddr::V4(_) => (IPPROTO_IP, IP_TTL, IP_TOS, AF_INET),
        SocketAddr::V6(_) => (IPPROTO_IPV6, IPV6_UNICAST_HOPS, IPV6_TCLASS, AF_INET6),
    };
    let near = must(
        net.near.on(|| socket_of(domain, SOCK_STREAM, 0)),
        "a stream",
    );
    give(&near, level, hops, 33);
    give(&near, level, kind, class);
    let near = TcpStream::from(near);
    must(cases::net::connect(&near, to), "a connection");
    let (far, _) = must(listener.accept(), "the connection");
    (near, far)
}

/// Accepted connections remember the interface, the hop limit and the class of
/// their SYN.
fn streams(net: &Network) {
    let index = net.far.index("up");
    let int = |value: i32| value.to_ne_bytes().to_vec();

    let to = SocketAddr::new(address("10.1.0.2"), PORT);
    let (_near, far) = connect(net, to, 0x20);
    expect(packet(&far, IPPROTO_IP, IP_PKTOPTIONS), vec![], "nothing");
    for option in [IP_PKTINFO, IP_RECVTTL, IP_RECVTOS] {
        give(&far, IPPROTO_IP, option, 1);
    }
    let info = [&int(index)[..], &[10, 1, 0, 2], &[10, 1, 0, 2]].concat();
    let want = vec![
        ((IPPROTO_IP, IP_PKTINFO), info),
        ((IPPROTO_IP, IP_TTL), int(33)),
        ((IPPROTO_IP, IP_TOS), int(0x20)),
    ];
    expect(packet(&far, IPPROTO_IP, IP_PKTOPTIONS), want, "over IPv4");

    let to = SocketAddr::new(address("fd01::2"), PORT);
    let (_near, far) = connect(net, to, 0x20);
    let told = || packet(&far, IPPROTO_IPV6, IPV6_2292PKTOPTIONS);
    expect(told(), vec![], "nothing");
    for option in [IPV6_RECVPKTINFO, IPV6_RECVHOPLIMIT, IPV6_RECVTCLASS] {
        give(&far, IPPROTO_IPV6, option, 1);
    }
    let IpAddr::V6(peer) = address("fd01::1") else {
        unreachable!()
    };
    let info = [&peer.octets()[..], &int(index)].concat();
    let mut want = vec![
        ((IPPROTO_IPV6, IPV6_PKTINFO), info.clone()),
        ((IPPROTO_IPV6, IPV6_HOPLIMIT), int(33)),
        ((IPPROTO_IPV6, IPV6_TCLASS), int(0x20)),
    ];
    expect(told(), want.clone(), "over IPv6");
    for option in [IPV6_2292PKTINFO, IPV6_2292HOPLIMIT] {
        give(&far, IPPROTO_IPV6, option, 1);
    }
    want.push(((IPPROTO_IPV6, IPV6_2292PKTINFO), info));
    want.push(((IPPROTO_IPV6, IPV6_2292HOPLIMIT), int(33)));
    expect(told(), want, "with the older names");

    for (domain, level, option) in [
        (AF_INET, IPPROTO_IP, IP_PKTOPTIONS),
        (AF_INET6, IPPROTO_IPV6, IPV6_2292PKTOPTIONS),
    ] {
        let socket = must(socket_of(domain, SOCK_DGRAM, 0), "a socket");
        let refused = get_opt::<[u64; 32]>(&socket, level, option);
        expect(error(refused), Some(ENOPROTOOPT), "of a datagram socket");
    }
}

/// The sum of what goes from `src` to `dst`, whose own checksum makes it zero.
fn sum(src: IpAddr, dst: IpAddr, data: &[u8]) -> u16 {
    let mut bytes = Vec::new();
    for address in [src, dst] {
        let IpAddr::V6(address) = address else {
            unreachable!()
        };
        bytes.extend(address.octets());
    }
    bytes.extend((data.len() as u32).to_be_bytes());
    bytes.extend((PROTOCOL as u32).to_be_bytes());
    bytes.extend(data);
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !sum as u16
}

/// A raw socket of IPv6 has the kernel fill in a checksum, and drop what has a
/// wrong one.
fn checksums(net: &Network) {
    let raw = |machine: &Machine, protocol: i32| {
        let open = || socket_of(AF_INET6, SOCK_RAW, protocol);
        let socket = UdpSocket::from(must(machine.on(open), "a raw socket"));
        let limit = Some(Duration::from_secs(5));
        must(socket.set_read_timeout(limit), "a timeout");
        socket
    };
    let (near, far) = (raw(&net.near, PROTOCOL), raw(&net.far, PROTOCOL));
    for level in [IPPROTO_IPV6, SOL_RAW] {
        let what = format!("at level {level}");
        let get = || must(get_int(&near, level, IPV6_CHECKSUM), &what);
        expect(get(), -1, &what);
        for (value, refused, then) in [
            (3, Some(EINVAL), -1),
            (4, None, 4),
            (1, Some(EINVAL), 4),
            (-7, None, -1),
        ] {
            let set = set_int(&near, level, IPV6_CHECKSUM, value);
            expect(error(set), refused, &format!("{value} {what}"));
            expect(get(), then, &format!("{value} {what}"));
        }
        // That of ICMPv6 has its place.
        let icmp = raw(&net.near, IPPROTO_ICMPV6);
        let place = must(get_int(&icmp, level, IPV6_CHECKSUM), &what);
        expect(place, 2, "the checksum of ICMPv6");
        let refused = (level == IPPROTO_IPV6).then_some(EINVAL);
        let set = set_int(&icmp, level, IPV6_CHECKSUM, 2);
        expect(error(set), refused, "to move that of ICMPv6");
    }

    let (from, to) = (address("fd01::1"), address("fd01::2"));
    let send = |data: &[u8]| error(near.send_to(data, (to, 0)));
    let get = || {
        let mut data = [0; 64];
        let length = must(far.recv(&mut data), "a datagram");
        data[..length].to_vec()
    };
    // As it is, and then with the sum in place of what was there.
    let data = [1, 2, 3, 4, 5, 6, 7];
    expect(send(&data), None, "without a sum");
    expect(get(), data.to_vec(), "without a sum");
    give(&near, IPPROTO_IPV6, IPV6_CHECKSUM, 4);
    expect(send(&data[..5]), Some(EINVAL), "no room for a sum");
    expect(send(&data), None, "with a sum");
    let got = get();
    expect(&got[..4], &data[..4], "what is before the sum");
    expect(got[6], 7, "what is after the sum");
    expect(sum(from, to, &got), 0, "the sum");

    // The one who receives says only that there is one.
    give(&far, IPPROTO_IPV6, IPV6_CHECKSUM, 0);
    must(set_int(&near, IPPROTO_IPV6, IPV6_CHECKSUM, -1), "no sum");
    expect(send(&data), None, "a wrong sum");
    expect(send(&got), None, "a right sum");
    expect(get(), got, "only the right one comes");
}

/// The interface and the hop limit of a datagram have older names too, for
/// what comes and for what goes.
fn older_names(net: &Network) {
    let far = address("fd01::2");
    let (sender, receiver) = (bound(&net.near, address("::")), bound(&net.far, far));
    for option in [IPV6_2292PKTINFO, IPV6_2292HOPLIMIT] {
        give(&receiver, IPPROTO_IPV6, option, 1);
    }
    let own = address("fd02::1");
    let octets = |address: IpAddr| match address {
        IpAddr::V6(address) => address.octets(),
        IpAddr::V4(_) => unreachable!(),
    };
    let choice = [&octets(own)[..], &[0; 4]].concat();
    for (kind, asked, from, hops) in [
        (IPV6_2292HOPLIMIT, &9i32.to_ne_bytes()[..], "fd01::1", 9),
        (IPV6_2292PKTINFO, &choice[..], "fd02::1", 64),
    ] {
        let to = SocketAddr::new(far, PORT);
        let sent = send_with(&sender, to, (IPPROTO_IPV6, kind), asked, b"hello");
        must(sent, "a datagram");
        let got = must(read_message(&receiver, &mut [0; 8], 0), "a datagram");
        let source = SocketAddr::new(address(from), PORT);
        expect(got.from, Some(source), "who sent it");
        let info = [&octets(far)[..], &net.far.index("up").to_ne_bytes()].concat();
        let want = vec![
            ((IPPROTO_IPV6, IPV6_2292PKTINFO), info),
            (
                (IPPROTO_IPV6, IPV6_2292HOPLIMIT),
                i32::to_ne_bytes(hops).to_vec(),
            ),
        ];
        expect(got.controls, want, "what comes with it");
    }
}

/// `IPV6_PKTINFO` as an option chooses the interface for what follows.
fn interfaces(net: &Network) {
    let (up, side) = (net.near.index("up"), net.near.index("side"));
    let _far = bound(&net.far, address("fd01::2"));
    let any = || UdpSocket::bind("[::]:0");
    let socket = must(net.near.on(any), "a socket");
    let choose = |index: i32| {
        let mut info = [0u8; 20];
        info[16..].copy_from_slice(&index.to_ne_bytes());
        error(set_opt(&socket, IPPROTO_IPV6, IPV6_PKTINFO, &info))
    };
    let send = || error(socket.send_to(b"hello", (address("fd01::2"), PORT)));
    for (index, refused) in [(up, None), (side, Some(ENETUNREACH)), (0, None)] {
        expect(choose(index), None, "an interface");
        expect(send(), refused, &format!("by interface {index}"));
    }
    let short = set_opt(&socket, IPPROTO_IPV6, IPV6_PKTINFO, &[0u8; 19]);
    expect(error(short), Some(EINVAL), "19 bytes");
    let device = set_opt(&socket, SOL_SOCKET, SO_BINDTODEVICE, b"up\0");
    must(device, "SO_BINDTODEVICE");
    for (index, refused) in [(up, None), (side, Some(EINVAL)), (0, Some(EINVAL))] {
        expect(choose(index), refused, "a socket bound to an interface");
    }
}

/// The priority of a datagram is the one of its socket, or the one that it asks
/// for itself.
fn priorities(net: &Network) {
    let here = IpAddr::from([127, 0, 0, 1]);
    let receiver = bound(&net.near, here);
    give(&receiver, SOL_SOCKET, SO_RCVPRIORITY, 1);
    let sender = must(net.near.on(|| UdpSocket::bind((here, 0))), "a socket");
    give(&sender, SOL_SOCKET, SO_PRIORITY, 2);
    let to = SocketAddr::from((here, PORT));
    let which = (SOL_SOCKET, SO_PRIORITY);
    let ask = |asked: &[u8]| error(send_with(&sender, to, which, asked, b"hello"));
    let next = || told(&receiver, &mut [0; 8], SOL_SOCKET, SO_PRIORITY).1;
    must(sender.send_to(b"hello", to), "a datagram");
    expect(next(), 2i32.to_ne_bytes().to_vec(), "the socket's");
    expect(ask(&5i32.to_ne_bytes()), None, "a priority");
    expect(next(), 5i32.to_ne_bytes().to_vec(), "the datagram's");
    expect(ask(&[0; 2]), Some(EINVAL), "half of one");
    expect(ask(&[0; 8]), Some(EINVAL), "two of them");
    // Those above the one of interactive programs are not for everybody.
    isolated(|| {
        become_user(USER, GROUP, &[GROUP]);
        expect(ask(&6i32.to_ne_bytes()), None, "6 by a user");
        for priority in [7i32, -1] {
            let what = format!("{priority} by a user");
            expect(ask(&priority.to_ne_bytes()), Some(EPERM), &what);
        }
    });
    expect(next(), 6i32.to_ne_bytes().to_vec(), "the user's");
}

fn main() {
    let net = Network::new();
    priorities(&net);
    fragments(&net);
    streams(&net);
    checksums(&net);
    older_names(&net);
    interfaces(&net);
}
