//! What a machine sends to an address of its own runs over `lo`, but comes to
//! the interface that has the address: a socket bound to that one gets it, and
//! one bound to another does not.

use std::net::{IpAddr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;

use cases::identity::expect;
use cases::net::*;
use cases::networks::*;
use cases::packet::{attach, SockFilter};

const IP_PKTINFO: i32 = 8;
const IP_PKTOPTIONS: i32 = 9;
const IPV6_RECVPKTINFO: i32 = 49;
const IPV6_PKTINFO: i32 = 50;
const IPV6_2292PKTOPTIONS: i32 = 6;
const IPPROTO_ICMP: i32 = 1;
const IPPROTO_ICMPV6: i32 = 58;
const SO_BINDTODEVICE: i32 = 25;

const EAGAIN: i32 = 11;
const ECONNREFUSED: i32 = 111;

const PORT: u16 = 7000;

fn bind_to(socket: &impl AsRawFd, device: &str) {
    let mut name = [0u8; 16];
    name[..device.len()].copy_from_slice(device.as_bytes());
    let what = format!("a socket bound to {device}");
    must(set_opt(socket, SOL_SOCKET, SO_BINDTODEVICE, &name), &what);
}

/// A socket on `PORT` of any address, bound to `device`, that waits for
/// `wait` milliseconds.
fn receiver(any: &str, device: &str, wait: u64) -> UdpSocket {
    let any: IpAddr = any.parse().unwrap();
    let socket = must(UdpSocket::bind((any, PORT)), "a socket");
    let limit = Some(Duration::from_millis(wait));
    must(socket.set_read_timeout(limit), "a timeout");
    bind_to(&socket, device);
    socket
}

/// The interface that a message with `IP_PKTINFO` or `IPV6_PKTINFO` names.
fn index_in(controls: &[((i32, i32), Vec<u8>)]) -> i32 {
    let (kind, data) = controls.first().expect("the interface");
    let at = if kind.0 == IPPROTO_IP { 0 } else { 16 };
    i32::from_ne_bytes(data[at..at + 4].try_into().unwrap())
}

fn streams(machine: &Machine, any: &str, to: SocketAddr) {
    let any: IpAddr = any.parse().unwrap();
    for (device, refused) in [
        ("up", None),
        ("side", Some(ECONNREFUSED)),
        ("lo", Some(ECONNREFUSED)),
    ] {
        let what = format!("a connection to {to}, listener bound to {device}");
        let listener = must(TcpListener::bind((any, PORT)), "a listener");
        bind_to(&listener, device);
        let near = TcpStream::connect_timeout(&to, Duration::from_secs(5));
        let failed = near.as_ref().err().and_then(std::io::Error::raw_os_error);
        expect(failed, refused, &what);
        if refused.is_some() {
            continue;
        }
        let (far, _) = must(listener.accept(), &what);
        let (level, option, asked) = match to {
            SocketAddr::V4(_) => (IPPROTO_IP, IP_PKTINFO, IP_PKTOPTIONS),
            SocketAddr::V6(_) => (IPPROTO_IPV6, IPV6_RECVPKTINFO, IPV6_2292PKTOPTIONS),
        };
        must(set_int(&far, level, option, 1), &what);
        let told: [u64; 32] = must(get_opt(&far, level, asked), &what);
        let bytes: Vec<u8> = told.iter().flat_map(|word| word.to_ne_bytes()).collect();
        expect(index_in(&controls(&bytes)), machine.index("up"), &what);
    }
}

fn datagrams(machine: &Machine, any: &str, to: SocketAddr) {
    let (level, option, told) = match to {
        SocketAddr::V4(_) => (IPPROTO_IP, IP_PKTINFO, IP_PKTINFO),
        SocketAddr::V6(_) => (IPPROTO_IPV6, IPV6_RECVPKTINFO, IPV6_PKTINFO),
    };
    let any_port = SocketAddr::new(any.parse().unwrap(), 0);
    for device in ["up", "side", "lo"] {
        let what = format!("a datagram to {to}, socket bound to {device}");
        let there = receiver(any, device, 2000);
        must(set_int(&there, level, option, 1), &what);
        let sender = must(UdpSocket::bind(any_port), "a sender");
        must(sender.connect(to), "a sender");
        must(sender.set_read_timeout(Some(Duration::from_secs(2))), &what);
        must(sender.send(b"hello"), &what);
        if device != "up" {
            // Nobody has the port, and the error finds its way back.
            must_fail(sender.recv(&mut [0; 8]), ECONNREFUSED, &what);
            continue;
        }
        let mut data = [0; 8];
        let got = must(read_message(&there, &mut data, 0), &what);
        expect(&data[..got.length], &b"hello"[..], &what);
        expect(got.told(level, told).is_some(), true, &what);
        expect(index_in(&got.controls), machine.index("up"), &what);

        // A filter still sees the interface that the packet ran over: here it
        // leaves of the datagram a byte for each step of its index.
        let program = [
            // ld the interface; add the header of UDP; ret it.
            SockFilter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: (-0x1000i32 + 8) as u32,
            },
            SockFilter {
                code: 0x04,
                jt: 0,
                jf: 0,
                k: 8,
            },
            SockFilter {
                code: 0x16,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];
        must(attach(&there, &program), "a filter");
        must(sender.send(b"hello"), &what);
        let got = must(read_message(&there, &mut data, 0), &what);
        expect(got.length as i32, machine.index("lo"), "what a filter sees");
    }
}

fn pings(to: SocketAddr) {
    let (domain, protocol, kind, reply) = match to {
        SocketAddr::V4(_) => (AF_INET, IPPROTO_ICMP, 8, 0),
        SocketAddr::V6(_) => (AF_INET6, IPPROTO_ICMPV6, 128, 129),
    };
    let what = format!("a ping of {to} from the interface that has it");
    let open = socket_of(domain, SOCK_DGRAM, protocol);
    let socket = UdpSocket::from(must(open, "a ping socket"));
    must(socket.set_read_timeout(Some(Duration::from_secs(2))), &what);
    bind_to(&socket, "up");
    must(socket.send_to(&[kind, 0, 0, 0, 0, 0, 0, 1, 5], to), &what);
    let mut data = [0; 16];
    let (length, _) = must(socket.recv_from(&mut data), &what);
    expect((length, data[0]), (9, reply), &what);
}

fn raw(to: SocketAddr) {
    const PROTOCOL: i32 = 253;
    let domain = if to.is_ipv4() { AF_INET } else { AF_INET6 };
    let open = |device: Option<&str>| {
        let socket = must(socket_of(domain, SOCK_RAW, PROTOCOL), "a raw socket");
        let socket = UdpSocket::from(socket);
        let limit = Some(Duration::from_secs(2));
        must(socket.set_read_timeout(limit), "a timeout");
        if let Some(device) = device {
            bind_to(&socket, device);
        }
        socket
    };
    let (up, side) = (open(Some("up")), open(Some("side")));
    let to = match to {
        SocketAddr::V6(to) => SocketAddrV6::new(*to.ip(), 0, 0, to.scope_id()).into(),
        SocketAddr::V4(to) => SocketAddr::new((*to.ip()).into(), 0),
    };
    let what = format!("a raw datagram to {to}");
    must(open(None).send_to(b"hello", to), &what);
    must(up.recv(&mut [0; 64]), &what);
    must(side.set_nonblocking(true), "a socket that does not wait");
    must_fail(side.recv(&mut [0; 64]), EAGAIN, &what);
}

fn main() {
    let machine = Machine::new();
    for (n, name) in [(1, "up"), (2, "side")] {
        expect(machine.add("dummy", name, &[], &[]), 0, "a dummy");
        machine.raise(name);
        machine.address(name, &format!("10.{n}.0.1/24"));
        machine.address(name, &format!("fd0{n}::1/64"));
    }
    eventually("the addresses", || {
        ["up", "side"]
            .iter()
            .all(|name| ipv6_ready(&machine, name, 2))
    });
    machine.set("ipv4/ping_group_range", "0 0");
    let index = machine.index("up");
    let near = ipv6_addresses(&machine, "up").into_iter();
    let near = near
        .map(|(address, _)| address)
        .find(|a| a.is_unicast_link_local());
    let near = SocketAddrV6::new(near.expect("a link-local address"), PORT, 0, index as u32);
    machine.on(|| {
        for (any, to) in [
            (
                "0.0.0.0",
                SocketAddr::new("10.1.0.1".parse().unwrap(), PORT),
            ),
            ("::", SocketAddr::new("fd01::1".parse().unwrap(), PORT)),
            ("::", near.into()),
        ] {
            streams(&machine, any, to);
            datagrams(&machine, any, to);
            pings(to);
            raw(to);
        }
    });
}
