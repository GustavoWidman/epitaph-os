//! Which ports the system picks. `connect` takes those with the parity of
//! the lowest port of the range first and `bind` the others, so that many
//! connections leave ports for `bind`. A port picked for `bind` is shared
//! with nobody, whatever the reuse options say. A peer cannot tell from the
//! ports it sees how many connections others got, and the ports of datagram
//! sockets cannot be guessed from each other.

use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;

use cases::identity::{expect, isolated};
use cases::namespaces::*;
use cases::net::{self, must, *};
use cases::netlink::EADDRNOTAVAIL;
use cases::turns::is_epitaph;

const RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
const STEP_WIDTH: &str = "/proc/sys/net/ipv4/ip_local_port_step_width";
const LOW: u16 = 40000;
const HIGH: u16 = 40063;
const HALF: usize = 32;
const IP_LOCAL_PORT_RANGE: i32 = 51;
const SIOCSIFFLAGS: i32 = 0x8914;
const IFF_UP: i32 = 1;

fn localhost(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

/// Runs `test` in a network namespace of its own with the ports from `LOW`
/// to `HIGH`.
fn in_small_range(test: impl FnOnce()) {
    isolated(|| {
        must(unshare(CLONE_NEWNET).map_err(from_code), "unshare");
        let mut lo = IfReq::named("lo");
        lo.set_int(IFF_UP);
        let fd = must(socket(AF_INET, SOCK_DGRAM), "a socket");
        must(ioctl_ifreq(&fd, SIOCSIFFLAGS, &mut lo), "lo up");
        must(fs::write(RANGE, format!("{LOW} {HIGH}")), RANGE);
        test();
    });
}

fn from_code(code: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(code)
}

fn code<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|error| error.raw_os_error())
}

/// A socket bound to a port that the system picked, with `option` set.
fn bound(kind: i32, option: Option<i32>) -> std::io::Result<(OwnedFd, u16)> {
    let fd = must(socket(AF_INET, kind), "a socket");
    if let Some(option) = option {
        must(set_int(&fd, SOL_SOCKET, option, 1), "a reuse option");
    }
    net::bind(&fd, localhost(0))?;
    let port = must(local_addr(&fd), "getsockname").port();
    Ok((fd, port))
}

fn stream() -> (OwnedFd, u16) {
    must(bound(SOCK_STREAM, None), "a bind to port 0")
}

/// A listener outside of the range.
fn server() -> TcpListener {
    must(TcpListener::bind(localhost(30000)), "a listener")
}

/// `HALF` connections to `server` and their ports.
fn connections(server: &TcpListener) -> (Vec<(TcpStream, TcpStream)>, BTreeSet<u16>) {
    let to = must(server.local_addr(), "its address");
    let pairs: Vec<_> = (0..HALF)
        .map(|_| {
            let near = must(TcpStream::connect(to), "connect");
            (near, must(server.accept(), "accept").0)
        })
        .collect();
    let port = |near: &TcpStream| must(near.local_addr(), "getsockname").port();
    let ports = pairs.iter().map(|(near, _)| port(near)).collect();
    (pairs, ports)
}

fn every_other(first: u16) -> BTreeSet<u16> {
    (first..=HIGH).step_by(2).collect()
}

/// Connections and binds each use up their half of the range, and the next
/// of either finds no port.
fn parities(width: &str) {
    in_small_range(|| {
        must(fs::write(STEP_WIDTH, width), STEP_WIDTH);
        let server = server();
        let (_pairs, ports) = connections(&server);
        expect(ports, every_other(LOW), "the ports of connections");
        // Each has half of the range to itself, however often it asks.
        for _ in 0..200 {
            let (_, port) = stream();
            expect(port % 2, 1, "the parity of a bind");
        }
        let held: Vec<_> = (0..HALF).map(|_| stream()).collect();
        let ports: BTreeSet<u16> = held.iter().map(|(_, port)| *port).collect();
        expect(ports, every_other(LOW + 1), "the ports of binds");
        let one_more = bound(SOCK_STREAM, None);
        expect(code(one_more), Some(EADDRINUSE), "a bind without a port");
        let one_more = TcpStream::connect(localhost(30000));
        expect(
            code(one_more),
            Some(EADDRNOTAVAIL),
            "a connect without a port",
        );
    });
}

/// Connections that wait in `TIME_WAIT` hold their ports like open ones.
fn closed_connections() {
    in_small_range(|| {
        let server = server();
        let (pairs, _) = connections(&server);
        for (near, far) in pairs {
            drop(near);
            drop(far);
        }
        let held: Vec<_> = (0..HALF).map(|_| stream()).collect();
        let ports: BTreeSet<u16> = held.iter().map(|(_, port)| *port).collect();
        expect(ports, every_other(LOW + 1), "the ports beside TIME_WAIT");
    });
}

/// Either parity goes on with the other's ports once its own are used up.
fn other_parity() {
    in_small_range(|| {
        let held: Vec<_> = (0..HALF + 1).map(|_| stream()).collect();
        let even = held.iter().filter(|(_, port)| port % 2 == 0).count();
        expect(even, 1, "binds past their half");
        drop(held);
        let server = server();
        let (_pairs, _) = connections(&server);
        let near = must(TcpStream::connect(localhost(30000)), "connect");
        let port = must(near.local_addr(), "getsockname").port();
        expect(port % 2, 1, "the parity of a connect past its half");
    });
}

/// Every socket has a port of its own until there are none, though the
/// reuse options would let all of them share one that they name.
fn unshared(kind: i32, option: Option<i32>) {
    in_small_range(|| {
        let mut held = Vec::new();
        for _ in LOW..=HIGH {
            held.push(must(bound(kind, option), "a bind to port 0"));
        }
        let ports: BTreeSet<u16> = held.iter().map(|(_, port)| *port).collect();
        expect(
            ports,
            (LOW..=HIGH).collect(),
            &format!("the ports of kind {kind} with option {option:?}"),
        );
        let one_more = bound(kind, option);
        expect(code(one_more), Some(EADDRINUSE), "a bind without a port");
        // `SO_REUSEADDR` takes the lower half of the range first.
        if kind == SOCK_STREAM && option == Some(SO_REUSEADDR) {
            let lower = held[..HALF].iter().all(|(_, port)| *port < LOW + 32);
            expect(lower, true, "the first ports are of the lower half");
        }
    });
}

/// A range of the socket's own is used up by connections alone.
fn own_range() {
    in_small_range(|| {
        let _server = server();
        let connect = || {
            let fd = must(socket(AF_INET, SOCK_STREAM), "a socket");
            let range = i32::from(LOW + 10) | i32::from(LOW + 17) << 16;
            must(set_int(&fd, 0, IP_LOCAL_PORT_RANGE, range), "a range");
            net::connect(&fd, localhost(30000))?;
            let port = must(local_addr(&fd), "getsockname").port();
            Ok((fd, port))
        };
        let held: Vec<_> = (0..8).map(|_| must(connect(), "connect")).collect();
        let ports: BTreeSet<u16> = held.iter().map(|(_, port)| *port).collect();
        expect(ports, (LOW + 10..=LOW + 17).collect(), "the socket's range");
        expect(code(connect()), Some(EADDRNOTAVAIL), "a connect past it");
    });
}

/// The ports that one peer sees do not tell how many connections others got.
fn peers_apart() {
    const OTHERS: usize = 200;
    // Two peers in 65,536 share a count, so one round may show it.
    const ROUNDS: usize = 3;
    isolated(|| {
        must(unshare(CLONE_NEWNET).map_err(from_code), "unshare");
        let mut lo = IfReq::named("lo");
        lo.set_int(IFF_UP);
        let fd = must(socket(AF_INET, SOCK_DGRAM), "a socket");
        must(ioctl_ifreq(&fd, SIOCSIFFLAGS, &mut lo), "lo up");
        let (low, high) = (32768, 60999);
        must(fs::write(RANGE, format!("{low} {high}")), RANGE);
        let steps: Vec<i32> = (0..ROUNDS as u8)
            .map(|round| {
                let listener = |host| {
                    let at = SocketAddr::from((Ipv4Addr::new(127, 0, 1 + round, host), 30000));
                    must(TcpListener::bind(at), "a listener")
                };
                let (one, other) = (listener(1), listener(2));
                // The peer closes first, so no port stays taken here.
                let port = |server: &TcpListener| {
                    let to = must(server.local_addr(), "its address");
                    let near = must(TcpStream::connect(to), "connect");
                    drop(must(server.accept(), "accept"));
                    i32::from(must(near.local_addr(), "getsockname").port())
                };
                let before = port(&one);
                for _ in 0..OTHERS {
                    port(&other);
                }
                (port(&one) - before).rem_euclid(high - low + 1)
            })
            .collect();
        // Each connection goes on by up to 8 ports of its half.
        let near = steps.iter().filter(|&&step| step <= 16).count();
        expect(near >= ROUNDS - 1, true, &format!("the steps {steps:?}"));
    });
}

/// Of 32 datagram sockets hardly any two in a row have neighbouring ports.
fn datagrams() {
    let sockets: Vec<_> = (0..32)
        .map(|_| must(UdpSocket::bind(localhost(0)), "a datagram socket"))
        .collect();
    let port = |socket: &UdpSocket| must(socket.local_addr(), "getsockname").port();
    let ports: Vec<u16> = sockets.iter().map(port).collect();
    let near = ports.windows(2).filter(|two| two[0].abs_diff(two[1]) < 8);
    let near = near.count();
    expect(near < 8, true, &format!("{near} neighbours in {ports:?}"));
}

fn main() {
    parities("0");
    parities("37");
    closed_connections();
    other_parity();
    unshared(SOCK_DGRAM, None);
    for option in [SO_REUSEADDR, SO_REUSEPORT] {
        unshared(SOCK_STREAM, Some(option));
        // Linux shares picked ports between datagram sockets before 7.4.
        if is_epitaph() {
            unshared(SOCK_DGRAM, Some(option));
        }
    }
    own_range();
    peers_apart();
    datagrams();
}
