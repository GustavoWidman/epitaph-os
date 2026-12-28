//! Many UDP sockets with one port that are connected to a peer each, as servers
//! of QUIC and DNS have them: each gets what its peer sends, one without a peer
//! gets the rest, and thousands of them slow neither down, but for the rest on
//! Linux.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::net::*;
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;

const SO_BINDTODEVICE: i32 = 25;
const IP_MULTICAST_IF: i32 = 32;
const IP_ADD_MEMBERSHIP: i32 = 35;
const RLIMIT_NOFILE: u64 = 7;
/// Both limits of [`RLIMIT_NOFILE`].
static FILES: [u64; 2] = [MANY as u64 + 100; 2];

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const HERE6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 1, 2, 3);
/// How many peers there are when their number should not matter.
const MANY: u16 = 4000;

fn socket_at(at: SocketAddr, shared: bool) -> std::io::Result<OwnedFd> {
    let family = if at.is_ipv4() { AF_INET } else { AF_INET6 };
    let socket = must(socket(family, SOCK_DGRAM), "socket");
    let shared = set_int(&socket, SOL_SOCKET, SO_REUSEPORT, shared.into());
    must(shared, "SO_REUSEPORT");
    bind(&socket, at).map(|()| socket)
}

/// A socket that shares the port of `at`.
fn sharer(at: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::from(must(socket_at(at, true), "bind"));
    let wait = socket.set_read_timeout(Some(Duration::from_millis(30)));
    must(wait, "a timeout");
    socket
}

fn client(at: IpAddr) -> (UdpSocket, SocketAddr) {
    let client = must(UdpSocket::bind((at, 0)), "a client");
    let address = must(client.local_addr(), "an address");
    (client, address)
}

fn disconnect(socket: &UdpSocket) {
    let nobody = [0u8; 16];
    let fd = socket.as_raw_fd() as u64;
    let done = call(Sys::connect, [fd, nobody.as_ptr() as u64, 16]);
    expect(done.is_ok(), true, "connect to nobody");
}

fn takers(sockets: &[&UdpSocket]) -> Vec<usize> {
    let gets = |&n: &usize| sockets[n].recv(&mut [0; 8]).is_ok();
    (0..sockets.len()).filter(gets).collect()
}

/// How many sockets with `port` the kernel lists.
fn listed(here: IpAddr, port: u16) -> usize {
    let file = match here {
        IpAddr::V4(_) => "/proc/net/udp",
        IpAddr::V6(_) => "/proc/net/udp6",
    };
    let list = must(fs::read_to_string(file), file);
    let local = |line: &str| line.split_whitespace().nth(1).map(str::to_owned);
    let end = format!(":{port:04X}");
    (list.lines().filter_map(local))
        .filter(|local| local.ends_with(&end))
        .count()
}

fn each_its_own(any: IpAddr, here: IpAddr) {
    let what = |what: &str| format!("{here}: {what}");
    let rest = sharer(SocketAddr::new(any, 0));
    let port = must(rest.local_addr(), "an address").port();
    let at = SocketAddr::new(any, port);
    let to = SocketAddr::new(here, port);
    let clients: Vec<_> = (0..4).map(|_| client(here)).collect();
    let servers: Vec<_> = (0..3).map(|_| sharer(at)).collect();
    for (server, (_, address)) in servers.iter().zip(&clients) {
        must(server.connect(address), "connect");
    }
    let sockets = [&servers[0], &servers[1], &servers[2], &rest];
    let send = |n: usize| {
        must(clients[n].0.send_to(b"one", to), "send");
    };
    for n in 0..4 {
        send(n);
        expect(takers(&sockets), vec![n], &what("the socket of a client"));
    }
    expect(listed(here, port), 4, &what("the sockets in /proc"));

    // Another peer in place of the first, and an interface.
    must(servers[0].connect(clients[3].1), "connect to another");
    let device = set_opt(&servers[0], SOL_SOCKET, SO_BINDTODEVICE, b"lo\0");
    must(device, "a device");
    for (n, taker) in [(3, 0), (0, 3), (1, 1)] {
        send(n);
        expect(takers(&sockets), vec![taker], &what("after another peer"));
    }

    // Without a peer it is one of those that get the rest.
    disconnect(&servers[0]);
    send(3);
    let got = takers(&sockets);
    expect(got == [0] || got == [3], true, &what("without a peer"));
    send(2);
    expect(takers(&sockets), vec![2], &what("beside one without"));

    // Those with a peer have the port as well.
    let [_, second, third] = <[UdpSocket; 3]>::try_from(servers).expect("three");
    drop(rest);
    expect(listed(here, port), 2, &what("the sockets that are left"));
    let bound = |at| socket_at(at, false).map(drop).map_err(|e| e.raw_os_error());
    expect(bound(at), Err(Some(EADDRINUSE)), &what("the port"));
    drop(second);
    expect(bound(at), Err(Some(EADDRINUSE)), &what("the port of one"));
    drop(third);
    expect(bound(at), Ok(()), &what("the port of nobody"));
    expect(listed(here, port), 0, &what("no sockets"));
}

/// Of the sockets bound to a group, those with a peer get only what that sends.
fn sources() {
    let all = sharer(SocketAddr::from((GROUP, 0)));
    let at = must(all.local_addr(), "an address");
    let clients = [client(HERE), client(HERE)];
    let servers = [sharer(at), sharer(at), sharer(at)];
    for (server, n) in servers.iter().zip([0, 1, 0]) {
        must(server.connect(clients[n].1), "connect");
    }
    let sockets = [&servers[0], &servers[1], &servers[2], &all];
    let member = [GROUP.octets(), [127, 0, 0, 1]].concat();
    for socket in sockets {
        let joined = set_opt(socket, IPPROTO_IP, IP_ADD_MEMBERSHIP, &member[..]);
        must(joined, "join");
    }
    for (n, takes) in [(0, vec![0, 2, 3]), (1, vec![1, 3])] {
        let client = &clients[n].0;
        let by = set_opt(client, IPPROTO_IP, IP_MULTICAST_IF, &[127u8, 0, 0, 1][..]);
        must(by, "the interface");
        must(client.send_to(b"one", at), "send");
        expect(takers(&sockets), takes, "what a source sends to a group");
    }
}

/// The least time that `ROUND` datagrams of `client` take, one after the other.
fn time(client: &UdpSocket, server: &UdpSocket, to: SocketAddr) -> Duration {
    const ROUND: usize = 200;
    let round = |_| {
        let start = Instant::now();
        for _ in 0..ROUND {
            must(client.send_to(b"one", to), "send");
            must(server.recv(&mut [0; 8]), "receive");
        }
        start.elapsed()
    };
    (0..20).map(round).min().expect("a time")
}

fn many() {
    let limit = [0, RLIMIT_NOFILE, &raw const FILES as u64, 0];
    must(call(Sys::prlimit64, limit), "prlimit");
    let rest = sharer(SocketAddr::new(HERE, 0));
    let to = must(rest.local_addr(), "an address");
    let [(known, address), (stranger, _)] = [client(HERE), client(HERE)];
    let server = sharer(to);
    must(server.connect(address), "connect");
    let times = || [time(&known, &server, to), time(&stranger, &rest, to)];
    let few = times();
    let others: Vec<UdpSocket> = (0..MANY)
        .map(|n| {
            let other = UdpSocket::from(must(socket_at(to, true), "bind"));
            must(other.connect((Ipv4Addr::new(127, 0, 0, 2), 1 + n)), "peer");
            other
        })
        .collect();
    let all = times();
    println!("beside one: {few:?}, beside {}: {all:?}", others.len());
    // Linux looks at each of them for a sender that is the peer of none.
    let checked = if is_epitaph() { 2 } else { 1 };
    for (few, all) in few.into_iter().zip(all).take(checked) {
        if all > few * 4 {
            fail(format!(
                "datagrams take {all:?} in place of {few:?} beside {MANY} other peers"
            ));
        }
    }
}

fn main() {
    each_its_own(Ipv4Addr::UNSPECIFIED.into(), HERE);
    each_its_own(Ipv6Addr::UNSPECIFIED.into(), HERE6);
    sources();
    many();
}
