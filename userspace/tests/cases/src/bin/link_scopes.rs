//! Addresses of a link, which say who is meant only together with an
//! interface. A machine with links to two others, which both have the same
//! address there, and one of its own that is the same on both links: what a
//! socket names decides where its packets go, connections with the same four
//! numbers on two links are two, also once one is over, and every address that
//! a call returns has the interface as its scope.

use std::io::{Read, Write};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::time::Duration;

use cases::cputime::clock;
use cases::identity::expect;
use cases::namespaces::must;
use cases::net::{self, get_int, set_int, AF_INET6, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET};
use cases::networks::{eventually, ipv6_ready, Machine};
use cases::raw::{EADDRNOTAVAIL, EINVAL, ENODEV};

const SO_REUSEADDR: i32 = 2;
const SO_BINDTOIFINDEX: i32 = 62;
const IPPROTO_ICMPV6: i32 = 58;
const CLOCK_MONOTONIC_COARSE: i32 = 6;

const HERE: &str = "fe80::1";
const THERE: &str = "fe80::99";

/// The errno of a call that has to fail.
fn errno<T>(result: std::io::Result<T>) -> i32 {
    result
        .err()
        .and_then(|error| error.raw_os_error())
        .unwrap_or(0)
}

/// `address` on interface `index`.
fn at(address: &str, port: u16, index: i32) -> SocketAddr {
    let address: Ipv6Addr = address.parse().unwrap();
    SocketAddrV6::new(address, port, 0, index as u32).into()
}

fn udp(address: SocketAddr) -> UdpSocket {
    let socket = must(UdpSocket::bind(address), "a UDP socket");
    must(
        socket.set_read_timeout(Some(Duration::from_secs(5))),
        "a timeout",
    );
    socket
}

fn hear(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut data = [0; 64];
    let (length, from) = must(socket.recv_from(&mut data), "a datagram");
    (data[..length].to_vec(), from)
}

/// Two bytes there and two back.
fn talks(mut one: &TcpStream, mut other: &TcpStream, word: &[u8; 2]) {
    let mut got = [0; 2];
    must(one.write_all(word), "a write");
    must(other.read_exact(&mut got), "a read");
    expect(&got, word, "what a connection carries");
    must(other.write_all(word), "a write back");
    must(one.read_exact(&mut got), "a read back");
    expect(&got, word, "what a connection carries back");
}

fn stream(from: SocketAddr, to: SocketAddr) -> TcpStream {
    let socket: OwnedFd = must(net::socket(AF_INET6, SOCK_STREAM), "a TCP socket");
    must(
        set_int(&socket, SOL_SOCKET, SO_REUSEADDR, 1),
        "SO_REUSEADDR",
    );
    must(net::bind(&socket, from), "a TCP bind");
    must(net::connect(&socket, to), "a TCP connect");
    let stream = TcpStream::from(socket);
    must(
        stream.set_read_timeout(Some(Duration::from_secs(5))),
        "a timeout",
    );
    stream
}

struct Links {
    here: Machine,
    there: [Machine; 2],
    /// The interfaces here, and those at the other ends.
    near: [i32; 2],
    far: [i32; 2],
}

impl Links {
    fn new() -> Links {
        let (here, there) = (Machine::new(), [Machine::new(), Machine::new()]);
        for (name, other) in ["one", "two"].into_iter().zip(&there) {
            here.join(name, other, "up");
            here.address(name, &format!("{HERE}/64"));
            other.address("up", &format!("{THERE}/64"));
            eventually("the addresses", || {
                ipv6_ready(&here, name, 2) && ipv6_ready(other, "up", 2)
            });
        }
        Links {
            near: ["one", "two"].map(|name| here.index(name)),
            far: [0, 1].map(|n: usize| there[n].index("up")),
            here,
            there,
        }
    }

    fn datagrams(&self) {
        let any = self.here.on(|| udp(at("::", 5000, 0)));
        let servers = [0, 1].map(|n: usize| self.there[n].on(|| udp(at("::", 5000, 0))));
        for (n, server) in servers.iter().enumerate() {
            let word = [b'a' + n as u8];
            must(any.send_to(&word, at(THERE, 5000, self.near[n])), "a send");
            let (data, from) = hear(server);
            expect(data, word.to_vec(), "what the other end hears");
            expect(from, at(HERE, 5000, self.far[n]), "whom it hears");
            must(server.send_to(&word, from), "an answer");
            let (_, from) = hear(&any);
            expect(from, at(THERE, 5000, self.near[n]), "who answers");
        }
        drop(any);

        // One of each link, on the same address and port.
        let bound = self.near.map(|index| {
            let socket = self.here.on(|| udp(at(HERE, 5000, index)));
            let name = must(socket.local_addr(), "getsockname");
            expect(name, at(HERE, 5000, index), "the own address");
            let device = must(get_int(&socket, SOL_SOCKET, SO_BINDTOIFINDEX), "a device");
            expect(device, index, "the interface of a bound socket");
            socket
        });
        for (n, server) in servers.iter().enumerate() {
            must(server.send_to(b"x", at(HERE, 5000, self.far[n])), "a send");
            expect(
                hear(&bound[n]).0,
                b"x".to_vec(),
                "what the link's socket hears",
            );
            let to = at(THERE, 5000, self.near[n]);
            must(bound[n].connect(to), "a connect");
            expect(must(bound[n].peer_addr(), "getpeername"), to, "the peer");
            must(bound[n].send(b"y"), "a send to the peer");
            expect(hear(server).0, b"y".to_vec(), "what the peer hears");
            let other = at(THERE, 5000, self.near[1 - n]);
            expect(
                errno(bound[n].connect(other)),
                EINVAL,
                "a connect to another link",
            );
        }
    }

    fn streams(&self) {
        let listener = self.here.on(|| TcpListener::bind(at("::", 6000, 0)));
        let listener = must(listener, "a listener");
        let mut pairs = Vec::new();
        for n in [0, 1] {
            let far = self.far[n];
            let client = || stream(at(THERE, 7000, far), at(HERE, 6000, far));
            let client = self.there[n].on(client);
            let (server, peer) = must(listener.accept(), "an accept");
            let near = self.near[n];
            expect(peer, at(THERE, 7000, near), "the peer that accept tells");
            let local = must(server.local_addr(), "getsockname");
            expect(local, at(HERE, 6000, near), "the address of the connection");
            let device = must(get_int(&server, SOL_SOCKET, SO_BINDTOIFINDEX), "a device");
            expect(device, near, "the interface of an accepted connection");
            pairs.push((client, server));
        }
        talks(&pairs[0].0, &pairs[0].1, b"ab");
        talks(&pairs[1].0, &pairs[1].1, b"cd");
        talks(&pairs[0].1, &pairs[0].0, b"ef");
        drop(pairs);

        // From here to both, with the same four numbers.
        let listeners = [0, 1].map(|n: usize| {
            let listener = || TcpListener::bind(at(THERE, 6001, self.far[n]));
            must(self.there[n].on(listener), "a listener of a link")
        });
        let pairs = [0, 1].map(|n: usize| {
            let near = self.near[n];
            let client = || stream(at(HERE, 7001, near), at(THERE, 6001, near));
            let client = self.here.on(client);
            (client, must(listeners[n].accept(), "an accept").0)
        });
        talks(&pairs[1].0, &pairs[1].1, b"gh");
        talks(&pairs[0].0, &pairs[0].1, b"ij");

        // One that waits after its end does so on its own link. It makes way
        // for another if it has seen a timestamp. Linux keeps the second at
        // which that was, by the clock of the timer tick, and takes 0 for none.
        let [(client, mut server), (near, far)] = pairs;
        eventually("the first second of the clock", || {
            clock(CLOCK_MONOTONIC_COARSE).as_secs() > 0
        });
        drop(client);
        expect(must(server.read(&mut [0]), "a read"), 0, "the end");
        drop(server);
        eventually("a closed connection that waits", || self.waiting(7001) == 1);
        talks(&near, &far, b"kl");
        let index = self.near[0];
        let client = || stream(at(HERE, 7001, index), at(THERE, 6001, index));
        let client = self.here.on(client);
        let (server, _) = must(listeners[0].accept(), "an accept");
        talks(&client, &server, b"mn");
        talks(&near, &far, b"op");
        expect(self.waiting(7001), 0, "closed connections that made way");
    }

    /// How many connections from `port` are in `TIME_WAIT` here.
    fn waiting(&self, port: u16) -> usize {
        let table = || std::fs::read_to_string("/proc/net/tcp6");
        let table = must(self.here.on(table), "/proc/net/tcp6");
        let local = format!(":{port:04X}");
        let is_one = |line: &&str| {
            let mut words = line.split_whitespace().skip(1);
            words.next().is_some_and(|end| end.ends_with(&local)) && words.nth(1) == Some("06")
        };
        table.lines().filter(is_one).count()
    }

    /// A machine that talks to its own address of a link does so on it.
    fn itself(&self) {
        for index in self.near {
            self.here.on(|| {
                let own = at(HERE, 5002, index);
                let (server, client) = (udp(own), udp(at("::", 0, 0)));
                must(client.send_to(b"me", own), "a send to oneself");
                let (data, from) = hear(&server);
                expect(data, b"me".to_vec(), "what one says to oneself");
                let port = must(client.local_addr(), "getsockname").port();
                expect(from, at(HERE, port, index), "who says it");

                let listener = must(TcpListener::bind(own), "a listener");
                let client = must(TcpStream::connect(own), "a connection to oneself");
                let (server, peer) = must(listener.accept(), "an accept");
                let port = must(client.local_addr(), "getsockname").port();
                expect(peer, at(HERE, port, index), "the peer that is oneself");
                talks(&client, &server, b"me");
            });
        }
    }

    /// So does one that talks from there to an address of its own that is of
    /// no link.
    fn itself_from_a_link(&self) {
        for (name, own) in [("one", "fd05::1"), ("two", "fd06::1")] {
            self.here.address(name, &format!("{own}/64"));
            eventually("the address", || ipv6_ready(&self.here, name, 3));
        }
        for (index, own) in self.near.into_iter().zip(["fd05::1", "fd06::1"]) {
            self.here.on(|| {
                let listener = must(TcpListener::bind(at("::", 5003, 0)), "a listener");
                let client = stream(at(HERE, 7002, index), at(own, 5003, 0));
                let (server, peer) = must(listener.accept(), "an accept");
                expect(peer, at(HERE, 7002, index), "the peer on the link");
                let local = must(server.local_addr(), "getsockname");
                expect(local, at(own, 5003, 0), "the address of no link");
                let device = must(get_int(&server, SOL_SOCKET, SO_BINDTOIFINDEX), "a device");
                expect(device, index, "the interface of that connection");
                talks(&client, &server, b"us");
            });
        }
    }

    fn refusals(&self) {
        self.here.set("ipv4/ping_group_range", "0 2147483647");
        self.here.on(|| {
            let [one, two] = self.near;
            let new = |kind| must(net::socket(AF_INET6, kind), "a socket");
            for kind in [SOCK_DGRAM, SOCK_STREAM] {
                let nowhere = net::bind(&new(kind), at(HERE, 0, 0));
                expect(errno(nowhere), EINVAL, "a bind without a link");
                let missing = net::bind(&new(kind), at(HERE, 0, 9999));
                expect(errno(missing), ENODEV, "a bind to a link that is not there");
                let absent = net::bind(&new(kind), at("fe80::7", 0, one));
                expect(
                    errno(absent),
                    EADDRNOTAVAIL,
                    "a bind to no address of the link",
                );
                let nowhere = net::connect(&new(kind), at(THERE, 5000, 0));
                expect(errno(nowhere), EINVAL, "a connect without a link");

                let on_one = || {
                    let socket = new(kind);
                    let set = set_int(&socket, SOL_SOCKET, SO_BINDTOIFINDEX, one);
                    must(set, "a device");
                    socket
                };
                let other = net::connect(&on_one(), at(THERE, 5000, two));
                expect(errno(other), EINVAL, "a connect to another link");
                let known = net::bind(&on_one(), at(HERE, 0, 0));
                must(known, "a bind to the known link");
            }
            let any = udp(at("::", 0, 0));
            // Only addresses of a link have one.
            must(any.connect(at("::1", 5000, two)), "a connect to lo");
            let peer = must(any.peer_addr(), "getpeername");
            expect(peer, at("::1", 5000, 0), "a peer without a scope");

            let ping = net::socket_of(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
            let ping = UdpSocket::from(must(ping, "a ping socket"));
            let request = [128, 0, 0, 0, 0, 0, 0, 1];
            let send = |index| ping.send_to(&request, at(THERE, 0, index));
            expect(errno(send(0)), EINVAL, "a ping without a link");
            must(send(two), "a ping");
            must(
                set_int(&ping, SOL_SOCKET, SO_BINDTOIFINDEX, one),
                "a device",
            );
            expect(errno(send(two)), EINVAL, "a ping to another link");
        });
    }
}

fn main() {
    let links = Links::new();
    links.datagrams();
    links.streams();
    links.itself();
    links.refusals();
    links.itself_from_a_link();
}
