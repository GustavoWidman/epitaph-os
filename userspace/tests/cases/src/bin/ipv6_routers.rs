//! A machine with two IPv6 routers sends by the one that ranks higher, for as
//! long as that one wants to be a router and answers.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::fd::OwnedFd;
use std::time::Duration;

use cases::identity::expect;
use cases::net::{send_to_raw, set_int, socket_of, SockaddrIn6, AF_INET6, SOCK_RAW};
use cases::netlink::*;
use cases::networks::*;

const IPV6: i32 = 41;
const ICMPV6: i32 = 58;
const RTA_PREF: u16 = 20;
/// The preferences of a router, as RFC 4191 has them.
const MEDIUM: u8 = 0;
const HIGH: u8 = 1;
const LOW: u8 = 3;

/// Where the packets go: each router says that it is this one.
const FAR: &str = "2001:db8:f::1";

struct Router {
    machine: Machine,
    link: &'static str,
    advertises: OwnedFd,
    server: UdpSocket,
}

impl Router {
    fn new(host: &Machine, link: &'static str) -> Router {
        let machine = Machine::new();
        host.join(link, &machine, "wan");
        machine.address("lo", &format!("{FAR}/128"));
        machine.set("ipv6/conf/all/forwarding", 1);
        eventually("the addresses of a router", || {
            ipv6_ready(&machine, "wan", 1) && ipv6_ready(host, link, 1)
        });
        let index = machine.index("wan");
        let advertises = machine.on(|| socket_of(AF_INET6, SOCK_RAW, ICMPV6).unwrap());
        set_int(&advertises, IPV6, 17, index).unwrap();
        set_int(&advertises, IPV6, 18, 255).unwrap();
        let server = machine.on(|| UdpSocket::bind((FAR, 7)).unwrap());
        server.set_nonblocking(true).unwrap();
        Router {
            machine,
            link,
            advertises,
            server,
        }
    }

    /// Has it tell the link that it is no router.
    fn turn_host(&self) {
        let mut advert = vec![136, 0, 0, 0, 0x20, 0, 0, 0];
        advert.extend(self.address().octets());
        advert.extend([2, 1]);
        let mac = self.machine.link("wan").attr(16, IFLA_ADDRESS);
        advert.extend(mac.expect("a MAC"));
        self.send(&advert);
    }

    /// The address that it speaks from.
    fn address(&self) -> Ipv6Addr {
        let index = self.machine.index("wan") as u32;
        let all = SocketAddrV6::new("ff02::1".parse().unwrap(), 9, 0, index);
        let socket = self.machine.on(|| UdpSocket::bind("[::]:0").unwrap());
        socket.connect(all).unwrap();
        match socket.local_addr().unwrap() {
            SocketAddr::V6(address) => *address.ip(),
            address => cases::fail(format!("{address} is not of IPv6")),
        }
    }

    fn advertise(&self, preference: u8, lifetime: u16) {
        self.advertise_with(preference, lifetime, &[]);
    }

    /// The same with `options`.
    fn advertise_with(&self, preference: u8, lifetime: u16, options: &[u8]) {
        let mut advert = vec![134, 0, 0, 0, 0, preference << 3];
        advert.extend(lifetime.to_be_bytes());
        advert.extend([0; 8]);
        advert.extend(options);
        self.send(&advert);
    }

    /// Sends `message` to all on the link.
    fn send(&self, message: &[u8]) {
        let all = SockaddrIn6 {
            family: AF_INET6 as u16,
            port: 0,
            flowinfo: 0,
            addr: "ff02::1".parse::<Ipv6Addr>().unwrap().octets(),
            scope_id: self.machine.index("wan") as u32,
        };
        send_to_raw(&self.advertises, message, &all).unwrap();
    }

    fn got(&self) -> bool {
        self.server.recv(&mut [0; 8]).is_ok()
    }
}

/// A machine and its two routers.
fn network() -> (Machine, [Router; 2]) {
    let host = Machine::new();
    host.address("lo", "2001:db8:a::1/128");
    let routers = ["lan1", "lan2"].map(|link| Router::new(&host, link));
    (host, routers)
}

/// The link of the router that a datagram comes to.
fn way(host: &Machine, routers: &[Router]) -> &'static str {
    let socket = host.on(|| UdpSocket::bind("[2001:db8:a::1]:0").unwrap());
    loop {
        while routers.iter().any(Router::got) {}
        socket.send_to(b"far", (FAR, 7)).unwrap();
        for _ in 0..50 {
            if let Some(router) = routers.iter().find(|router| router.got()) {
                return router.link;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

fn main() {
    ranks();
    silence();
    turns();
}

/// A router that says that it is one no more is no way out.
fn turns() {
    let (host, routers) = network();
    let [first, second] = &routers;
    first.advertise(HIGH, 1800);
    second.advertise(LOW, 1800);
    let count = |count| eventually("the routers", || defaults(&host).len() == count);
    count(2);
    expect(way(&host, &routers), "lan1", "the way by the better router");
    first.turn_host();
    count(1);
    expect(way(&host, &routers), "lan2", "the way past the new host");
}

/// A router that does not answer comes last, whatever its rank.
fn silence() {
    const DISABLED: &str = "ipv6/conf/wan/disable_ipv6";
    let (host, routers) = network();
    let [first, second] = &routers;
    first.advertise(HIGH, 1800);
    second.advertise(LOW, 1800);
    let count = |count| eventually("the routers", || defaults(&host).len() == count);
    count(2);
    first.machine.set(DISABLED, 1);
    expect(way(&host, &routers), "lan2", "the way past a silent router");
    first.machine.set(DISABLED, 0);
    let is_ready = || ipv6_ready(&first.machine, "wan", 1);
    eventually("the address of the router", is_ready);
    let mac = first.machine.link("wan").attr(16, IFLA_ADDRESS);
    let source = [&[1, 1][..], &mac.expect("a MAC")].concat();
    first.advertise_with(HIGH, 1800, &source);
    let is_back = || way(&host, &routers) == "lan1";
    eventually("the way by the router that is back", is_back);
}

fn ranks() {
    let (host, routers) = network();
    let [first, second] = &routers;
    let by = || way(&host, &routers);
    let ranks = |expected: &[(&str, u8)]| {
        let index = |(link, rank): &(&str, u8)| (host.index(link), *rank);
        let expected: Vec<_> = expected.iter().map(index).collect();
        for _ in 0..500 {
            if defaults(&host) == expected {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        cases::fail(format!("{:?} in place of {expected:?}", defaults(&host)));
    };

    first.advertise(MEDIUM, 1800);
    ranks(&[("lan1", MEDIUM)]);
    second.advertise(MEDIUM, 1800);
    ranks(&[("lan1", MEDIUM), ("lan2", MEDIUM)]);
    expect(by(), "lan1", "the way by routers of one rank");
    second.advertise(HIGH, 1800);
    ranks(&[("lan1", MEDIUM), ("lan2", HIGH)]);
    expect(by(), "lan2", "the way by a router that ranks high");
    second.advertise(LOW, 1800);
    ranks(&[("lan1", MEDIUM), ("lan2", LOW)]);
    expect(by(), "lan1", "the way by a router that ranks low");
    first.advertise(MEDIUM, 0);
    ranks(&[("lan2", LOW)]);
    expect(by(), "lan2", "the way by the router that is left");

    host.set("ipv6/conf/lan1/accept_ra_rtr_pref", 0);
    first.advertise(HIGH, 1800);
    ranks(&[("lan1", MEDIUM), ("lan2", LOW)]);
}

/// The interfaces of the default routes, each with the rank of its router.
fn defaults(host: &Machine) -> Vec<(i32, u8)> {
    let mut body = rtmsg(AF_INET6 as u8, 0);
    body[1..].fill(0);
    let request = Request::new(RTM_GETROUTE, NLM_F_DUMP, 41, &body);
    let routes = dump(&host.netlink, request, RTM_NEWROUTE, 41);
    let default = |route: &&Message| route.body[1] == 0 && route.body[7] == RTN_UNICAST;
    let rank = |route: &Message| {
        let index = route.attr(12, RTA_OIF).expect("an interface");
        let rank = route.attr(12, RTA_PREF).expect("a preference");
        (i32::from_ne_bytes(index.try_into().unwrap()), rank[0])
    };
    let mut all: Vec<_> = routes.iter().filter(default).map(rank).collect();
    all.sort_unstable();
    all
}
