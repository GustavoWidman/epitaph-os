//! A machine with two IPv6 routers sends by the one that ranks higher, for as
//! long as that one wants to be a router.

use std::net::{Ipv6Addr, UdpSocket};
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

    fn advertise(&self, preference: u8, lifetime: u16) {
        let mut advert = vec![134, 0, 0, 0, 0, preference << 3];
        advert.extend(lifetime.to_be_bytes());
        advert.extend([0; 8]);
        let all = SockaddrIn6 {
            family: AF_INET6 as u16,
            port: 0,
            flowinfo: 0,
            addr: "ff02::1".parse::<Ipv6Addr>().unwrap().octets(),
            scope_id: self.machine.index("wan") as u32,
        };
        send_to_raw(&self.advertises, &advert, &all).unwrap();
    }

    fn got(&self) -> bool {
        self.server.recv(&mut [0; 8]).is_ok()
    }
}

fn main() {
    let host = Machine::new();
    host.address("lo", "2001:db8:a::1/128");
    let first = Router::new(&host, "lan1");
    let second = Router::new(&host, "lan2");
    let routers = [&first, &second];
    let socket = host.on(|| UdpSocket::bind("[2001:db8:a::1]:0").unwrap());

    // The link of the router that a datagram comes to.
    let by = || loop {
        while routers.iter().any(|router| router.got()) {}
        socket.send_to(b"far", (FAR, 7)).unwrap();
        for _ in 0..50 {
            if let Some(router) = routers.iter().find(|router| router.got()) {
                return router.link;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    };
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
