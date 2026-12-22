//! Whether a packet came by the way that leads back to its source, as the
//! match `rpfilter` of iptables and `fib` of nftables tell: by the best route,
//! not by any that leads out of the interface.

use std::net::UdpSocket;

use cases::identity::expect;
use cases::namespaces::must;
use cases::netlink::RTN_UNICAST;
use cases::networks::{eventually, octets, Machine};
use cases::nftables::*;

const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_GATEWAY: u16 = 5;

const IPV4: u8 = 2;
const IPV6: u8 = 10;
/// The match works in the tables `raw` and `mangle` only.
const TABLE: &str = "raw";
const RAW: i32 = -300;
const UDP: u8 = 17;
const PORT: u16 = 7200;

/// `XT_RPFILTER_*`
const LOOSE: u8 = 1;
const ACCEPT_LOCAL: u8 = 4;
const INVERT: u8 = 8;

/// The flags of each `rpfilter`, by the name of its counter.
const MATCHES: [(&str, u8); 5] = [
    ("strict", 0),
    ("loose", LOOSE),
    ("local", ACCEPT_LOCAL),
    ("loose local", LOOSE | ACCEPT_LOCAL),
    ("strange", INVERT),
];
/// The counter of what `fib` lets by.
const FIB: &str = "fib";

/// A router between two machines, both of which have every address that a
/// packet comes from.
struct Router {
    here: Machine,
    inside: Machine,
    outside: Machine,
}

fn router() -> Router {
    let [here, inside, outside] = [Machine::new(), Machine::new(), Machine::new()];
    for (name, there, net) in [("inside", &inside, 1), ("outside", &outside, 2)] {
        here.join(name, there, "up");
        // What the routes say is for the rules alone to judge.
        here.set(&format!("ipv4/conf/{name}/rp_filter"), 0);
        here.address(name, &format!("10.{net}.0.1/24"));
        here.address(name, &format!("fd0{net}::1/64"));
        there.address("up", &format!("10.{net}.0.2/24"));
        there.address("up", &format!("fd0{net}::2/64"));
        there.route("10.9.0.0/16", &format!("10.{net}.0.1"));
        there.route("fd09::/16", &format!("fd0{net}::1"));
    }
    here.address("lo", "10.9.0.1/32");
    here.address("lo", "fd09::1/128");
    here.set("ipv4/conf/all/rp_filter", 0);
    here.route("default", "10.2.0.2");
    here.route("default6", "fd02::2");
    for family in [IPV4, IPV6] {
        let mut batch = Batch::named(family, TABLE)
            .table()
            .base("in", ("filter", PREROUTING, RAW), ACCEPT)
            .counter("all")
            .counter(FIB);
        let ours = || to_port(UDP, PORT);
        for (name, flags) in MATCHES {
            let back = extension("match", "rpfilter", 0, &[flags]);
            batch = batch.counter(name).rule("in", &[ours(), back, count(name)]);
        }
        batch
            .rule("in", &[ours(), comes_back(), count(FIB)])
            .rule("in", &[ours(), count("all")])
            .load(&here);
    }
    Router {
        here,
        inside,
        outside,
    }
}

impl Router {
    /// The rules that let a datagram from `source` by, which `from` sends.
    fn lets(&self, from: &Machine, source: &str) -> Vec<&'static str> {
        let v6 = source.contains(':');
        let family = if v6 { IPV6 } else { IPV4 };
        let (to, width) = if v6 {
            ("fd09::1", 128)
        } else {
            ("10.9.0.1", 32)
        };
        if from.on(|| UdpSocket::bind((source, 0))).is_err() {
            from.address("lo", &format!("{source}/{width}"));
        }
        let read = |name| packets_in((family, TABLE), &self.here, name);
        let names = MATCHES.map(|(name, _)| name);
        let names = [&names[..], &[FIB]].concat();
        let before: Vec<u64> = names.iter().map(|name| read(name)).collect();
        let all = read("all");
        let socket = from.on(|| must(UdpSocket::bind((source, 0)), "a socket"));
        must(socket.send_to(b"hello", (to, PORT)), "a datagram");
        eventually("a datagram", || read("all") == all + 1);
        let came = names.iter().zip(before);
        came.filter(|(name, before)| read(name) > *before)
            .map(|(name, _)| *name)
            .collect()
    }

    fn judge(&self, by_outside: bool, source: &str, wanted: &[&str], what: &str) {
        let from = if by_outside {
            &self.outside
        } else {
            &self.inside
        };
        expect(self.lets(from, source), wanted.to_vec(), what);
    }
}

const NOT: &str = "strange";
const EVERY: &[&str] = &["strict", "loose", "local", "loose local", FIB];
const LOOSELY: &[&str] = &["loose", "loose local", NOT];
const NONE: &[&str] = &[NOT];

fn main() {
    let router = router();
    let here = &router.here;
    for (inner, own, far) in [
        ("10.1.0.77", "10.1.0.1", "203.0.113.9"),
        ("fd01::77", "fd01::1", "2001:db8::9"),
    ] {
        let v6 = own.contains(':');
        router.judge(false, inner, EVERY, "an address of its side");
        router.judge(true, inner, LOOSELY, "an address of the other side");
        router.judge(true, far, EVERY, "an address by the default route");
        router.judge(
            false,
            far,
            LOOSELY,
            "one that the default route has elsewhere",
        );
        // The address of this machine is on an interface for IPv4 only.
        let local: &[&str] = match v6 {
            true => &["local", "loose local", NOT],
            false => &["loose local", NOT],
        };
        router.judge(true, own, local, "an address of this machine");
    }

    for (net, far, inner, outer) in [
        ("198.51.100.0/24", "198.51.100.9", "10.1.0.2", "10.2.0.2"),
        ("2001:db8:1::/48", "2001:db8:1::9", "fd01::2", "fd02::2"),
    ] {
        let v6 = far.contains(':');
        for (via, metric) in [(inner, 9u32), (outer, 10)] {
            let metric = [(RTA_PRIORITY, &metric.to_ne_bytes()[..])];
            let added = here.try_route(RTN_UNICAST, net, via, &metric);
            expect(added, 0, "a route with a metric");
        }
        router.judge(false, far, EVERY, "an address by the better route");
        // To the match any route of the longest prefix of IPv6 is as good.
        let worse: &[&str] = match v6 {
            true => &["strict", "loose", "local", "loose local"],
            false => LOOSELY,
        };
        router.judge(true, far, worse, "an address by the worse route");
    }

    // A route with a hop on each side.
    let hop = |name: &str, via: &str| {
        let gateway = octets(via.parse().unwrap()).1;
        let index = here.index(name).to_ne_bytes();
        let length = 8 + 4 + gateway.len() as u16;
        let head = [&length.to_ne_bytes()[..], &[0, 0], &index].concat();
        let attribute = [4 + gateway.len() as u16, RTA_GATEWAY]
            .map(u16::to_ne_bytes)
            .concat();
        [head, attribute, gateway].concat()
    };
    let hops = [hop("inside", "10.1.0.2"), hop("outside", "10.2.0.2")].concat();
    let both = [(RTA_MULTIPATH, &hops[..])];
    let added = here.try_route(RTN_UNICAST, "192.0.2.0/24", "", &both);
    expect(added, 0, "a route with two hops");
    router.judge(false, "192.0.2.9", EVERY, "an address by the first hop");
    router.judge(true, "192.0.2.9", EVERY, "an address by the second hop");

    for (default, far) in [("default", "203.0.113.9"), ("default6", "2001:db8::9")] {
        expect(here.forget(default), 0, "no default route");
        router.judge(true, far, NONE, "an address without a route");
    }
}
