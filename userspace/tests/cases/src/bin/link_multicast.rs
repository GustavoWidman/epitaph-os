//! `IFF_MULTICAST`: which kinds of links start with it, that it is set and
//! cleared as other flags are, and that a router is in the group of all
//! routers only on the links that have it.

use cases::{identity::expect, net::IFF_UP, netlink::*, networks::*, tunnel::*};
use std::fs;

const IFF_BROADCAST: u32 = 0x2;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_POINTOPOINT: u32 = 0x10;
const IFF_NOARP: u32 = 0x80;
const IFF_MULTICAST: u32 = 0x1000;
/// The flags that say what a link is, rather than how it is.
const SHAPE: u32 = IFF_BROADCAST | IFF_LOOPBACK | IFF_POINTOPOINT | IFF_NOARP | IFF_MULTICAST;

/// `ff02::2` as `/proc/net/igmp6` writes it.
const ALL_ROUTERS: &str = "ff020000000000000000000000000002";

/// The links that are in the group of all routers.
fn routes_on(machine: &Machine) -> Vec<String> {
    let groups = machine.on(|| fs::read_to_string("/proc/thread-self/net/igmp6").unwrap());
    let fields = groups.lines().map(|line| line.split_whitespace().collect());
    let all = fields.filter(|fields: &Vec<&str>| fields[2] == ALL_ROUTERS);
    all.map(|fields| fields[1].to_string()).collect()
}

fn main() {
    let machine = Machine::new();
    let other = Machine::new();
    machine.join("pair", &other, "end");
    expect(machine.add("dummy", "nowhere", &[], &[]), 0, "a dummy");
    let tunnel = machine.on(|| Tunnel::new("tunnel", IFF_TUN | IFF_NO_PI));
    let shape = |name: &str| machine.flags(name) & SHAPE;
    expect(shape("lo"), IFF_LOOPBACK, "the loopback");
    expect(shape("pair"), IFF_BROADCAST | IFF_MULTICAST, "a veth");
    expect(shape("nowhere"), IFF_BROADCAST | IFF_NOARP, "a dummy");
    let bare = IFF_POINTOPOINT | IFF_NOARP | IFF_MULTICAST;
    expect(shape(&tunnel.name), bare, "a TUN device");

    let set = |name: &str, flags, mask| {
        let body = link_body(machine.index(name), flags, mask);
        expect(machine.ask(RTM_NEWLINK, 0, &body, &[]), 0, "a flag");
        machine.flags(name) & (IFF_MULTICAST | IFF_UP)
    };
    for name in ["pair", "nowhere", &tunnel.name] {
        expect(set(name, IFF_UP, IFF_UP) & IFF_UP, IFF_UP, "up");
        let both = IFF_MULTICAST | IFF_UP;
        expect(set(name, IFF_MULTICAST, IFF_MULTICAST), both, "set");
        expect(set(name, 0, IFF_MULTICAST), IFF_UP, "cleared");
        expect(set(name, both, 0), both, "all flags at once");
        expect(set(name, IFF_UP, 0), IFF_UP, "all but one at once");
    }

    set("pair", IFF_MULTICAST, IFF_MULTICAST);
    machine.on(|| fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap());
    expect(routes_on(&machine), vec!["pair".to_string()], "all routers");
}
