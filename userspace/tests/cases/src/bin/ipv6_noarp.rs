//! IFF_NOARP bypasses DAD on a veth just as it does on a dummy.
use cases::{net::AF_INET6, netlink::*, networks::*};
use std::net::Ipv6Addr;

const IFF_NOARP: u32 = 0x80;

fn main() {
    let host = Machine::new();
    let peer = Machine::new();
    host.join("lan", &peer, "peer");
    assert_eq!(host.add("dummy", "test", &[], &[]), 0);
    assert_ne!(host.flags("test") & IFF_NOARP, 0);
    host.set("ipv6/conf/lan/accept_dad", 1);
    host.set("ipv6/conf/lan/dad_transmits", 10);
    let index = host.index("lan");
    let noarp = |flags| {
        let body = link_body(index, flags, IFF_NOARP);
        assert_eq!(host.ask(RTM_NEWLINK, 0, &body, &[]), 0);
        assert_eq!(host.flags("lan") & IFF_NOARP, flags);
    };
    let add = |last| {
        let ip = Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, last);
        let body = ifaddrmsg(AF_INET6 as u8, 64, 0, index);
        assert_eq!(
            host.ask(RTM_NEWADDR, CREATE, &body, &[(IFA_LOCAL, &ip.octets())]),
            0
        );
        ip
    };
    let pending = add(1);
    assert!(ipv6_addresses(&host, "lan").contains(&(pending, 0xc0)));
    noarp(IFF_NOARP);
    eventually("pending DAD stopped", || {
        ipv6_addresses(&host, "lan").contains(&(pending, 0x80))
    });
    peer.address("peer", "fd01::2/64");
    let direct = add(2);
    eventually("no DAD with NOARP", || {
        ipv6_addresses(&host, "lan").contains(&(direct, 0x80))
    });
    noarp(0);
    peer.address("peer", "fd01::3/64");
    let duplicate = add(3);
    eventually("DAD restored", || {
        ipv6_addresses(&host, "lan").contains(&(duplicate, 0xc8))
    });
}
