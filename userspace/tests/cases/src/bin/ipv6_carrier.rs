//! DAD waits for carrier even when the interface is administratively up.
use cases::{
    net::{AF_INET6, SOCK_RAW},
    netlink::*,
    networks::*,
    packet,
};
use std::net::Ipv6Addr;

fn main() {
    let host = Machine::new();
    let peer = Machine::new();
    host.join("lan", &peer, "peer");
    host.lower("lan");
    peer.lower("peer");
    host.set("ipv6/conf/lan/accept_dad", 1);
    host.set("ipv6/conf/lan/dad_transmits", 1);
    host.raise("lan");
    assert!(!host.runs("lan"));
    let index = host.index("lan");
    let tap = host.on(|| packet::bound(SOCK_RAW, packet::ETH_P_ALL, index));
    let target: Ipv6Addr = "fd01::4".parse().unwrap();
    let body = ifaddrmsg(AF_INET6 as u8, 64, 0, index);
    assert_eq!(
        host.ask(RTM_NEWADDR, CREATE, &body, &[(IFA_LOCAL, &target.octets())]),
        0
    );
    let probe = |f: &[u8]| f.get(54) == Some(&135) && f.get(62..78) == Some(&target.octets());
    // Longer than the random initial delay and the wait for one probe.
    assert!(packet::receive(&tap, 2100, probe).is_none());
    assert!(ipv6_addresses(&host, "lan").contains(&(target, 0xc0)));
    peer.raise("peer");
    packet::receive(&tap, 3000, probe).expect("probe after carrier appeared");
    eventually("DAD completed", || {
        ipv6_addresses(&host, "lan").contains(&(target, 0x80))
    });
}
