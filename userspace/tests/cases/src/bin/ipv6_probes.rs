//! Reflect a DAD solicitation across a veth pair, with and without RFC 7527.
use cases::{
    net::{send, AF_INET6, SOCK_RAW},
    netlink::*,
    networks::*,
    packet,
};
use std::net::Ipv6Addr;

fn main() {
    let host = Machine::new();
    let peer = Machine::new();
    host.join("lan", &peer, "peer");
    for name in ["all", "default", "lan"] {
        assert_eq!(host.get(&format!("ipv6/conf/{name}/enhanced_dad")), "1");
    }
    host.set("ipv6/conf/lan/accept_dad", 1);
    host.set("ipv6/conf/lan/dad_transmits", 1);
    let tap = peer.on(|| packet::bound(SOCK_RAW, 0x86dd, peer.index("peer")));
    let body = ifaddrmsg(AF_INET6 as u8, 64, 0, host.index("lan"));
    let reflect = |last, enhanced| {
        let ip = Ipv6Addr::new(0xfd02, 0, 0, 0, 0, 0, 0, last);
        assert_eq!(
            host.ask(RTM_NEWADDR, CREATE, &body, &[(IFA_LOCAL, &ip.octets())]),
            0
        );
        let (frame, _) = packet::receive(&tap, packet::WAIT_MS, |f| {
            f.get(54) == Some(&135) && f.get(62..78) == Some(&ip.octets())
        })
        .expect("DAD probe");
        assert_eq!(&frame[22..38], &[0; 16]);
        if enhanced {
            assert_eq!(&frame[78..80], &[14, 1]);
            assert_ne!(&frame[80..], &[0; 6]);
        } else {
            assert_eq!(frame.len(), 78);
        }
        assert_eq!(send(&tap, &frame, 0).unwrap(), frame.len());
        ip
    };
    host.set("ipv6/conf/lan/enhanced_dad", 0);
    let global = reflect(1, true);
    host.set("ipv6/conf/all/enhanced_dad", 0);
    let plain = reflect(2, false);
    host.set("ipv6/conf/lan/enhanced_dad", 1);
    let local = reflect(3, true);
    eventually("only the probe without a nonce fails DAD", || {
        let addresses = ipv6_addresses(&host, "lan");
        addresses.contains(&(global, 0x80))
            && addresses.contains(&(plain, 0xc8))
            && addresses.contains(&(local, 0x80))
    });
}
