//! A link with `IFF_NOARP` neither asks for neighbors nor answers for its own
//! addresses, and sends to its own MAC unless a neighbor was set.
use cases::{net::SOCK_RAW, netlink::*, networks::*, packet};
use std::net::UdpSocket;

const IFF_NOARP: u32 = 0x80;
const ARP: [u8; 2] = [8, 6];
const IPV4: [u8; 2] = [8, 0];

fn main() {
    let host = Machine::new();
    let peer = Machine::new();
    host.join("lan", &peer, "peer");
    host.address("lan", "10.9.0.1/24");
    peer.address("peer", "10.9.0.2/24");
    let mac = |m: &Machine, name| m.link(name).attr(16, IFLA_ADDRESS).unwrap();
    let send = |m: &Machine, to: &str| {
        m.on(|| {
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            assert_eq!(socket.send_to(b"hi", to).unwrap(), 2);
        })
    };
    let noarp = |flags| {
        let body = link_body(host.index("lan"), flags, IFF_NOARP);
        assert_eq!(host.ask(RTM_NEWLINK, 0, &body, &[]), 0);
    };
    let tap = peer.on(|| packet::bound(SOCK_RAW, packet::ETH_P_ALL, peer.index("peer")));
    let next = |ms| {
        let wanted = |f: &[u8]| f[12..14] == ARP || f[12..14] == IPV4;
        packet::receive(&tap, ms, wanted).map(|(frame, _)| frame)
    };

    noarp(IFF_NOARP);
    send(&host, "10.9.0.2:9");
    let frame = next(packet::WAIT_MS).expect("a datagram without ARP");
    assert_eq!(frame[12..14], IPV4, "asked for the neighbor");
    assert_eq!(frame[..6], mac(&host, "lan"));
    assert_eq!(frame[6..12], mac(&host, "lan"));

    // The peer asks, more than once, and nobody answers.
    send(&peer, "10.9.0.1:9");
    let request = next(packet::WAIT_MS).expect("an ARP request");
    assert_eq!(request[12..14], ARP);
    while let Some(frame) = next(300) {
        assert_eq!(frame[6..12], mac(&peer, "peer"), "answered");
    }

    noarp(0);
    send(&host, "10.9.0.2:9");
    let datagram = packet::receive(&tap, packet::WAIT_MS, |f| {
        f[12..14] == IPV4 && f[6..12] == mac(&host, "lan")
    });
    let (frame, _) = datagram.expect("a datagram after ARP");
    assert_eq!(frame[..6], mac(&peer, "peer"));

    // A dummy has the flag from the start.
    assert_eq!(host.add("dummy", "test", &[], &[]), 0);
    host.address("test", "10.10.0.1/24");
    host.raise("test");
    let tap = host.on(|| packet::bound(SOCK_RAW, packet::ETH_P_ALL, host.index("test")));
    send(&host, "10.10.0.2:9");
    let (frame, _) = packet::receive(&tap, packet::WAIT_MS, |f| {
        f[12..14] == ARP || f[12..14] == IPV4
    })
    .expect("a datagram on the dummy");
    assert_eq!(frame[12..14], IPV4);
    assert_eq!(frame[..6], mac(&host, "test"));
}
