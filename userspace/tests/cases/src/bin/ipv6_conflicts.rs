//! Optimistic use during DAD and disabling IPv6 after an EUI-64 conflict.
use cases::{
    net::{AF_INET6, SOCK_RAW},
    netlink::*,
    networks::*,
    packet,
};
use std::{
    fs,
    net::{Ipv6Addr, UdpSocket},
    time::Duration,
};

fn main() {
    let m = Machine::new();
    let peer = Machine::new();
    m.join("lan", &peer, "peer");
    let link_local = || {
        ipv6_addresses(&m, "lan")
            .into_iter()
            .find(|(a, f)| a.is_unicast_link_local() && f & 0x40 == 0)
            .map(|(a, _)| a)
    };
    eventually("link-local", || link_local().is_some());
    let addr = link_local().unwrap();
    m.set("ipv6/conf/lan/accept_dad", 2);
    m.set("ipv6/conf/lan/dad_transmits", 1);
    // CONFIG_IPV6_OPTIMISTIC_DAD is optional on Linux.
    if m.on(|| fs::metadata("/proc/sys/net/ipv6/conf/lan/optimistic_dad").is_ok()) {
        m.set("ipv6/conf/lan/optimistic_dad", 1);
        m.set("ipv6/conf/lan/use_optimistic", 1);
        let body = ifaddrmsg(AF_INET6 as u8, 64, 0, m.index("lan"));
        let ip: Ipv6Addr = "fd02::4".parse().unwrap();
        peer.address("peer", "fd02::1/64");
        let tap = peer.on(|| packet::bound(SOCK_RAW, 0x86dd, peer.index("peer")));
        let client = peer.on(|| UdpSocket::bind("[fd02::1]:0").unwrap());
        let server = m.on(|| UdpSocket::bind("[::]:0").unwrap());
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let add = |ip: Ipv6Addr, flags: u32| {
            m.ask(
                RTM_NEWADDR,
                CREATE,
                &body,
                &[(IFA_LOCAL, &ip.octets()), (8, &flags.to_ne_bytes())],
            )
        };
        assert_eq!(add(ip, 6), -22);
        assert_eq!(add(ip, 4), 0);
        assert!(ipv6_addresses(&m, "lan").contains(&(ip, 0xc4)));
        // Linux joins the solicited-node group in the DAD worker.
        // Its first probe tells us that the group is ready.
        packet::receive(&tap, packet::WAIT_MS, |f| {
            f.get(54) == Some(&135) && f.get(62..78) == Some(&ip.octets())
        })
        .expect("optimistic DAD probe");
        client
            .send_to(b"a", (ip, server.local_addr().unwrap().port()))
            .unwrap();
        let (na, _) = packet::receive(&tap, packet::WAIT_MS, |f| {
            f.get(54) == Some(&136) && f.get(62..78) == Some(&ip.octets())
        })
        .expect("neighbor advertisement while optimistic");
        assert_eq!(&na[22..38], &ip.octets());
        assert_eq!(na[58] & 0x60, 0x40, "solicited, without override");
        let mut data = [0];
        assert_eq!(server.recv(&mut data).unwrap(), 1);
        assert_eq!(&data, b"a");
        assert!(ipv6_addresses(&m, "lan").contains(&(ip, 0xc4)));
        eventually("optimistic DAD completed", || {
            ipv6_addresses(&m, "lan").contains(&(ip, 0x80))
        });
        let taken = "fd02::5".parse().unwrap();
        peer.address("peer", "fd02::5/64");
        assert_eq!(add(taken, 4), 0);
        eventually("advertisement fails optimistic DAD", || {
            ipv6_addresses(&m, "lan").contains(&(taken, 0xc8))
        });
    }
    m.lower("lan");
    peer.address("peer", &format!("{addr}/64"));
    m.raise("lan");
    let disabled = || m.get("ipv6/conf/lan/disable_ipv6") == "1";
    eventually_or("IPv6 disabled", disabled, || {
        let settings = ["disable_ipv6", "accept_dad", "dad_transmits"]
            .map(|name| m.get(&format!("ipv6/conf/lan/{name}")));
        let [own, theirs] = [ipv6_addresses(&m, "lan"), ipv6_addresses(&peer, "peer")];
        format!(", with {settings:?}, {own:x?} and the peer's {theirs:x?} for {addr}")
    });
    // Linux has the setting first and takes the addresses away after it.
    eventually("no addresses", || ipv6_addresses(&m, "lan").is_empty());
}
