//! Advertise a prefix twice. It has one public address and one temporary
//! address, with the packet size and hop limit the router advertised.
use cases::{
    net::{get_int, send_to_raw, set_int, socket_of, SockaddrIn6, AF_INET6, SOCK_RAW},
    networks::*,
};
use std::{
    fs,
    net::{Ipv6Addr, UdpSocket},
    time::Duration,
};

const IPV6: i32 = 41;

fn main() {
    let host = Machine::new();
    let router = Machine::new();
    host.join("lan", &router, "wan");
    let index = router.index("wan");
    let raw = router.on(|| socket_of(AF_INET6, SOCK_RAW, 58).unwrap());
    set_int(&raw, IPV6, 17, index).unwrap();
    set_int(&raw, IPV6, 18, 255).unwrap();
    let all = SockaddrIn6 {
        family: AF_INET6 as u16,
        port: 0,
        flowinfo: 0,
        addr: "ff02::1".parse::<Ipv6Addr>().unwrap().octets(),
        scope_id: index as u32,
    };
    let advertise = |hop: u8, mtu: u32| {
        let mut ra = vec![134, 0, 0, 0, hop, 0, 0, 120, 0, 0, 0, 0, 0, 0, 0, 0];
        ra.extend([5, 1, 0, 0]);
        ra.extend(mtu.to_be_bytes());
        ra.extend([3, 4, 64, 0xc0]);
        ra.extend(3600u32.to_be_bytes());
        ra.extend(1800u32.to_be_bytes());
        ra.extend([0; 4]);
        ra.extend("2001:db8::".parse::<Ipv6Addr>().unwrap().octets());
        send_to_raw(&raw, &ra, &all).unwrap();
    };
    let set = |key: &str, value| host.set(&format!("ipv6/conf/lan/{key}"), value);
    let get = |key: &str| host.get(&format!("ipv6/conf/lan/{key}"));
    for (key, value) in [
        ("hop_limit", 0),
        ("hop_limit", 256),
        ("mtu", 1279),
        ("mtu", 1501),
    ] {
        let path = format!("/proc/sys/net/ipv6/conf/lan/{key}");
        assert!(host.on(|| fs::write(path, value.to_string())).is_err());
    }
    set("mtu", 1420);
    set("hop_limit", 60);
    set("accept_ra_mtu", 0);
    set("use_tempaddr", 2);
    set("max_addresses", 1);
    eventually("link-local", || {
        ipv6_ready(&host, "lan", 1) && ipv6_ready(&router, "wan", 1)
    });
    advertise(61, 1400);
    eventually("RA", || get("hop_limit") == "61");
    assert_eq!(get("mtu"), "1420");
    assert_eq!(ipv6_addresses(&host, "lan").len(), 1);
    set("accept_ra_mtu", 1);
    set("max_addresses", 0);
    advertise(62, 1400);
    eventually("SLAAC", || ipv6_ready(&host, "lan", 3));
    advertise(63, 1400);
    eventually("updated hop limit", || get("hop_limit") == "63");
    assert_eq!(get("mtu"), "1400");
    let addrs = ipv6_addresses(&host, "lan");
    assert_eq!(addrs.len(), 3);
    assert!(addrs.iter().any(|a| a.1 & 0x100 != 0));
    let temporary = addrs.iter().find(|a| a.1 & 1 != 0).unwrap().0;
    router.address("wan", "2001:db8::42/64");
    eventually("the router's address", || ipv6_ready(&router, "wan", 2));
    let server = router.on(|| UdpSocket::bind("[2001:db8::42]:0").unwrap());
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    set_int(&server, IPV6, 51, 1).unwrap();
    let client = host.on(|| UdpSocket::bind("[::]:0").unwrap());
    client.connect(server.local_addr().unwrap()).unwrap();
    assert_eq!(client.local_addr().unwrap().ip(), temporary);
    assert_eq!(get_int(&client, IPV6, 24).unwrap(), 1400);
    for hops in [63, 47, 63] {
        if hops == 47 {
            set_int(&client, IPV6, 16, 47).unwrap();
        }
        client.send(b"hi").unwrap();
        let (_, limit, _) = told(&server, &mut [0; 2], IPV6, 52);
        assert_eq!(i32::from_ne_bytes(limit.try_into().unwrap()), hops);
        set_int(&client, IPV6, 16, -1).unwrap();
    }
    set("accept_ra", 0);
    advertise(64, 1300);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(get("hop_limit"), "63");
    assert_eq!(get("mtu"), "1400");
}
