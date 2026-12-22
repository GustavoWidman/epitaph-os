//! Subnet-router anycast membership, routes and neighbor discovery.
use std::{
    fs,
    net::{Ipv6Addr, UdpSocket},
    time::Duration,
};

use cases::{identity::expect, net::AF_INET6, netlink::*, networks::*};

fn memberships(router: &Machine, users: usize) -> bool {
    let index = router.index("lan");
    let file = router.on(|| fs::read_to_string("/proc/net/anycast6").unwrap());
    let mut entries = Vec::new();
    for line in file.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields[1] == "lan" {
            entries.push((fields[2], fields[3].parse::<usize>().unwrap()));
        }
    }
    entries.sort();
    let expected = if users == 0 {
        vec![]
    } else {
        vec![
            ("fd010000000000000000000000000000", users),
            ("fe800000000000000000000000000000", 1),
        ]
    };
    if entries != expected {
        return false;
    }
    let mut body = route_dump();
    body[0] = AF_INET6 as u8;
    let request = Request::new(RTM_GETROUTE, NLM_F_DUMP, 30, &body);
    let mut routes = vec![];
    for route in dump(&router.netlink, request, RTM_NEWROUTE, 30) {
        if route.body[7] == 4
            && route.attr(12, RTA_OIF).as_deref() == Some(&index.to_ne_bytes()[..])
        {
            assert_eq!((route.body[1], route.body[4], route.body[5]), (128, 255, 2));
            if let Some(metric) = route.attr(12, RTA_PRIORITY) {
                assert_eq!(metric, 0u32.to_ne_bytes());
            }
            let addr = route.attr(12, RTA_DST).unwrap();
            routes.push(Ipv6Addr::from(<[u8; 16]>::try_from(&addr[..]).unwrap()).to_string());
        }
    }
    routes.sort();
    routes
        == if users == 0 {
            Vec::<String>::new()
        } else {
            vec!["fd01::".into(), "fe80::".into()]
        }
}

fn main() {
    let router = Machine::new();
    let peer = Machine::new();
    router.join("lan", &peer, "host");
    peer.address("host", "fd01::9/64");
    router.address("lan", "fd01::1/64");
    router.address("lan", "fd02::1/127");
    // Linux joins twice for an address that it finishes after this setting.
    eventually("addresses", || ipv6_ready(&router, "lan", 3));
    assert!(memberships(&router, 0));
    router.set("ipv6/conf/lan/forwarding", 1);
    eventually("anycast routes", || memberships(&router, 1));
    router.address("lan", "fd01::2/64");
    eventually("two users", || memberships(&router, 2));
    let server = router.on(|| UdpSocket::bind("[::]:0").unwrap());
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let client = peer.on(|| UdpSocket::bind("[fd01::9]:0").unwrap());
    client
        .send_to(
            b"hello",
            (
                "fd01::".parse::<Ipv6Addr>().unwrap(),
                server.local_addr().unwrap().port(),
            ),
        )
        .unwrap();
    let mut bytes = [0; 5];
    assert_eq!(server.recv(&mut bytes).unwrap(), 5);
    assert_eq!(&bytes, b"hello");
    let body = ifaddrmsg(AF_INET6 as u8, 64, 0, router.index("lan"));
    let addr = "fd01::1".parse::<Ipv6Addr>().unwrap().octets();
    expect(
        router.ask(RTM_DELADDR, 0, &body, &[(IFA_LOCAL, &addr)]),
        0,
        "remove one address",
    );
    assert!(memberships(&router, 1));
    router.set("ipv6/conf/lan/forwarding", 0);
    assert!(memberships(&router, 0));
}
