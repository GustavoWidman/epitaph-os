//! The routes the kernel adds with addresses: two interfaces in one subnet
//! each have theirs, for IPv4 and IPv6, link-local and multicast addresses
//! included. They keep them when the other interface loses its address or
//! goes down. The kernel's own `::1` brings no route to a subnet, unlike a
//! host address someone adds.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

use cases::identity::expect;
use cases::net::{set_opt, AF_INET, AF_INET6};
use cases::netlink::*;
use cases::networks::*;

const TABLE_LOCAL: u8 = 255;
const SO_BINDTODEVICE: i32 = 25;
const SOL_SOCKET: i32 = 1;

/// The subnets `table` has routes to, each with its interface, in order.
fn subnets(machine: &Machine, family: i32, table: u8) -> Vec<String> {
    let mut asked = route_dump();
    asked[0] = family as u8;
    let request = Request::new(RTM_GETROUTE, NLM_F_DUMP, 30, &asked);
    let mut lines: Vec<String> = dump(&machine.netlink, request, RTM_NEWROUTE, 30)
        .iter()
        .filter(|route| route.body[4] == table)
        // The local table names each address and broadcast address too.
        .filter(|route| table != TABLE_LOCAL || route.body[1] == 8 && family == AF_INET6)
        .map(|route| {
            let dst = route.attr(12, RTA_DST).expect("a destination");
            let dst: IpAddr = match <[u8; 4]>::try_from(&dst[..]) {
                Ok(v4) => Ipv4Addr::from(v4).into(),
                Err(_) => Ipv6Addr::from(<[u8; 16]>::try_from(&dst[..]).unwrap()).into(),
            };
            let oif = route.attr(12, RTA_OIF).expect("an interface");
            let oif = i32::from_ne_bytes(oif.try_into().unwrap());
            let name = ["lo", "one", "two"].into_iter().find(|name| {
                machine.names().iter().any(|n| n == name) && machine.index(name) == oif
            });
            format!("{dst}/{} {}", route.body[1], name.unwrap_or("?"))
        })
        .collect();
    lines.sort();
    lines
}

fn main() {
    let machine = Machine::new();
    expect(
        subnets(&machine, AF_INET6, RT_TABLE_MAIN),
        vec![],
        "the subnets of lo",
    );
    for (n, name) in [(1, "one"), (2, "two")] {
        let mac = [2, 0, 0, 0, 0, n];
        let made = machine.add("dummy", name, &[], &[(IFLA_ADDRESS, &mac)]);
        expect(made, 0, "a dummy");
        machine.raise(name);
        machine.address(name, &format!("10.6.0.{n}/24"));
        machine.address(name, &format!("fd06::{n}/64"));
    }
    let v4 = ["10.6.0.0/24 one", "10.6.0.0/24 two"];
    let v6 = [
        "fd06::/64 one",
        "fd06::/64 two",
        "fe80::/64 one",
        "fe80::/64 two",
    ];
    expect(
        subnets(&machine, AF_INET, RT_TABLE_MAIN),
        v4.map(String::from).into(),
        "IPv4",
    );
    expect(
        subnets(&machine, AF_INET6, RT_TABLE_MAIN),
        v6.map(String::from).into(),
        "IPv6",
    );
    expect(
        subnets(&machine, AF_INET6, TABLE_LOCAL),
        ["ff00::/8 one", "ff00::/8 two"].map(String::from).into(),
        "the groups",
    );

    // A socket bound to the second interface has a way to its neighbors.
    for (from, to) in [("[::]:0", "[fd06::9]:9"), ("0.0.0.0:0", "10.6.0.9:9")] {
        let connected = machine.on(|| {
            let socket = UdpSocket::bind(from).unwrap();
            set_opt(&socket, SOL_SOCKET, SO_BINDTODEVICE, b"two\0").unwrap();
            socket
                .connect(to)
                .map(|()| socket.local_addr().unwrap().ip())
        });
        let own = if to.starts_with('[') {
            "fd06::2"
        } else {
            "10.6.0.2"
        };
        expect(
            connected.unwrap(),
            own.parse().unwrap(),
            "the source address",
        );
    }

    let body = ifaddrmsg(AF_INET6 as u8, 64, 0, machine.index("one"));
    let gone = "fd06::1".parse::<Ipv6Addr>().unwrap().octets();
    expect(
        machine.ask(RTM_DELADDR, 0, &body, &[(IFA_LOCAL, &gone)]),
        0,
        "no address",
    );
    expect(
        subnets(&machine, AF_INET6, RT_TABLE_MAIN),
        v6[1..].iter().map(ToString::to_string).collect(),
        "IPv6 without an address",
    );
    machine.lower("one");
    expect(
        subnets(&machine, AF_INET6, RT_TABLE_MAIN),
        vec![v6[1].into(), v6[3].into()],
        "IPv6 of one interface",
    );
    expect(
        subnets(&machine, AF_INET, RT_TABLE_MAIN),
        vec![v4[1].into()],
        "IPv4 of one interface",
    );

    machine.address("lo", "fd07::7/128");
    let mut lines = subnets(&machine, AF_INET6, RT_TABLE_MAIN);
    lines.retain(|line| line.ends_with("lo"));
    expect(lines, vec!["fd07::7/128 lo".into()], "a host address");
}
