//! User-managed prefixes, IPv6 address preferences and temporary lifetimes.

use cases::{
    identity::expect,
    net::{get_opt, set_opt, AF_INET6},
    netlink::*,
    networks::*,
};
use std::net::{Ipv6Addr, UdpSocket};

const PREFS: i32 = 72;
const IPV6: i32 = 41;

fn chosen(m: &Machine, pref: i32) -> Ipv6Addr {
    m.on(|| {
        let socket = UdpSocket::bind("[::]:0").unwrap();
        assert_eq!(get_opt::<i32>(&socket, IPV6, PREFS).unwrap(), 0x500);
        assert_eq!(
            set_opt(&socket, IPV6, PREFS, &3i32)
                .unwrap_err()
                .raw_os_error(),
            Some(22)
        );
        set_opt(&socket, IPV6, PREFS, &pref).unwrap();
        socket.connect("[2001:db8::42]:80").unwrap();
        match socket.local_addr().unwrap().ip() {
            std::net::IpAddr::V6(addr) => addr,
            _ => unreachable!(),
        }
    })
}

fn main() {
    let m = Machine::new();
    let peer = Machine::new();
    m.join("lan", &peer, "peer");
    // Linux lets a second pass between two looks at its addresses, so one that
    // is deprecated for no longer than that may go without having been seen so.
    for (setting, value) in [
        ("accept_ra", 0),
        ("use_tempaddr", 2),
        ("temp_valid_lft", 5),
        ("temp_prefered_lft", 3),
        ("regen_min_advance", 1),
        ("regen_max_retry", 3),
        ("max_desync_factor", 0),
    ] {
        m.set(&format!("ipv6/conf/lan/{setting}"), value);
    }
    let stable: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let flags = 0x102u32.to_ne_bytes();
    let add = |len| {
        m.ask(
            RTM_NEWADDR,
            CREATE,
            &ifaddrmsg(AF_INET6 as u8, len, 0, m.index("lan")),
            &[(IFA_LOCAL, &stable.octets()), (8, &flags)],
        )
    };
    expect(add(63), -22, "mngtmpaddr outside a /64");
    expect(add(64), 0, "mngtmpaddr");
    let active = || {
        ipv6_addresses(&m, "lan")
            .into_iter()
            .filter(|a| a.1 & 0x61 == 1)
            .map(|a| a.0)
            .collect::<Vec<_>>()
    };
    eventually("temporary address", || active().len() == 1);
    let first = active()[0];
    assert!(ipv6_addresses(&m, "lan").contains(&(stable, 0x182)));
    assert_eq!(chosen(&m, 0x100), first);
    assert_eq!(chosen(&m, 2), stable);
    m.set("ipv6/conf/lan/use_tempaddr", 1);
    assert_eq!(chosen(&m, 0x100), stable);
    assert_eq!(chosen(&m, 1), first);
    eventually("a successor", || active().iter().any(|a| *a != first));
    eventually("deprecated", || {
        ipv6_addresses(&m, "lan")
            .iter()
            .any(|&(a, f)| a == first && f & 0x20 != 0)
    });
    eventually("expired", || {
        ipv6_addresses(&m, "lan").iter().all(|a| a.0 != first)
    });
    let body = ifaddrmsg(AF_INET6 as u8, 64, 0, m.index("lan"));
    expect(
        m.ask(RTM_DELADDR, 0, &body, &[(IFA_LOCAL, &stable.octets())]),
        0,
        "remove public address",
    );
    assert!(ipv6_addresses(&m, "lan")
        .iter()
        .all(|a| a.0.is_unicast_link_local()));

    // Equal ranks, including the common prefix capped at /64.
    m.address("lan", "2001:db8::1/64");
    m.address("lan", "2001:db8::2/64");
    assert_eq!(
        chosen(&m, 0x100),
        "2001:db8::2".parse::<Ipv6Addr>().unwrap()
    );
}
