//! Tentative addresses, netlink completion and a neighbor claiming the address.
use cases::{
    net::{AF_INET6, MSG_DONTWAIT},
    netlink::*,
    networks::*,
};
use std::net::Ipv6Addr;

fn main() {
    let m = Machine::new();
    let p = Machine::new();
    m.join("lan", &p, "peer");
    m.set("ipv6/conf/lan/accept_dad", 1);
    m.set("ipv6/conf/lan/dad_transmits", 1);
    let listener = m.on(|| open(0x100));
    let add = |n: u16, flags: u32| {
        let addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n);
        let body = ifaddrmsg(AF_INET6 as u8, 64, 0, m.index("lan"));
        assert_eq!(
            m.ask(
                RTM_NEWADDR,
                CREATE,
                &body,
                &[(IFA_LOCAL, &addr.octets()), (8, &flags.to_ne_bytes())]
            ),
            0
        );
        addr
    };
    let flags = |addr| {
        ipv6_addresses(&m, "lan")
            .into_iter()
            .find(|a| a.0 == addr)
            .unwrap()
            .1
    };
    let addr = add(1, 0);
    assert_eq!(flags(addr), 0xc0);
    eventually("DAD completion", || flags(addr) == 0x80);
    // What listeners hear of an address, up to the end of its probes. Linux
    // changes the flags of the address before it tells them.
    let events = |addr: Ipv6Addr| {
        let mut events = vec![];
        eventually("news of an address", || {
            while let Ok(msg) = hear(&listener, MSG_DONTWAIT) {
                for entry in parse(&msg.data) {
                    if entry.kind == RTM_NEWADDR
                        && entry.attr(8, IFA_ADDRESS) == Some(addr.octets().to_vec())
                    {
                        events.push(entry.body[2]);
                    }
                }
            }
            events.last().is_some_and(|flags| flags & 0x40 == 0)
        });
        events
    };
    assert_eq!(events(addr), [0xc0, 0x80]);
    p.address("peer", "fd00::2/64");
    let duplicate = add(2, 0);
    eventually("DAD failure", || flags(duplicate) == 0xc8);
    m.set("ipv6/conf/lan/dad_transmits", 0);
    let direct = add(3, 0);
    eventually("no probes", || flags(direct) == 0x80);
    assert_eq!(events(direct), [0xc0, 0x80]);
    m.set("ipv6/conf/lan/dad_transmits", 1);
    m.set("ipv6/conf/lan/accept_dad", 0);
    let direct = add(4, 0);
    eventually("DAD disabled", || flags(direct) == 0x80);
    assert_eq!(events(direct), [0xc0, 0x80]);
    let nodad = add(5, 2);
    eventually("explicit nodad", || flags(nodad) == 0x82);
    assert_eq!(events(nodad), [0x82]);
    m.set("ipv6/conf/lan/keep_addr_on_down", 1);
    m.lower("lan");
    assert_eq!(flags(addr), 0xc0);
    assert!(ipv6_addresses(&m, "lan")
        .iter()
        .all(|a| !a.0.is_unicast_link_local()));
    m.raise("lan");
    eventually("kept address", || flags(addr) == 0x80);
    m.set("ipv6/conf/lan/keep_addr_on_down", 0);
    m.lower("lan");
    assert!(ipv6_addresses(&m, "lan").is_empty());
}
