//! What somebody set up in the network stands in the way of the next kernel,
//! and what this one started with does not.

use alloc::{string::String, vec::Vec};
use core::net::{IpAddr, Ipv4Addr};

use net::{
    conf::V6,
    nexthop::{Nexthop, Way},
    route::{table, Action, Insert, Kind, Prefix, Route, Rule},
};

use crate::{
    namespace::Net,
    netdev::{config::start, Address, Config, LOOPBACK},
    test::{check, TestResult},
};

const FAR: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

type Change = fn(&mut Config);

/// Each changes one thing, and gets one line.
const CHANGES: &[(&str, Change)] = &[
    (
        "the network interface lo has the address 198.51.100.7/24",
        |config| {
            let name = config.links[0].interface.name;
            let address = Address::permanent(LOOPBACK, name, FAR, 24);
            config.addresses.push(address);
        },
    ),
    (
        "the network interface lo lacks the address 127.0.0.1/8",
        |config| {
            config.addresses.retain(|it| !it.addr.is_ipv4());
        },
    ),
    (
        "somebody set up the network interface lo: flags",
        |config| {
            config.links[0].flags = 0;
        },
    ),
    (
        "somebody set up the network interface lo: MTU, group",
        |config| {
            config.links[0].mtu -= 1;
            config.links[0].group = 1;
        },
    ),
    (
        "somebody set up the network interface lo: alias",
        |config| {
            config.links[0].alias = (*b"home").into();
        },
    ),
    (
        "somebody set up the network interface lo: queue length",
        |config| {
            config.links[0].queue_len += 1;
        },
    ),
    (
        "somebody set up the network interface lo: settings",
        |config| {
            config.links[0].conf6.set(V6::HopLimit, 7);
        },
    ),
    ("somebody changed the routes of the network", |config| {
        let _ = config.routes.insert(to_far(), Insert::ADD);
    }),
    ("somebody changed the rules for routes", |config| {
        let rule = Rule::new(100, Action::Lookup(table::MAIN));
        config.routes.rules_mut(true).add(rule);
    }),
    ("somebody changed the rules for routes", |config| {
        let _ = config.routes.rules_mut(false).remove(|_| true);
    }),
    ("there are nexthop objects", |config| {
        let nexthop = Nexthop {
            id: 1,
            v6: false,
            protocol: 0,
            way: Way::Blackhole,
        };
        let _ = config.nexthops.insert(nexthop, true, false);
    }),
    ("the machine answers for neighbors", |config| {
        config.proxies.push((LOOPBACK, FAR));
    }),
    (
        "somebody changed the settings of all network interfaces",
        |config| {
            config.conf6.default.set(V6::HopLimit, 7);
        },
    ),
];

fn to_far() -> Route {
    let to = Prefix::masked(FAR, 24).expect("a prefix");
    Route {
        oif: LOOPBACK,
        ..Route::new(table::MAIN, to, Kind::Unicast)
    }
}

pub fn what_somebody_set_up_is_named() -> TestResult {
    check_lines("nobody set up", &start::changes(), &[])?;
    for &(line, change) in CHANGES {
        let mut config = (*Net::INITIAL.config()).clone();
        change(&mut config);
        check_lines(line, &config.changes(), &[line])?;
    }

    let lo = Net::INITIAL.config();
    let lo = &lo.links[0].interface;
    let set_handle = |handle| lo.discipline(0, |it| it.queue.handle = handle);
    set_handle(1 << 16);
    let lines = start::changes();
    set_handle(0);
    let queue = "the network interface lo has a queue of tc";
    check_lines("tc", &lines, &[queue])?;
    check_lines("nobody set up any more", &start::changes(), &[])
}

fn check_lines(what: &'static str, lines: &Vec<String>, wanted: &[&str]) -> TestResult {
    if lines != wanted {
        crate::log!(Error, "ktest: {what}: {lines:?}");
    }
    check(lines == wanted, what)
}
