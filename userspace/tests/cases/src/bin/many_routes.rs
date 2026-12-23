//! The routes that go with an interface or with its last address, when they are
//! thousands. A program that listens hears of the IPv6 ones, after the message
//! that the interface is down and before those about its addresses, and of no
//! IPv4 one but those that an address brought. A packet that took such a route
//! takes the next best one from some moment on and never again the old one, and
//! who keeps adding routes is refused once the interface is down.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use cases::fail;
use cases::identity::expect;
use cases::namespaces::must;
use cases::net::{recv, set_int, AF_INET, AF_INET6, IFF_UP, MSG_DONTWAIT, SOL_SOCKET};
use cases::netlink::*;
use cases::networks::*;

/// More than one step of the kernel takes, of each family.
const ROUTES: u32 = 1500;
const RTM_DELLINK: u16 = 17;
/// The groups of links, and of the addresses and routes of both families.
const ALL: u32 = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | 0x100 | 0x400;
const SO_RCVBUFFORCE: i32 = 33;
const ENETDOWN: i32 = 100;

/// What a message says: that `many` is down or gone, an address of a family
/// goes, or one of the routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Heard {
    Down,
    Gone,
    Address { v6: bool },
    Route { v6: bool },
}

fn main() {
    let machine = Machine::new();
    expect(machine.add("dummy", "other", &[], &[]), 0, "an interface");
    machine.raise("other");
    machine.address("other", "10.8.0.1/24");
    machine.route("default", "10.8.0.2");

    let heard = goes(&machine, "down", || machine.lower("many"));
    expect(heard[0], Heard::Down, "what comes first");
    routes_before_addresses(&heard);
    expect(machine.remove("many"), 0, "an interface that is down");

    let heard = goes(&machine, "deleted", || {
        expect(machine.remove("many"), 0, "an interface deleted");
    });
    expect(heard[0], Heard::Down, "what comes first");
    expect(heard.last(), Some(&Heard::Gone), "what comes last");
    routes_before_addresses(&heard);

    // An address goes when a program deletes it, or by itself when it ends.
    for ends in [false, true] {
        let heard = goes(&machine, "without an address", || {
            let body = ifaddrmsg(AF_INET as u8, 24, 0, machine.index("many"));
            let own: (_, &[u8]) = (IFA_LOCAL, &[10, 9, 0, 1]);
            if !ends {
                let code = machine.ask(RTM_DELADDR, 0, &body, &[own]);
                return expect(code, 0, "the last address");
            }
            // `struct ifa_cacheinfo`: preferred and valid for a second.
            let info = [1u32, 1, 0, 0].map(u32::to_ne_bytes).concat();
            let attributes = [own, (IFA_CACHEINFO, &info)];
            let code = machine.ask(RTM_NEWADDR, NLM_F_REPLACE, &body, &attributes);
            expect(code, 0, "the end of an address");
            eventually("the end of the routes", || {
                listed(&machine).iter().all(IpAddr::is_ipv6)
            });
        });
        expect(heard, vec![Heard::Address { v6: false }], "what is heard");
        expect(
            listed(&machine).len(),
            ROUTES as usize,
            "IPv6 routes that stay",
        );
        machine.lower("many");
        expect(listed(&machine).len(), 0, "routes in the end");
        expect(machine.remove("many"), 0, "an interface that is down");
    }

    refused(&machine);
}

fn routes_before_addresses(heard: &[Heard]) {
    let place = |what: Heard| move |it: &Heard| *it == what;
    let last = heard.iter().rposition(place(Heard::Route { v6: true }));
    let first = heard.iter().position(place(Heard::Address { v6: true }));
    let is_before = first.is_some() && last < first;
    expect(is_before, true, "the routes before the addresses");
}

fn destinations() -> impl Iterator<Item = IpAddr> {
    let v4 = (0..ROUTES).map(|n| Ipv4Addr::from(0x0a40_0000 + n).into());
    let v6 = (0..ROUTES).map(|n| Ipv6Addr::from((0xfd77 << 112) + u128::from(n)).into());
    v4.chain(v6)
}

/// Whether `to` is one of [`destinations`].
fn is_ours(to: &[u8]) -> bool {
    matches!(to, [10, 64, ..] | [0xfd, 0x77, ..])
}

/// The [`destinations`] that there are routes to.
fn listed(machine: &Machine) -> BTreeSet<IpAddr> {
    let request = Request::new(RTM_GETROUTE, NLM_F_DUMP, 5, &rtmsg(0, 0));
    let routes = dump(&machine.netlink, request, RTM_NEWROUTE, 5);
    let to = routes.iter().filter_map(|route| route.attr(12, RTA_DST));
    to.filter(|to| is_ours(to)).map(address).collect()
}

fn address(bytes: Vec<u8>) -> IpAddr {
    match <[u8; 4]>::try_from(&bytes[..]) {
        Ok(v4) => v4.into(),
        Err(_) => <[u8; 16]>::try_from(bytes).expect("an address").into(),
    }
}

/// Makes the interface `many` with an address of each family and all the
/// routes, has `change` take the IPv4 routes away at least, and returns what is
/// heard of it.
fn goes(machine: &Machine, what: &str, change: impl FnOnce()) -> Vec<Heard> {
    expect(machine.add("dummy", "many", &[], &[]), 0, "an interface");
    machine.raise("many");
    machine.address("many", "10.9.0.1/24");
    machine.address("many", "fd09::1/64");
    eventually("the addresses", || ipv6_ready(machine, "many", 2));
    machine.routes("many", destinations());
    let index = machine.index("many");
    expect(listed(machine), destinations().collect(), "the routes");

    let listener = machine.on(|| open(ALL));
    must(
        set_int(&listener, SOL_SOCKET, SO_RCVBUFFORCE, 64 << 20),
        "a buffer",
    );
    let asker = machine.on(|| open(0));
    let is_over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let looks = scope.spawn(|| look(&asker, index, &is_over));
        // Until it has looked at least once.
        std::thread::sleep(Duration::from_millis(20));
        change();
        is_over.store(true, Ordering::Relaxed);
        if let Err(why) = looks.join().unwrap() {
            fail(format!("{what}: {why}"));
        }
    });
    let left = listed(machine).into_iter().filter(|to| to.is_ipv4());
    expect(left.count(), 0, "IPv4 routes that stay");

    let mut heard = Vec::new();
    let mut routes = BTreeSet::new();
    let mut data = vec![0; 65536];
    while let Ok(length) = recv(&listener, &mut data, MSG_DONTWAIT) {
        for message in parse(&data[..length]) {
            let word = |at: usize| i32::from_ne_bytes(message.body[at..at + 4].try_into().unwrap());
            let v6 = message.body[0] == AF_INET6 as u8;
            heard.extend(match message.kind {
                RTM_NEWLINK if word(4) == index && word(8) as u32 & IFF_UP == 0 => {
                    Some(Heard::Down)
                }
                RTM_DELLINK if word(4) == index => Some(Heard::Gone),
                RTM_DELADDR if word(4) == index => Some(Heard::Address { v6 }),
                RTM_DELROUTE => {
                    let to = message.attr(12, RTA_DST).unwrap_or_default();
                    is_ours(&to).then(|| {
                        if !routes.insert(address(to)) {
                            fail(format!("{what}: a route goes twice"));
                        }
                        Heard::Route { v6 }
                    })
                }
                _ => None,
            });
        }
    }
    expect(
        routes.iter().any(IpAddr::is_ipv4),
        false,
        "IPv4 routes heard of",
    );
    if heard.contains(&Heard::Down) {
        expect(routes.len(), ROUTES as usize, "IPv6 routes heard of");
        expect(listed(machine).len(), 0, "routes that stay");
    }
    heard
}

/// Asks where packets to the destinations go, over and over until `is_over`:
/// out of interface `old`, and from some moment on out of another one.
fn look(asker: &OwnedFd, old: i32, is_over: &AtomicBool) -> Result<(), String> {
    let mut has_changed = false;
    let mut n = 0u32;
    loop {
        let is_last = is_over.load(Ordering::Relaxed);
        n = n.wrapping_mul(5).wrapping_add(3);
        let to = Ipv4Addr::from(0x0a40_0000 + n % ROUTES);
        Request::new(RTM_GETROUTE, 0, n, &rtmsg(AF_INET as u8, 32))
            .attr(RTA_DST, &to.octets())
            .send(asker);
        let answer = receive(asker).remove(0);
        if answer.kind != RTM_NEWROUTE {
            return Err(format!("no way to {to}: {}", answer.error().0));
        }
        let is_old = answer.attr(12, RTA_OIF).as_deref() == Some(&old.to_ne_bytes());
        if is_old && has_changed {
            return Err(format!("{to} is back where it was"));
        }
        has_changed |= !is_old;
        if is_last {
            return if is_old {
                Err(format!("{to} stays"))
            } else {
                Ok(())
            };
        }
    }
}

/// A thread adds routes as fast as it can while the interface goes down.
fn refused(machine: &Machine) {
    expect(machine.add("dummy", "many", &[], &[]), 0, "an interface");
    machine.raise("many");
    machine.routes("many", destinations());
    let index = machine.index("many").to_ne_bytes();
    let adder = machine.on(|| open(0));
    let has_begun = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let adds = scope.spawn(|| {
            for n in 0.. {
                let to = Ipv4Addr::from(0x0a41_0000 + n % 0x1_0000).octets();
                let mut body = rtmsg(AF_INET as u8, 32);
                (body[6], body[7]) = (RT_SCOPE_LINK, RTN_UNICAST);
                let flags = NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
                let request = Request::new(RTM_NEWROUTE, flags, n, &body);
                let request = request.attr(RTA_DST, &to).attr(RTA_OIF, &index);
                match ask(&adder, request, RTM_NEWROUTE, n) {
                    0 => has_begun.store(true, Ordering::Relaxed),
                    error => return error,
                }
            }
            0
        });
        eventually("a route", || has_begun.load(Ordering::Relaxed));
        machine.lower("many");
        expect(adds.join().unwrap(), -ENETDOWN, "a route that comes late");
    });
    let request = Request::new(RTM_GETROUTE, NLM_F_DUMP, 5, &rtmsg(0, 0));
    let routes = dump(&machine.netlink, request, RTM_NEWROUTE, 5);
    let through = |route: &&Message| route.attr(12, RTA_OIF).as_deref() == Some(&index[..]);
    expect(routes.iter().filter(through).count(), 0, "routes that stay");
}
