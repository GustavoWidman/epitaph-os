//! Whether addresses, routes, rules and neighbors name interfaces and nexthops
//! that there are, and have values that a kernel can work with.

use super::{each, exists, find, rising, Checked};
use crate::{
    parts::{
        Host, Interface, InterfaceAddress, Nexthop, NexthopMember, NexthopWay, Route, RouteHop,
        RoutePrefix, RouteRule, RouteWay, RuleMarks,
    },
    Error, Record,
};

const NO_INTERFACE: &str = "no such interface";
const TWO_FAMILIES: &str = "addresses of two families";
/// A name ends with a zero in `struct ifreq`.
const LONGEST_NAME: usize = 15;

pub fn check(record: &Record) -> Result<(), Error> {
    let on = |number| exists(&record.interfaces, number_of, number, NO_INTERFACE);
    each(&record.addresses, |address| {
        on(address.interface)?;
        check_address(address)
    })?;
    rising(&record.nexthops, |nexthop| nexthop.number)?;
    each(&record.nexthops, |nexthop| check_nexthop(record, nexthop))?;
    each(&record.routes, |route| check_route(record, route))?;
    each(&record.timed_routes, |timed| {
        check_route(record, &timed.route)
    })?;
    each(&record.rules, check_rule)?;
    each(&record.neighbors, |neighbor| on(neighbor.interface))
}

fn number_of(interface: &Interface) -> u32 {
    interface.number
}

fn is_v6(host: &Host) -> bool {
    matches!(host, Host::V6(_))
}

fn check_address(address: &InterfaceAddress) -> Checked {
    let is_v6 = is_v6(&address.host);
    let width = if is_v6 { 128 } else { 32 };
    if address.prefix_len > width {
        return Err("a prefix that is too long");
    }
    let is_other = |peer: &Host| self::is_v6(peer) != is_v6;
    if address.peer.as_ref().is_some_and(is_other)
        || is_v6 && address.broadcast.is_some()
        || !is_v6 && (address.temporary.is_some() || address.is_in_question)
    {
        return Err(TWO_FAMILIES);
    }
    check_name(&address.label.0)
}

fn check_name(name: &[u8]) -> Checked {
    match (1..=LONGEST_NAME).contains(&name.len()) {
        true => Ok(()),
        false => Err("a name that is too long or empty"),
    }
}

fn check_prefix(prefix: &RoutePrefix) -> Checked {
    let (bits, width) = match prefix.host {
        Host::V4(host) => (u128::from(u32::from_be_bytes(host)) << 96, 32),
        Host::V6(host) => (u128::from_be_bytes(host), 128),
    };
    if prefix.len > width {
        return Err("a prefix that is too long");
    }
    match bits.checked_shl(prefix.len.into()).unwrap_or(0) {
        0 => Ok(()),
        _ => Err("bits past the end of a prefix"),
    }
}

fn check_hop(record: &Record, hop: &RouteHop) -> Checked {
    if hop.weight == 0 {
        return Err("a hop that nothing goes by");
    }
    match hop.interface {
        0 => Ok(()),
        number => exists(&record.interfaces, number_of, number, NO_INTERFACE),
    }
}

fn check_route(record: &Record, route: &Route) -> Checked {
    check_prefix(&route.to)?;
    if !(1..=Route::LAST_KIND).contains(&route.kind) {
        return Err("of no kind that there is");
    }
    let is_other = |source: &Host| is_v6(source) != is_v6(&route.to.host);
    if route.source.as_ref().is_some_and(is_other) {
        return Err(TWO_FAMILIES);
    }
    match &route.way {
        RouteWay::Hops(hops) if hops.is_empty() => Err("no way to go"),
        RouteWay::Hops(hops) => hops.iter().try_for_each(|hop| check_hop(record, hop)),
        RouteWay::Nexthop(number) => {
            let number_of = |nexthop: &Nexthop| nexthop.number;
            exists(&record.nexthops, number_of, *number, "no such nexthop")
        }
    }
}

fn check_nexthop(record: &Record, nexthop: &Nexthop) -> Checked {
    let members = match &nexthop.way {
        NexthopWay::Hop(hop) => return check_hop(record, hop),
        NexthopWay::Nowhere => return Ok(()),
        NexthopWay::Group(members) if members.is_empty() => return Err("a group of none"),
        NexthopWay::Group(members) => members,
    };
    let check_member = |member: &NexthopMember| {
        let number_of = |nexthop: &Nexthop| nexthop.number;
        let found = find(&record.nexthops, number_of, member.nexthop);
        match found.ok_or("no such nexthop")?.way {
            _ if member.weight == 0 => Err("a hop that nothing goes by"),
            NexthopWay::Group(_) => Err("a group in a group"),
            NexthopWay::Nowhere if members.len() > 1 => Err("one of a group that leads nowhere"),
            NexthopWay::Nowhere | NexthopWay::Hop(_) => Ok(()),
        }
    };
    members.iter().try_for_each(check_member)
}

fn check_rule(rule: &RouteRule) -> Checked {
    let is_other = |at: &RoutePrefix| is_v6(&at.host) != rule.marks.contains(RuleMarks::V6);
    for prefix in rule.from.iter().chain(&rule.to) {
        check_prefix(prefix)?;
        if is_other(prefix) {
            return Err(TWO_FAMILIES);
        }
    }
    let mut names = rule.comes_by.iter().chain(&rule.leaves_by);
    names.try_for_each(|name| check_name(&name.0))
}
