//! The addresses, routes, rules, nexthops and neighbors in the record. The
//! kernel makes some of them itself; those are in it as well, so that nothing
//! comes out in another order or with another end.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{
        of_net, Interface as Left, InterfaceAddress, InterfaceMarks, Neighbor, NeighborIs,
        Nexthop as LeftNexthop, NexthopMember, NexthopWay, Route as LeftRoute, RouteHop,
        RoutePrefix, RouteRule, RouteWay, Routing, RuleAction, RuleMarks, TemporaryAddress,
        TimedRoute,
    },
    Bytes, Record,
};
use net::{
    neighbor::{Neighbor as Entry, State},
    nexthop::{Member, Nexthop, Nexthops, Way},
    pieces::Pieces,
    route::{
        Action, Hop, Interface as Named, Kind as RouteKind, Preference, Prefix, Route, Rule, Rules,
        Tables,
    },
    wire::ethernet::Mac,
    Instant,
};

use super::{
    super::{dad::Dad, temporary::Temporary, Address, Change, Config, Draft, Effect, Link, Name},
    What, LOOPBACK,
};
use crate::{
    inet::{
        self,
        record::{host, host_again},
    },
    kexec::memory::{bytes_of, gather, join, list_from, list_of, make_room, push},
    namespace::Net,
    netdev::{flags, links, neighbor, qdisc},
};

/// The checks of a record let those kinds of a route through that a kernel
/// knows, and no others.
const _: () = {
    let mut kind = 0;
    while kind <= LeftRoute::LAST_KIND + 1 {
        let is_one = 1 <= kind && kind <= LeftRoute::LAST_KIND;
        assert!(RouteKind::from_rtm(kind).is_some() == is_one);
        kind += 1;
    }
};

/// All that the record has of them in a namespace, in its order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub addresses: Vec<InterfaceAddress>,
    pub routing: Routing,
    pub nexthops: Vec<LeftNexthop>,
    pub routes: Vec<LeftRoute>,
    pub timed_routes: Vec<TimedRoute>,
    pub rules: Vec<RouteRule>,
    pub neighbors: Vec<Neighbor>,
}

impl Paths {
    pub fn add_to(self, record: &mut Record) -> Result<(), Errno> {
        let Self {
            addresses,
            routing,
            nexthops,
            routes,
            timed_routes,
            rules,
            neighbors,
        } = self;
        push(&mut record.routing, routing)?;
        join(&mut record.addresses, addresses)?;
        join(&mut record.nexthops, nexthops)?;
        join(&mut record.routes, routes)?;
        join(&mut record.timed_routes, timed_routes)?;
        join(&mut record.rules, rules)?;
        join(&mut record.neighbors, neighbors)
    }
}

/// What `net`, which has this `number`, has of them.
pub fn recorded(net: &Net, number: u32) -> Result<Paths, Errno> {
    let config = loop {
        net.finish_sweeps();
        let config = net.config();
        // An address or a route that ended meanwhile may have begun another
        // sweep. Nothing adds any while programs and cards are at rest, so there
        // are only so many.
        if config.routes.are_settled() {
            break config;
        }
    };
    let mut paths = config.recorded_paths(number)?;
    let mut entries = Vec::new();
    gather(&mut entries, |take| {
        neighbor::each(net, |entry| {
            if neighbor_left(entry, number).is_some() {
                take(entry);
            }
        });
    })?;
    entries.sort_unstable_by_key(|entry| entry.key);
    make_room(&mut paths.neighbors, entries.len())?;
    let set = entries
        .iter()
        .filter_map(|entry| neighbor_left(entry, number));
    paths.neighbors.extend(set);
    Ok(paths)
}

/// The neighbor, if somebody set it.
fn neighbor_left(entry: &Entry, net: u32) -> Option<Neighbor> {
    let mac = entry.mac?.0;
    let is = match entry.state {
        State::Permanent => NeighborIs::Permanent(mac),
        State::NoArp => NeighborIs::NoArp(mac),
        State::Incomplete
        | State::Reachable
        | State::Stale
        | State::Delay
        | State::Probe
        | State::Failed => return None,
    };
    Some(Neighbor {
        net,
        interface: entry.key.ifindex,
        host: host(entry.key.addr),
        is,
    })
}

/// What `make` makes of all that `walk` offers, which goes on for as long as it
/// gets `true`. It offers the same twice.
fn list_from_walk<T, L>(
    walk: impl Fn(&mut dyn FnMut(&T) -> bool),
    make: impl Fn(&T) -> Result<L, Errno>,
) -> Result<Vec<L>, Errno> {
    let mut count = 0;
    walk(&mut |_| {
        count += 1;
        true
    });
    let mut list = list_of(count)?;
    let mut made = Ok(());
    walk(&mut |one| {
        made = make(one).map(|one| list.push(one));
        made.is_ok()
    });
    made.map(|()| list)
}

impl Config {
    /// [`recorded`] of what is in the configuration.
    pub(crate) fn recorded_paths(&self, net: u32) -> Result<Paths, Errno> {
        let routes = |take: &mut dyn FnMut(&Route) -> bool| {
            self.routes.walk(take);
        };
        let nexthops = |take: &mut dyn FnMut(&Nexthop) -> bool| {
            self.nexthops.each(0, take);
        };
        let rules = [false, true].into_iter().flat_map(|v6| {
            let rules = self.routes.rules(v6).iter();
            rules.map(move |rule| (v6, rule))
        });
        Ok(Paths {
            addresses: list_from(self.addresses.iter(), |address| address_left(address, net))?,
            routing: Routing {
                net,
                last_nexthop: self.nexthops.last_id(),
            },
            nexthops: list_from_walk(nexthops, |nexthop| nexthop_left(nexthop, net))?,
            routes: list_from_walk(routes, |route| route_left(route, net))?,
            timed_routes: list_from(self.timed_routes.iter(), |(route, until)| {
                Ok(TimedRoute {
                    route: route_left(route, net)?,
                    until: until.map(Instant::nanos),
                })
            })?,
            rules: list_from(rules, |(v6, rule)| rule_left(v6, rule, net))?,
            neighbors: list_from(self.proxies.iter(), |&(interface, addr)| {
                Ok(Neighbor {
                    net,
                    interface,
                    host: host(addr),
                    is: NeighborIs::AnsweredFor,
                })
            })?,
        })
    }
}

/// Has `net` send packets as the one with this `number` did under the last
/// kernel, by the interfaces that are there, and brings up those that were.
pub fn go_on(record: &Record, net: &Net, number: u32) -> Result<(), Errno> {
    net.change(|draft| {
        draft.take_paths_again(record, number)?;
        // One that was down may be gone, which somebody else tells of.
        let links = draft.config().links.iter();
        let height = |link: &Link| (links::height(&link.interface), link.index());
        let mut there: Vec<_> = links.map(height).collect();
        // One finds those below it as they stay.
        there.sort_unstable();
        let all = of_net(&record.interfaces, number);
        for (_, index) in there {
            if let Ok(at) = all.binary_search_by_key(&index, |left| left.number) {
                draft.raise_again(record, &all[at])?;
            }
        }
        Ok::<_, Errno>(())
    })?;
    // What was learned of destinations is by other routes.
    inet::routes_changed(net);
    for left in of_net(&record.neighbors, number) {
        let (mac, state) = match left.is {
            NeighborIs::Permanent(mac) => (mac, State::Permanent),
            NeighborIs::NoArp(mac) => (mac, State::NoArp),
            NeighborIs::AnsweredFor => continue,
        };
        if let Some(link) = net.config().link(left.interface) {
            let addr = host_again(&left.host);
            neighbor::set(&link.interface, addr, Mac(mac), state);
        }
    }
    Ok(())
}

impl Draft {
    /// Has the addresses, routes, rules, nexthops and proxies be those of
    /// namespace `net` in `record`, and no others, but for what is of an
    /// interface that is gone.
    pub(crate) fn take_paths_again(&mut self, record: &Record, net: u32) -> Result<(), Errno> {
        let config = &mut self.config;
        let is_there = |index: u32| config.link(index).is_some();

        let nexthops = of_net(&record.nexthops, net).iter().map(nexthop_again);
        let nexthops: Result<Vec<_>, _> = nexthops.collect();
        let last = of_net(&record.routing, net).first();
        let last = last.map_or(0, |all| all.last_nexthop);
        let nexthops = Nexthops::from_list(&nexthops?, last).map_err(|_| Errno::EINVAL)?;
        let route_again = |left: &LeftRoute| route_again(left, &nexthops);
        // One with several ways stays for the others.
        let leads = |route: &Route| {
            let mut hops = route.hops();
            hops.any(|hop| hop.oif == 0 || is_there(hop.oif))
        };

        let mut routes = Tables::new();
        for left in of_net(&record.routes, net) {
            let route = route_again(left)?;
            if leads(&route) {
                routes.put_back(route);
            }
        }
        for v6 in [false, true] {
            let of_family = |rule: &&RouteRule| rule.marks.contains(RuleMarks::V6) == v6;
            let rules = of_net(&record.rules, net).iter();
            let rules = rules.filter(of_family).map(rule_again);
            let rules: Vec<Rule> = rules.collect::<Result<_, _>>()?;
            *routes.rules_mut(v6) = Rules::from_list(v6, rules.into_iter());
        }

        let mut timed = Pieces::new();
        for left in of_net(&record.timed_routes, net) {
            let route = route_again(&left.route)?;
            if leads(&route) {
                timed.push((route, left.until.map(Instant)));
            }
        }

        let mut addresses = Pieces::new();
        for left in of_net(&record.addresses, net) {
            let Some(link) = config.link(left.interface) else {
                continue;
            };
            let mut address = address_again(left)?;
            if left.is_in_question {
                let all = &config.conf6.all;
                address.dad = Some(Dad::schedule(all, link, address.flags));
            }
            addresses.push(address);
        }
        let proxies = of_net(&record.neighbors, net).iter().filter(|left| {
            let is_proxy = matches!(left.is, NeighborIs::AnsweredFor);
            is_proxy && is_there(left.interface)
        });
        let proxies = proxies.map(|left| (left.interface, host_again(&left.host)));
        config.proxies = proxies.collect();
        config.addresses = addresses;
        config.timed_routes = timed;
        config.nexthops = nexthops;
        config.routes = routes;
        self.resolve_rules();
        self.dirty = true;
        Ok(())
    }

    /// Has the link of `left` be up or not, with the addresses and routes that
    /// are there: it gets no others for that. A card that was up once has its
    /// queues while it is down.
    pub fn raise_again(&mut self, record: &Record, left: &Left) -> Result<(), Errno> {
        let index = left.number;
        let is_up = left.marks.contains(InterfaceMarks::UP);
        let link = self.link_mut(index)?;
        link.flags = match is_up {
            true => link.flags | flags::UP,
            false => link.flags & !flags::UP,
        };
        let interface = link.interface.clone();
        let queues = of_net(&record.transmit_queues, left.net);
        let from = queues.partition_point(|queue| queue.interface < index);
        let queues = &queues[from..];
        let own = queues.partition_point(|queue| queue.interface == index);
        if own != 0 {
            qdisc::record::take_again(&interface, &queues[..own])?;
        } else if !left.marks.contains(InterfaceMarks::AWAITS_QUEUES) {
            interface.attach_queues(link.queue_len)?;
        }
        let asks_routers = is_up && index != LOOPBACK && !link.conf6.disabled();
        if is_up && matches!(interface.what(), What::Wireguard(_)) {
            self.tunnels.push((interface.clone(), true));
        }
        // Which tells the card what to receive as well.
        self.tell(Change::Link(index));
        self.effects
            .push_back(Effect::GoOn(interface.clone(), is_up));
        // What routers said meanwhile is lost.
        if asks_routers {
            self.effects.push_back(Effect::SolicitRouters(interface));
        }
        Ok(())
    }
}

fn address_left(address: &Address, net: u32) -> Result<InterfaceAddress, Errno> {
    let Address {
        ifindex,
        addr,
        prefix_len,
        peer,
        broadcast,
        label,
        scope,
        flags,
        protocol,
        metric,
        valid_until,
        preferred_until,
        temporary,
        dad,
        attempt,
    } = address;
    Ok(InterfaceAddress {
        net,
        interface: *ifindex,
        host: host(*addr),
        prefix_len: *prefix_len,
        peer: peer.map(host),
        broadcast: broadcast.map(|addr| addr.octets()),
        label: bytes_of(label.as_bytes())?,
        scope: *scope,
        flags: *flags,
        protocol: *protocol,
        metric: *metric,
        valid_until: valid_until.map(Instant::nanos),
        preferred_until: preferred_until.map(Instant::nanos),
        temporary: temporary.as_ref().map(Temporary::recorded),
        attempt: *attempt,
        is_in_question: dad.is_some(),
    })
}

/// All but the question whether another machine has it.
fn address_again(left: &InterfaceAddress) -> Result<Address, Errno> {
    let InterfaceAddress {
        net: _,
        interface,
        host,
        prefix_len,
        peer,
        broadcast,
        label,
        scope,
        flags,
        protocol,
        metric,
        valid_until,
        preferred_until,
        temporary,
        attempt,
        is_in_question: _,
    } = left;
    Ok(Address {
        ifindex: *interface,
        addr: host_again(host),
        prefix_len: *prefix_len,
        peer: peer.as_ref().map(host_again),
        broadcast: broadcast.map(Into::into),
        label: Name::new(&label.0).ok_or(Errno::EINVAL)?,
        scope: *scope,
        flags: *flags,
        protocol: *protocol,
        metric: *metric,
        valid_until: valid_until.map(Instant),
        preferred_until: preferred_until.map(Instant),
        temporary: temporary.as_ref().map(Temporary::again),
        dad: None,
        attempt: *attempt,
    })
}

impl Temporary {
    fn recorded(&self) -> TemporaryAddress {
        let Self {
            public,
            created,
            regenerate,
        } = self;
        TemporaryAddress {
            public: public.octets(),
            created: created.nanos(),
            replaced_at: regenerate.map(Instant::nanos),
        }
    }

    fn again(left: &TemporaryAddress) -> Self {
        let TemporaryAddress {
            public,
            created,
            replaced_at,
        } = left;
        Self {
            public: (*public).into(),
            created: Instant(*created),
            regenerate: replaced_at.map(Instant),
        }
    }
}

fn prefix_left(prefix: Prefix) -> RoutePrefix {
    RoutePrefix {
        host: host(prefix.addr()),
        len: prefix.len(),
    }
}

fn prefix_again(left: &RoutePrefix) -> Result<Prefix, Errno> {
    Prefix::new(host_again(&left.host), left.len).ok_or(Errno::EINVAL)
}

fn hop_left(hop: Hop) -> RouteHop {
    let Hop {
        gateway,
        oif,
        onlink,
        weight,
    } = hop;
    RouteHop {
        gateway: gateway.map(host),
        interface: oif,
        is_on_link: onlink,
        weight,
    }
}

fn hop_again(left: &RouteHop) -> Hop {
    let RouteHop {
        gateway,
        interface,
        is_on_link,
        weight,
    } = left;
    Hop {
        gateway: gateway.as_ref().map(host_again),
        oif: *interface,
        onlink: *is_on_link,
        weight: *weight,
    }
}

fn route_left(route: &Route, net: u32) -> Result<LeftRoute, Errno> {
    let Route {
        table,
        dst,
        kind,
        tos,
        // The hops are from these, or the nexthop has them.
        gateway: _,
        oif: _,
        onlink: _,
        extra: _,
        prefsrc,
        metric,
        protocol,
        scope,
    } = route;
    let metrics = route.metrics();
    Ok(LeftRoute {
        net,
        table: *table,
        to: prefix_left(*dst),
        kind: kind.rtm(),
        type_of_service: *tos,
        way: match route.nexthop() {
            0 => RouteWay::Hops(list_from(route.hops(), |hop| Ok(hop_left(hop)))?),
            id => RouteWay::Nexthop(id),
        },
        source: prefsrc.map(host),
        metric: *metric,
        protocol: *protocol,
        scope: *scope,
        preference: route.preference().value(),
        metrics: metrics
            .iter()
            .any(|&metric| metric != 0)
            .then_some(*metrics),
    })
}

fn route_again(left: &LeftRoute, nexthops: &Nexthops) -> Result<Route, Errno> {
    let LeftRoute {
        net: _,
        table,
        to,
        kind,
        type_of_service,
        way,
        source,
        metric,
        protocol,
        scope,
        preference,
        metrics,
    } = left;
    let kind = RouteKind::from_rtm(*kind).ok_or(Errno::EINVAL)?;
    let mut route = Route {
        tos: *type_of_service,
        prefsrc: source.as_ref().map(host_again),
        metric: *metric,
        protocol: *protocol,
        scope: *scope,
        ..Route::new(*table, prefix_again(to)?, kind)
    };
    match way {
        RouteWay::Hops(hops) => {
            let hops: Vec<Hop> = hops.iter().map(hop_again).collect();
            if hops.is_empty() {
                return Err(Errno::EINVAL);
            }
            route.set_hops(&hops);
        }
        RouteWay::Nexthop(id) => {
            let leads = nexthops.leads(*id).ok_or(Errno::EINVAL)?;
            route.follow(*id, leads, LOOPBACK);
        }
    }
    route.set_preference(Preference::from_value(*preference));
    if let Some(metrics) = metrics {
        route.set_metrics(*metrics);
    }
    Ok(route)
}

fn nexthop_left(nexthop: &Nexthop, net: u32) -> Result<LeftNexthop, Errno> {
    let Nexthop {
        id,
        v6,
        protocol,
        way,
    } = nexthop;
    let member = |member: &Member| {
        Ok(NexthopMember {
            nexthop: member.id,
            weight: member.weight,
        })
    };
    Ok(LeftNexthop {
        net,
        number: *id,
        is_v6: *v6,
        protocol: *protocol,
        way: match way {
            Way::Hop(hop) => NexthopWay::Hop(hop_left(*hop)),
            Way::Blackhole => NexthopWay::Nowhere,
            Way::Group(members) => NexthopWay::Group(list_from(members.iter(), member)?),
        },
    })
}

fn nexthop_again(left: &LeftNexthop) -> Result<Nexthop, Errno> {
    let LeftNexthop {
        net: _,
        number,
        is_v6,
        protocol,
        way,
    } = left;
    let member = |member: &NexthopMember| Member {
        id: member.nexthop,
        weight: member.weight,
    };
    Ok(Nexthop {
        id: *number,
        v6: *is_v6,
        protocol: *protocol,
        way: match way {
            NexthopWay::Hop(hop) => Way::Hop(hop_again(hop)),
            NexthopWay::Nowhere => Way::Blackhole,
            NexthopWay::Group(members) => {
                let members: Vec<Member> = members.iter().map(member).collect();
                Way::Group(Arc::from(members))
            }
        },
    })
}

fn rule_left(v6: bool, rule: &Rule, net: u32) -> Result<RouteRule, Errno> {
    let Rule {
        priority,
        src,
        dst,
        iif,
        oif,
        tos,
        mark,
        mask,
        uids,
        ip_protocol,
        sports,
        dports,
        invert,
        action,
        suppress_prefix,
        protocol,
    } = rule;
    let name = |named: &Option<Named>| -> Result<Option<Bytes>, Errno> {
        let Some(Named { name, .. }) = named else {
            return Ok(None);
        };
        let len = name.iter().position(|&byte| byte == 0);
        bytes_of(&name[..len.unwrap_or(name.len())]).map(Some)
    };
    let mut marks = RuleMarks::default();
    if v6 {
        marks = marks.with(RuleMarks::V6);
    }
    if *invert {
        marks = marks.with(RuleMarks::IS_INVERTED);
    }
    Ok(RouteRule {
        net,
        priority: *priority,
        from: src.map(prefix_left),
        to: dst.map(prefix_left),
        comes_by: name(iif)?,
        leaves_by: name(oif)?,
        type_of_service: *tos,
        mark: *mark,
        mask: *mask,
        users: uids.map(<[_; 2]>::from),
        transport: *ip_protocol,
        source_ports: sports.map(<[_; 2]>::from),
        ports: dports.map(<[_; 2]>::from),
        marks,
        action: match *action {
            Action::Lookup(table) => RuleAction::Lookup(table),
            Action::Goto(priority) => RuleAction::Goto(priority),
            Action::Nop => RuleAction::Nothing,
            Action::Blackhole => RuleAction::Drop,
            Action::Unreachable => RuleAction::Unreachable,
            Action::Prohibit => RuleAction::Prohibit,
        },
        passes_over: *suppress_prefix,
        protocol: *protocol,
    })
}

/// The rule, whose interfaces nobody has looked for.
fn rule_again(left: &RouteRule) -> Result<Rule, Errno> {
    let RouteRule {
        net: _,
        priority,
        from,
        to,
        comes_by,
        leaves_by,
        type_of_service,
        mark,
        mask,
        users,
        transport,
        source_ports,
        ports,
        marks,
        action,
        passes_over,
        protocol,
    } = left;
    let prefix = |left: &Option<RoutePrefix>| left.as_ref().map(prefix_again).transpose();
    let named = |left: &Option<Bytes>| -> Result<Option<Named>, Errno> {
        let Some(name) = left else {
            return Ok(None);
        };
        let name = Name::new(&name.0).ok_or(Errno::EINVAL)?.padded();
        Ok(Some(Named { name, index: 0 }))
    };
    Ok(Rule {
        priority: *priority,
        src: prefix(from)?,
        dst: prefix(to)?,
        iif: named(comes_by)?,
        oif: named(leaves_by)?,
        tos: *type_of_service,
        mark: *mark,
        mask: *mask,
        uids: users.map(Into::into),
        ip_protocol: *transport,
        sports: source_ports.map(Into::into),
        dports: ports.map(Into::into),
        invert: marks.contains(RuleMarks::IS_INVERTED),
        action: match *action {
            RuleAction::Lookup(table) => Action::Lookup(table),
            RuleAction::Goto(priority) => Action::Goto(priority),
            RuleAction::Nothing => Action::Nop,
            RuleAction::Drop => Action::Blackhole,
            RuleAction::Unreachable => Action::Unreachable,
            RuleAction::Prohibit => Action::Prohibit,
        },
        suppress_prefix: *passes_over,
        protocol: *protocol,
    })
}
