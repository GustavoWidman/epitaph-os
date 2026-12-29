//! Interfaces that somebody made of others or of nothing, in the record of the
//! programs that the next kernel goes on with: bridges, VLANs, `macvlan`,
//! `veth` and `dummy`. Each stands on the one that it stood on, which has to be
//! there first: so they come once all cards have. The two ends of a `veth` come
//! together.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to see to it here.

use alloc::{sync::Arc, vec::Vec};
use core::{mem, sync::atomic::Ordering};

use abi::Errno;
use handover::{
    parts::{
        of_net, Bridge, BridgePort, BridgeStations, Interface as Left, InterfacePlace, Macvlan,
        MadeInterface, MadeOf, Vlan,
    },
    Record, Why,
};
use net::wire::ethernet::Mac;

use super::{
    bridge,
    config::Link,
    dummy, known,
    links::{self, Joined, Upper, Wanted},
    macvlan, veth, vlan, Port, What,
};
use crate::{
    kexec::{
        memory::{join, push},
        number_of,
        programs::refused,
    },
    log,
    namespace::{Net, NetNs},
};

/// What a namespace has of them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Made {
    pub interfaces: Vec<MadeInterface>,
    pub ports: Vec<BridgePort>,
    pub stations: Vec<BridgeStations>,
}

impl Made {
    pub fn add_to(self, record: &mut Record) -> Result<(), Errno> {
        let Self {
            interfaces,
            ports,
            stations,
        } = self;
        join(&mut record.made_interfaces, interfaces)?;
        join(&mut record.bridge_ports, ports)?;
        join(&mut record.bridge_stations, stations)
    }
}

/// What `net` has of them, whose number is `number`. All are in `nets`.
pub fn recorded(net: &Net, number: u32, nets: &[(u32, NetNs)]) -> Result<Made, Errno> {
    let mut made = Made::default();
    for link in net.config().links.iter() {
        let index = link.index();
        let is = match link.interface.what() {
            What::Dummy => MadeOf::Nothing,
            What::Vlan(vlan) => MadeOf::Vlan(vlan.recorded(nets)?),
            What::Macvlan(own) => MadeOf::Macvlan(Macvlan {
                lower: place_of(&own.lower, nets, LOWER)?,
                mode: own.mode(),
            }),
            What::Bridge(bridge) => {
                let (own, ports) = bridge.recorded(number, index)?;
                join(&mut made.ports, ports)?;
                join(&mut made.stations, bridge.recorded_stations(number, index)?)?;
                MadeOf::Bridge(own)
            }
            What::Veth => {
                let other = link.interface.port.peer().ok_or(Errno::ENODEV)?;
                MadeOf::Veth(place_of(&other, nets, OTHER_END)?)
            }
            What::Card | What::Tun(_) | What::Tunnel(_) | What::Wireguard(_) => continue,
        };
        let interface = MadeInterface {
            net: number,
            interface: index,
            address: link.interface.mac.0,
            has_carrier: link.interface.carrier(),
            is,
        };
        push(&mut made.interfaces, interface)?;
    }
    Ok(made)
}

/// Why an interface keeps the next kernel from taking over whose lower one or
/// other end is nowhere in the record.
const LOWER: &str = "an interface on one in a network namespace that does not go on";
const OTHER_END: &str = "a veth with an end in a network namespace that does not go on";

/// Where the interface of `port` is; `why` says what it is if that is nowhere.
fn place_of(port: &Port, nets: &[(u32, NetNs)], why: &str) -> Result<InterfacePlace, Errno> {
    let place = port.place().ok_or(Errno::ENODEV)?;
    let net = number_of(&place.net, nets).ok_or_else(|| refused(&why))?;
    Ok(InterfacePlace {
        net,
        interface: place.index,
    })
}

impl vlan::Vlan {
    fn recorded(&self, nets: &[(u32, NetNs)]) -> Result<Vlan, Errno> {
        Ok(Vlan {
            lower: place_of(&self.lower, nets, LOWER)?,
            protocol: self.protocol,
            id: self.id,
            flags: self.flags(),
            has_own_address: !self.follows_mac(),
        })
    }
}

/// The network namespace with a number in the record.
type NetOf<'a> = &'a dyn Fn(u32) -> Result<NetNs, Why>;

/// Has the interfaces of `record` that somebody made stand again on those that
/// they stood on, as they were, but down. What stands on a card that is gone is
/// gone as well.
pub fn go_on(record: &Record, net_of: impl Fn(u32) -> Result<NetNs, Why>) -> Result<(), Why> {
    let nets = &net_of as NetOf;
    add_all(record, nets, &ends_of(record)?)?;
    let is_end = |left: &&MadeInterface| matches!(left.is, MadeOf::Veth(_));
    let mut waiting: Vec<_> = (record.made_interfaces.iter())
        .filter(|left| !is_end(left))
        .collect();
    let mut before = usize::MAX;
    // Each turn has those come that stand on what came in the ones before.
    while waiting.len() < before {
        before = waiting.len();
        let mut coming = Vec::new();
        for left in mem::take(&mut waiting) {
            match port_again(nets, left)? {
                Some(port) => coming.push((left, port)),
                None => waiting.push(left),
            }
        }
        add_all(record, nets, &coming)?;
    }
    for left in waiting {
        let name = &own(record, left)?.name.0;
        log!(
            Warning,
            "Epitaph no longer has the network interface {}, which stood on one that is gone",
            name.escape_ascii()
        );
    }
    let all = &record.made_interfaces;
    for some in all.chunk_by(|one, next| one.net == next.net) {
        let net = nets(some[0].net)?;
        let mut joined = Vec::new();
        for left in some {
            if let MadeOf::Bridge(bridge) = &left.is {
                enter_again(record, &net, left, bridge, &mut joined)?;
            }
        }
        let joined = links::join_again(&net, &joined);
        joined.map_err(|_| Why::Value("a port of a bridge that does not go on"))?;
    }
    known::all_are_made();
    Ok(())
}

/// Has the bridge of `left` in `net` have its ports and stations. The ports go
/// to `joined`.
fn enter_again(
    record: &Record,
    net: &Net,
    left: &MadeInterface,
    bridge: &Bridge,
    joined: &mut Vec<Joined>,
) -> Result<(), Why> {
    let ports = of_net(&record.bridge_ports, left.net);
    let ports = of_bridge(ports, left.interface, |port| port.bridge);
    let stations = of_net(&record.bridge_stations, left.net);
    let stations = of_bridge(stations, left.interface, |some| some.bridge);
    let stations = stations.iter().flat_map(|some| &some.stations);
    let ports = ports.iter();
    let entered = links::enter_again(net, left.interface, bridge, ports, stations, joined);
    entered.map_err(|_| Why::Value("a bridge that does not go on"))
}

/// Those of `all` that belong to `bridge`. They come in the order of their
/// bridges, of which each says its own.
fn of_bridge<T>(all: &[T], bridge: u32, own: impl Fn(&T) -> u32) -> &[T] {
    let (_, from) = all.split_at(all.partition_point(|one| own(one) < bridge));
    let (those, _) = from.split_at(from.partition_point(|one| own(one) == bridge));
    those
}

/// What `left` has as any interface has it.
fn own<'a>(record: &'a Record, left: &MadeInterface) -> Result<&'a Left, Why> {
    let all = of_net(&record.interfaces, left.net);
    let at = all.binary_search_by_key(&left.interface, |own| own.number);
    let at = at.map_err(|_| Why::Value("no such interface"))?;
    Ok(&all[at])
}

/// A new interface with its port.
type Coming<'a> = (&'a MadeInterface, Arc<Port>);

/// Both ends of each `veth` of `record`, in the order of the interfaces.
fn ends_of(record: &Record) -> Result<Vec<Coming<'_>>, Why> {
    let all = &record.made_interfaces;
    let at = |one: &MadeInterface| (one.net, one.interface);
    let mut ends = Vec::new();
    for left in all {
        let MadeOf::Veth(other) = &left.is else {
            continue;
        };
        let other = (other.net, other.interface);
        if other < at(left) {
            // It comes with that one.
            continue;
        }
        let other = all.binary_search_by_key(&other, at);
        let other = other.map_err(|_| Why::Value("a veth without its other end"))?;
        let (port, peer) = veth::pair();
        ends.extend([(left, port), (&all[other], peer)]);
    }
    ends.sort_by_key(|(left, _)| at(left));
    Ok(ends)
}

/// The port of `left`, which is no `veth`, or none if the one that it stands on
/// is not there.
fn port_again(nets: NetOf, left: &MadeInterface) -> Result<Option<Arc<Port>>, Why> {
    let find = |lower: &InterfacePlace| -> Result<Option<Arc<Port>>, Why> {
        let net = nets(lower.net)?;
        let config = net.config();
        let link = config.link(lower.interface);
        Ok(link.map(|link| link.interface.port.clone()))
    };
    Ok(match &left.is {
        MadeOf::Nothing => Some(dummy::port()),
        MadeOf::Bridge(left) => Some(bridge::record::arrived(left)),
        MadeOf::Vlan(Vlan {
            lower,
            protocol,
            id,
            flags,
            has_own_address,
        }) => {
            find(lower)?.map(|lower| vlan::port(&lower, *protocol, *id, *flags, *has_own_address))
        }
        MadeOf::Macvlan(Macvlan { lower, mode }) => {
            find(lower)?.map(|lower| macvlan::port(&lower, *mode))
        }
        MadeOf::Veth(_) => return Err(Why::Value("an end of a veth without the other")),
    })
}

/// Has `all`, which come in the order of the record, be where they were, with
/// what any interface has, and on those that they stood on.
fn add_all(record: &Record, nets: NetOf, all: &[Coming]) -> Result<(), Why> {
    let wrong = |_| Why::Value("an interface that does not go on");
    for some in all.chunk_by(|(one, _), (next, _)| one.net == next.net) {
        let arrivals = some.iter().map(|(left, port)| {
            let own = own(record, left)?;
            let wanted = Wanted {
                name: &own.name.0,
                index: Some(left.interface),
                mac: Mac(left.address),
                mtu: own.mtu as usize,
                ..Wanted::default()
            };
            Ok((own, port.clone(), wanted))
        });
        let arrivals = arrivals.collect::<Result<Vec<_>, Why>>()?;
        links::add_made_again(&*nets(some[0].0.net)?, &arrivals).map_err(wrong)?;
        for ((left, port), (own, ..)) in some.iter().zip(&arrivals) {
            port.begin_with_carrier(left.has_carrier);
            port.go_on_from(own);
            if let (MadeOf::Bridge(left), What::Bridge(bridge)) = (&left.is, port.what()) {
                // The one that it has was not set, but taken.
                bridge.chosen_mtu.store(left.has_own_mtu, Ordering::Relaxed);
            }
        }
    }
    let uppers = all.iter().filter_map(|(left, port)| {
        let InterfacePlace { net, interface } = *left.is.lower()?;
        Some(Upper {
            net,
            lower: interface,
            port: port.clone(),
        })
    });
    let mut uppers: Vec<_> = uppers.collect();
    uppers.sort_by_key(|upper| (upper.net, upper.lower));
    for some in uppers.chunk_by(|one, next| one.net == next.net) {
        links::stand_again(&*nets(some[0].net)?, some).map_err(wrong)?;
    }
    Ok(())
}

impl Port {
    /// Has the port, which is new, have its link or not, without a change of
    /// that.
    fn begin_with_carrier(&self, has_carrier: bool) {
        self.carrier.store(has_carrier, Ordering::Relaxed);
        for changes in [&self.carrier_up, &self.carrier_down] {
            changes.store(0, Ordering::Relaxed);
        }
    }
}

impl Link {
    /// Whether the record has a place for the interface.
    pub(super) fn goes_on(&self) -> bool {
        match self.interface.what() {
            What::Card
            | What::Tun(_)
            | What::Wireguard(_)
            | What::Dummy
            | What::Vlan(_)
            | What::Macvlan(_)
            | What::Bridge(_)
            | What::Veth => true,
            What::Tunnel(_) => false,
        }
    }
}
