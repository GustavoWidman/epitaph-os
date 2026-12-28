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
    links::{self, Wanted},
    macvlan, veth, vlan, Port, What,
};
use crate::{
    fs::places,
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

/// Has the interfaces of `record` that somebody made stand again on those that
/// they stood on, as they were, but down. What stands on a card that is gone is
/// gone as well.
pub fn go_on(record: &Record, nets: &places::Arrived) -> Result<(), Why> {
    let mut waiting: Vec<_> = record.made_interfaces.iter().collect();
    let mut before = usize::MAX;
    // Each turn has those come that stand on what came in the one before.
    while waiting.len() < before {
        before = waiting.len();
        for left in mem::take(&mut waiting) {
            if !add_again(record, nets, left)? {
                waiting.push(left);
            }
        }
    }
    for left in waiting {
        let name = &own(record, left)?.name.0;
        log!(
            Warning,
            "Epitaph no longer has the network interface {}, which stood on one that is gone",
            name.escape_ascii()
        );
    }
    for left in &record.made_interfaces {
        if let MadeOf::Bridge(bridge) = &left.is {
            join_again(record, &*nets.net(left.net)?, left, bridge)?;
        }
    }
    known::all_are_made();
    Ok(())
}

/// Has the bridge of `left` in `net` have its ports and stations.
fn join_again(
    record: &Record,
    net: &Net,
    left: &MadeInterface,
    bridge: &Bridge,
) -> Result<(), Why> {
    let ports = of_net(&record.bridge_ports, left.net);
    let ports = of_bridge(ports, left.interface, |port| port.bridge);
    let stations = of_net(&record.bridge_stations, left.net);
    let stations = of_bridge(stations, left.interface, |some| some.bridge);
    let stations = stations.iter().flat_map(|some| &some.stations);
    let joined = links::join_again(net, left.interface, bridge, ports.iter(), stations);
    joined.map_err(|_| Why::Value("a bridge that does not go on"))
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

/// Adds the interface of `left`; false if the one that it stands on is not
/// there.
fn add_again(record: &Record, nets: &places::Arrived, left: &MadeInterface) -> Result<bool, Why> {
    let MadeInterface {
        net,
        interface,
        // Of these `put_again` takes care.
        address: _,
        has_carrier: _,
        is,
    } = left;
    let place = InterfacePlace {
        net: *net,
        interface: *interface,
    };
    let find = |lower: &InterfacePlace| -> Result<Option<Arc<Port>>, Why> {
        let net = nets.net(lower.net)?;
        let config = net.config();
        let link = config.link(lower.interface);
        Ok(link.map(|link| link.interface.port.clone()))
    };
    let port = match is {
        MadeOf::Nothing => dummy::port(),
        MadeOf::Bridge(left) => bridge::record::arrived(left),
        MadeOf::Vlan(left) => {
            let Vlan {
                lower,
                protocol,
                id,
                flags,
                has_own_address,
            } = left;
            let Some(lower) = find(lower)? else {
                return Ok(false);
            };
            vlan::port(&lower, *protocol, *id, *flags, *has_own_address)
        }
        MadeOf::Macvlan(Macvlan { lower, mode }) => match find(lower)? {
            Some(lower) => macvlan::port(&lower, *mode),
            None => return Ok(false),
        },
        MadeOf::Veth(other) => {
            if find(&place)?.is_some() {
                // It came with the other end.
                return Ok(true);
            }
            let (port, peer) = veth::pair();
            let at = |one: &MadeInterface| (one.net, one.interface);
            let other = (record.made_interfaces)
                .binary_search_by_key(&(other.net, other.interface), at)
                .map_err(|_| Why::Value("a veth without its other end"))?;
            put_again(record, nets, &record.made_interfaces[other], &peer)?;
            port
        }
    };
    put_again(record, nets, left, &port)?;
    if let (MadeOf::Bridge(left), What::Bridge(bridge)) = (is, port.what()) {
        // The one that it has was not set, but taken.
        bridge.chosen_mtu.store(left.has_own_mtu, Ordering::Relaxed);
    }
    Ok(true)
}

/// Has the new `port` be the interface of `left`, with what any interface has.
fn put_again(
    record: &Record,
    nets: &places::Arrived,
    left: &MadeInterface,
    port: &Arc<Port>,
) -> Result<(), Why> {
    let MadeInterface {
        net,
        interface,
        address,
        has_carrier,
        is: _,
    } = left;
    let own = own(record, left)?;
    let wanted = Wanted {
        name: &own.name.0,
        index: Some(*interface),
        mac: Mac(*address),
        mtu: own.mtu as usize,
        ..Wanted::default()
    };
    let net = nets.net(*net)?;
    let added = links::add(&net, port, &wanted, None);
    let taken = added.and_then(|_| net.change(|draft| draft.take_link_again(*interface, own)));
    taken.map_err(|_| Why::Value("an interface that does not go on"))?;
    port.begin_with_carrier(*has_carrier);
    port.go_on_from(own);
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
            | What::Dummy
            | What::Vlan(_)
            | What::Macvlan(_)
            | What::Bridge(_)
            | What::Veth => true,
            What::Tunnel(_) | What::Wireguard(_) => false,
        }
    }
}
