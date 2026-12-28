//! Whether the interfaces that somebody made fit those below them, and the
//! ports and stations of bridges their bridges.

use alloc::vec::Vec;

use super::{each, find, list_of, nets, rising, Checked};
use crate::{
    order::sort_by_key,
    parts::{
        of_net, Bridge, BridgePort, BridgeStations, Interface, InterfacePlace, MadeInterface,
        MadeOf, PortVlans,
    },
    section::Section,
    Error, Record, Why,
};

const LOOPBACK: u32 = 1;
/// The most interfaces that stand on each other.
const MOST_LAYERS: u8 = 8;
const MOST_PORTS: u16 = 1023;
/// The last number of a VLAN that a port may be in.
const LAST_VLAN: u16 = 4094;
/// `BR_STATE_BLOCKING`, the last of them.
const LAST_STATE: u8 = 4;

/// The namespace and the number of an interface.
type At = (u32, u32);

pub(super) fn check(record: &Record) -> Result<(), Error> {
    let made = &record.made_interfaces;
    rising(made, at)?;
    each(made, |one| check_one(record, one))?;
    check_vlans_differ(made)?;
    check_who_is_alone(made)?;
    let ports = &record.bridge_ports;
    rising(ports, |port| (port.net, port.bridge, port.number))?;
    each(ports, |port| check_port(record, port))?;
    are_of_one_bridge(ports)?;
    let all = &record.bridge_stations;
    if !all.is_sorted_by_key(|some| (some.net, some.bridge)) {
        return Err(Why::Value("bridges out of order").of(BridgeStations::NAME));
    }
    each(all, |some| {
        bridge(made, (some.net, some.bridge)).map(|_| ())
    })?;
    check_heights(record)
}

fn at(one: &MadeInterface) -> At {
    (one.net, one.interface)
}

fn place(of: &InterfacePlace) -> At {
    (of.net, of.interface)
}

fn interface(record: &Record, (net, number): At) -> Result<&Interface, &'static str> {
    nets::interface(record, net, number).ok_or("no such interface")
}

fn bridge(made: &[MadeInterface], wanted: At) -> Result<&Bridge, &'static str> {
    match find(made, at, wanted).map(|one| &one.is) {
        Some(MadeOf::Bridge(bridge)) => Ok(bridge),
        _ => Err("no such bridge"),
    }
}

fn check_one(record: &Record, one: &MadeInterface) -> Checked {
    let own = interface(record, at(one))?;
    let devices = of_net(&record.tun_devices, one.net);
    let of_program = find(devices, |device| device.interface, one.interface);
    if one.interface == LOOPBACK || own.card.is_some() || of_program.is_some() {
        return Err("lo, a card or one of a program");
    }
    if let Some(lower) = one.is.lower() {
        let below = interface(record, place(lower))?;
        if lower.interface == LOOPBACK {
            return Err("one that stands on lo");
        }
        if own.mtu > below.mtu {
            return Err("a larger MTU than below it");
        }
    }
    match &one.is {
        MadeOf::Vlan(vlan) if vlan.id > LAST_VLAN + 1 => Err("no such VLAN"),
        MadeOf::Macvlan(macvlan) if !matches!(macvlan.mode, 1 | 2 | 4 | 8) => Err("no such mode"),
        MadeOf::Bridge(bridge) => check_vlans(&bridge.vlans),
        MadeOf::Veth(other) => check_ends(&record.made_interfaces, at(one), place(other)),
        MadeOf::Nothing | MadeOf::Vlan(_) | MadeOf::Macvlan(_) => Ok(()),
    }
}

/// Each end of a `veth` is where the other says.
fn check_ends(made: &[MadeInterface], one: At, other: At) -> Checked {
    match find(made, at, other).map(|other| &other.is) {
        Some(MadeOf::Veth(back)) if place(back) == one && other != one => Ok(()),
        _ => Err("an end without the other"),
    }
}

/// An interface has one VLAN of each number and protocol.
fn check_vlans_differ(made: &[MadeInterface]) -> Result<(), Error> {
    let vlans = made.iter().filter_map(|one| match &one.is {
        MadeOf::Vlan(vlan) => Some((place(&vlan.lower), vlan.protocol, vlan.id)),
        _ => None,
    });
    are_different(vlans, "two of one VLAN").map_err(|why| why.of(MadeInterface::NAME))
}

/// Nobody else stands with a `macvlan` that takes all frames of its interface.
fn check_who_is_alone(made: &[MadeInterface]) -> Result<(), Error> {
    const PASSTHRU: u32 = 8;
    let of = |why: Why| why.of(MadeInterface::NAME);
    let all = made.iter().filter_map(|one| match &one.is {
        MadeOf::Macvlan(macvlan) => Some((place(&macvlan.lower), macvlan.mode)),
        _ => None,
    });
    let mut list = list_of(all.clone().count()).map_err(of)?;
    list.extend(all);
    sort_by_key(&mut list, |one| *one);
    // It has the highest number, so it comes last.
    let is_alone = |pair: &[(At, u32)]| pair[0].0 != pair[1].0 || pair[1].1 != PASSTHRU;
    match list.windows(2).all(is_alone) {
        true => Ok(()),
        false => Err(of(Why::Value("another beside one that has to be alone"))),
    }
}

fn are_of_one_bridge(ports: &[BridgePort]) -> Result<(), Error> {
    let interfaces = ports.iter().map(|port| (port.net, port.interface));
    are_different(interfaces, "one of two bridges").map_err(|why| why.of(BridgePort::NAME))
}

pub(super) fn are_different<T: Ord + Copy>(
    all: impl Iterator<Item = T> + Clone,
    why: &'static str,
) -> Result<(), Why> {
    let mut list = list_of(all.clone().count())?;
    list.extend(all);
    sort_by_key(&mut list, |one| *one);
    match list.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value(why)),
    }
}

fn check_port(record: &Record, port: &BridgePort) -> Checked {
    let made = &record.made_interfaces;
    let own = bridge(made, (port.net, port.bridge))?;
    let interface_at = (port.net, port.interface);
    interface(record, interface_at)?;
    if port.interface == LOOPBACK || bridge(made, interface_at).is_ok() {
        return Err("lo or a bridge");
    }
    if port.number > MOST_PORTS || port.number == 0 {
        return Err("no such number");
    }
    if port.state > LAST_STATE {
        return Err("no such state");
    }
    if port.tree.is_some() != own.tree.is_some() {
        return Err("a spanning tree without its bridge or its port");
    }
    check_vlans(&port.vlans)
}

fn check_vlans(vlans: &PortVlans) -> Checked {
    let mut before = 0;
    for range in &vlans.ranges {
        if range.first <= before || range.last < range.first || range.last > LAST_VLAN {
            return Err("VLANs out of order");
        }
        before = range.last;
    }
    match vlans.untagged <= LAST_VLAN {
        true => Ok(()),
        false => Err("no such VLAN"),
    }
}

/// None stands on itself, and only so many on each other.
fn check_heights(record: &Record) -> Result<(), Error> {
    let made = &record.made_interfaces;
    let mut heights: Vec<u8> = list_of(made.len()).map_err(|why| why.of(MadeInterface::NAME))?;
    heights.resize(made.len(), 1);
    let place_of = |wanted: At| made.binary_search_by_key(&wanted, at).ok();
    // Each turn has those right that have one more below them, if not more.
    while heights.iter().all(|height| *height <= MOST_LAYERS) {
        let mut has_grown = false;
        let mut raise = |upper: usize, lower: At| {
            let below = place_of(lower).map_or(1, |lower| heights[lower]);
            has_grown |= heights[upper] <= below;
            heights[upper] = heights[upper].max(below.saturating_add(1));
        };
        for (upper, one) in made.iter().enumerate() {
            if let Some(lower) = one.is.lower() {
                raise(upper, place(lower));
            }
        }
        for port in &record.bridge_ports {
            if let Some(upper) = place_of((port.net, port.bridge)) {
                raise(upper, (port.net, port.interface));
            }
        }
        if !has_grown {
            return Ok(());
        }
    }
    Err(Why::Value("too many on each other").of(MadeInterface::NAME))
}
