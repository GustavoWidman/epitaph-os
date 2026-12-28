//! Interfaces that somebody made for the samples, and what the checks say of
//! others.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use super::{nets::OTHER, sample};
use crate::{parts::*, Bytes, Record};

/// The numbers of the interfaces: a card and one of a program, which `tun`
/// adds.
const CARD: u32 = 3;
const TAP: u32 = 4;
const BRIDGE: u32 = 6;
const VLAN: u32 = 7;
const MACVLAN: u32 = 8;
const DUMMY: u32 = 9;
const VETH: u32 = 10;
/// Its other end, in another network namespace.
const PEER: u32 = 2;

/// What is wrong with it.
type Damage = fn(&mut Record);

fn on(interface: u32) -> InterfacePlace {
    InterfacePlace {
        net: INITIAL,
        interface,
    }
}

fn end(net: u32, interface: u32) -> InterfacePlace {
    InterfacePlace { net, interface }
}

fn vlans() -> PortVlans {
    let range = |first, last, leaves_untagged| VlanRange {
        first,
        last,
        leaves_untagged,
    };
    PortVlans {
        untagged: 1,
        ranges: vec![range(1, 1, true), range(20, 29, false)],
    }
}

const fn name(priority: u8, last: u8) -> [u8; 8] {
    [priority, 0, 2, 0, 0, 0, 0, last]
}

fn port(number: u16, interface: u32) -> BridgePort {
    BridgePort {
        net: INITIAL,
        bridge: BRIDGE,
        number,
        interface,
        state: 3,
        marks: (BridgePortMarks::LEARNING.with(BridgePortMarks::FLOOD))
            .with(BridgePortMarks::WORKS)
            .with(BridgePortMarks::HAS_OWN_COST),
        settings: core::array::from_fn(|at| at as u64 + 1),
        vlans: vlans(),
        tree: Some(BridgePortTree {
            root: name(0x10, 1),
            cost: 4,
            bridge: name(0x20, 2),
            port: 0x8001,
            since: 6_000_000_000,
            acknowledges: true,
            is_pending: false,
            aged: Some(26_000_000_000),
            forward: None,
            hold: Some(6_900_000_000),
        }),
    }
}

/// Gives `record` a bridge of a TAP device and a `dummy`, which speaks with
/// others and knows stations, a VLAN and a `macvlan` of a card, and an end of a
/// `veth`.
pub fn add(record: &mut Record) {
    let first = record.interfaces[0].clone();
    let card = record.interfaces.iter().find(|at| at.number == CARD);
    let mtu = card.unwrap().mtu;
    let names = [
        (BRIDGE, "br0"),
        (VLAN, "lan0.20"),
        (MACVLAN, "service"),
        (DUMMY, "nowhere"),
        (VETH, "outside"),
    ];
    let interfaces = names.map(|(number, name)| Interface {
        number,
        name: Bytes(name.as_bytes().into()),
        mtu,
        ..first.clone()
    });
    record.interfaces.extend(interfaces);
    let made = |interface, is| MadeInterface {
        net: INITIAL,
        interface,
        address: [2, 0, 0, 0, 0, interface as u8],
        has_carrier: true,
        is,
    };
    let bridge = Bridge {
        settings: core::array::from_fn(|at| 1000 + at as u64),
        vlans: vlans(),
        address: Some([2, 0, 0, 0, 0, 4]),
        has_own_address: false,
        has_own_mtu: true,
        tree: Some(BridgeTree {
            speaks: true,
            is_up: true,
            max_age: 20_000_000_000,
            hello_time: 2_000_000_000,
            forward_delay: 15_000_000_000,
            root: name(0x10, 1),
            cost: 9,
            root_port: 1,
            is_changing: true,
            has_seen_change: false,
            hello: None,
            notice: Some(7_000_000_000),
            settled: None,
        }),
    };
    let vlan = Vlan {
        lower: on(CARD),
        protocol: 0x8100,
        id: 20,
        flags: 5,
        has_own_address: true,
    };
    let macvlan = Macvlan {
        lower: on(VLAN),
        mode: 4,
    };
    record.made_interfaces = vec![
        made(BRIDGE, MadeOf::Bridge(bridge.into())),
        made(VLAN, MadeOf::Vlan(vlan)),
        made(MACVLAN, MadeOf::Macvlan(macvlan)),
        made(DUMMY, MadeOf::Nothing),
        made(VETH, MadeOf::Veth(end(OTHER, PEER))),
    ];
    record.bridge_ports = vec![port(1, TAP), port(7, DUMMY)];
    let station = |last, port, is| BridgeStation {
        vlan: 20,
        address: [2, 0, 0, 0, 1, last],
        port,
        is,
        is_sticky: last == 2,
        is_automatic: last == 3,
        heard: 6_100_000_000,
        used: 6_200_000_000,
    };
    let some = |stations| BridgeStations {
        net: INITIAL,
        bridge: BRIDGE,
        stations,
    };
    record.bridge_stations = vec![
        some(vec![
            station(1, 1, StationIs::Learned),
            station(2, 7, StationIs::Static),
        ]),
        some(vec![station(3, 0, StationIs::Local)]),
    ];
}

/// Gives the other network namespace of `record` the other end.
pub fn add_elsewhere(record: &mut Record) {
    let own = record.interfaces.last().unwrap().clone();
    record.interfaces.push(Interface {
        number: PEER,
        name: Bytes(b"inside".into()),
        ..own
    });
    let own = record.made_interfaces.last().unwrap().clone();
    record.made_interfaces.push(MadeInterface {
        net: OTHER,
        interface: PEER,
        is: MadeOf::Veth(on(VETH)),
        ..own
    });
}

fn after(change: impl FnOnce(&mut Record)) -> String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

fn look(cases: &[(&str, Damage)]) {
    for (at, (wanted, change)) in cases.iter().enumerate() {
        assert_eq!(after(change), *wanted, "case {at}");
    }
}

fn vlan(record: &mut Record) -> &mut Vlan {
    match &mut record.made_interfaces[1].is {
        MadeOf::Vlan(vlan) => vlan,
        _ => panic!("it is the VLAN"),
    }
}

#[test]
fn one_stands_on_another() {
    look(&[
        ("fits", |_| ()),
        ("made interface: no such interface", |record| {
            vlan(record).lower = on(20)
        }),
        ("made interface: no such interface", |record| {
            vlan(record).lower.net = 900
        }),
        ("made interface: one that stands on lo", |record| {
            vlan(record).lower = on(1)
        }),
        ("made interface: no such VLAN", |record| {
            vlan(record).id = 4096
        }),
        ("made interface: no such mode", |record| {
            record.made_interfaces[2].is = MadeOf::Macvlan(Macvlan {
                lower: on(CARD),
                mode: 3,
            })
        }),
        ("made interface: a larger MTU than below it", |record| {
            let own = record.interfaces.iter_mut().find(|at| at.number == VLAN);
            own.unwrap().mtu += 1
        }),
        ("fits", |record| {
            let alone = Macvlan {
                lower: on(VLAN),
                mode: 8,
            };
            record.made_interfaces[2].is = MadeOf::Macvlan(alone)
        }),
        (
            "made interface: another beside one that has to be alone",
            |record| {
                for (at, mode) in [(2, 8), (3, 4)] {
                    let lower = on(VLAN);
                    let is = MadeOf::Macvlan(Macvlan { lower, mode });
                    record.made_interfaces[at].is = is;
                }
            },
        ),
        ("made interface: two of one VLAN", |record| {
            let same = MadeOf::Vlan(vlan(record).clone());
            record.made_interfaces[2].is = same
        }),
        ("made interface: numbers out of order", |record| {
            record.made_interfaces.swap(0, 1)
        }),
        ("made interface: lo, a card or one of a program", |record| {
            record.tun_devices[1].interface = BRIDGE
        }),
    ]);
}

#[test]
fn a_port_is_one_of_a_bridge() {
    look(&[
        ("port of a bridge: no such bridge", |record| {
            record.bridge_ports[1].bridge = VLAN
        }),
        ("port of a bridge: no such interface", |record| {
            record.bridge_ports[1].interface = 20
        }),
        ("port of a bridge: lo or a bridge", |record| {
            record.bridge_ports[1].interface = BRIDGE
        }),
        ("port of a bridge: one of two bridges", |record| {
            record.bridge_ports[1].interface = TAP
        }),
        ("port of a bridge: no such number", |record| {
            record.bridge_ports[1].number = 1024
        }),
        ("port of a bridge: numbers out of order", |record| {
            record.bridge_ports[1].number = 1
        }),
        ("port of a bridge: no such state", |record| {
            record.bridge_ports[1].state = 5
        }),
        (
            "port of a bridge: a spanning tree without its bridge or its port",
            |record| record.bridge_ports[1].tree = None,
        ),
        ("port of a bridge: VLANs out of order", |record| {
            record.bridge_ports[1].vlans.ranges.swap(0, 1)
        }),
        ("port of a bridge: VLANs out of order", |record| {
            record.bridge_ports[1].vlans.ranges[1].last = 4095
        }),
        ("stations of a bridge: no such bridge", |record| {
            record.bridge_stations[1].bridge = DUMMY
        }),
        ("stations of a bridge: bridges out of order", |record| {
            record.bridge_stations[0].bridge = VLAN
        }),
    ]);
}

#[test]
fn both_ends_of_a_veth_are_there() {
    let alone = "made interface: an end without the other";
    look(&[
        (alone, |record| {
            record.made_interfaces.pop();
        }),
        (alone, |record| {
            record.made_interfaces[4].is = MadeOf::Veth(on(DUMMY))
        }),
        (alone, |record| {
            record.made_interfaces[4].is = MadeOf::Veth(on(VETH))
        }),
        (alone, |record| {
            record.made_interfaces[5].is = MadeOf::Veth(on(DUMMY))
        }),
        (alone, |record| {
            record.made_interfaces[5].is = MadeOf::Nothing
        }),
        // Both in one namespace.
        ("fits", |record| {
            record.made_interfaces.pop();
            record.interfaces.pop();
            record.made_interfaces[3].is = MadeOf::Veth(on(VETH));
            record.made_interfaces[4].is = MadeOf::Veth(on(DUMMY))
        }),
    ]);
}

/// A `macvlan` in another network namespace, as containers have it.
#[test]
fn one_may_stand_on_another_in_another_namespace() {
    let elsewhere = |net: u32| {
        after(|record| {
            let mut own = record.made_interfaces.remove(2);
            own.net = net;
            record.made_interfaces.push(own);
            let at = record.interfaces.iter().position(|at| at.number == MACVLAN);
            let mut own = record.interfaces.remove(at.unwrap());
            own.net = net;
            record.interfaces.push(own);
        })
    };
    assert_eq!(elsewhere(7), "fits");
    assert_eq!(elsewhere(900), "interface: no such network namespace");
}

/// So many stand on each other, and none on itself.
#[test]
fn a_pile_has_an_end() {
    let too_many = "made interface: too many on each other";
    look(&[
        (too_many, |record| vlan(record).lower = on(MACVLAN)),
        // The bridge is the port of itself by its VLAN.
        (too_many, |record| {
            vlan(record).lower = on(BRIDGE);
            record.bridge_ports[1].interface = VLAN
        }),
        ("fits", |record| {
            vlan(record).lower = on(BRIDGE);
        }),
    ]);
    let pile = |count: u32| {
        after(|record| {
            for number in 0..count {
                let interface = 100 + number;
                let at = of_net(&record.interfaces, INITIAL).len();
                let own = Interface {
                    number: interface,
                    name: Bytes(interface.to_string().into_bytes()),
                    mtu: 68,
                    ..record.interfaces[0].clone()
                };
                record.interfaces.insert(at, own);
                let lower = on(if number == 0 { CARD } else { interface - 1 });
                let at = of_net(&record.made_interfaces, INITIAL).len();
                let own = MadeInterface {
                    interface,
                    is: MadeOf::Macvlan(Macvlan { lower, mode: 1 }),
                    ..record.made_interfaces[3].clone()
                };
                record.made_interfaces.insert(at, own);
            }
        })
    };
    // The card is one as well.
    assert_eq!([7, 8].map(pile), ["fits", too_many]);
}

/// All stations of a bridge go into as many sections as they need.
#[test]
fn a_section_has_room_for_so_many_stations() {
    let mut record = sample::x86();
    let one = record.bridge_stations[0].stations[0].clone();
    let many = |count| -> Vec<_> { vec![one.clone(); count] };
    record.bridge_stations.truncate(1);
    record.bridge_stations[0].stations = many(BridgeStations::MOST);
    let (bytes, sum) = super::written(&record);
    assert!(super::read(&bytes, sum).unwrap() == record);
}
