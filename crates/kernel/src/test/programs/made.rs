//! Bridges, VLANs, `macvlan`, `veth` and `dummy` that go on.

use alloc::{vec, vec::Vec};
use core::time::Duration;

use handover::{
    parts::{
        Bridge, BridgePort, BridgePortMarks, BridgePortTree, BridgeStation, BridgeStations,
        BridgeTree, Interface as Left, InterfaceMarks, InterfacePlace, Macvlan, MadeInterface,
        MadeOf, PortVlans, StationIs, Vlan, VlanRange, INITIAL,
    },
    Bytes as Name, Record,
};
use net::bridge::State;

use super::{machine, network::with_each_refused, queues::go_on_with_queues};
use crate::{
    inet, log,
    namespace::{Net, NetNs},
    netdev::{
        bridge::{PORT_SETTINGS, SETTINGS},
        config::record,
        flags, links, made, What,
    },
    process::work,
    sched,
    test::{check, TestResult},
    time,
};

/// The numbers of the interfaces. A `dummy` comes after the one that stands on
/// it.
const BRIDGE: u32 = 7101;
const VLAN: u32 = 7102;
const MACVLAN: u32 = 7103;
const BELOW: u32 = 7104;
const PORT: u32 = 7105;
/// The ends of a `veth`.
const ONE: u32 = 7106;
const OTHER: u32 = 7107;
/// One that is not there.
const GONE: u32 = 7108;
const ALL: [u32; 7] = [BRIDGE, VLAN, MACVLAN, BELOW, PORT, ONE, OTHER];
/// The time of something that is still to come, in seconds from now.
const LATER: u64 = 1000;

fn mac(interface: u32) -> [u8; 6] {
    [2, 0, 0, 1, 0, interface as u8]
}

fn at(seconds: u64) -> u64 {
    inet::now().nanos() + seconds * 1_000_000_000
}

fn vlans() -> PortVlans {
    let range = |first, last, leaves_untagged| VlanRange {
        first,
        last,
        leaves_untagged,
    };
    PortVlans {
        untagged: 7,
        ranges: vec![range(7, 7, true), range(100, 4094, false)],
    }
}

pub fn bridge_without_tree() -> Bridge {
    let mut bridge = bridge();
    bridge.tree = None;
    bridge.settings[5] = 0;
    bridge
}

fn bridge() -> Bridge {
    let mut settings = SETTINGS.each_ref().map(|setting| setting.initial);
    // The forward delay, and that it speaks to others.
    (settings[0], settings[5]) = (1500, 1);
    Bridge {
        settings,
        vlans: vlans(),
        address: Some(mac(VLAN)),
        has_own_address: false,
        has_own_mtu: true,
        tree: Some(BridgeTree {
            speaks: true,
            is_up: true,
            max_age: 20_000_000_000,
            hello_time: 2_000_000_000,
            forward_delay: 15_000_000_000,
            root: [1; 8],
            cost: 104,
            root_port: 3,
            is_changing: true,
            has_seen_change: true,
            hello: None,
            notice: Some(at(LATER)),
            settled: None,
        }),
    }
}

pub fn port(number: u16, interface: u32) -> BridgePort {
    let marks = (BridgePortMarks::LEARNING.with(BridgePortMarks::FLOOD))
        .with(BridgePortMarks::ISOLATED)
        .with(BridgePortMarks::WORKS);
    let mut settings = PORT_SETTINGS.each_ref().map(|setting| setting.initial);
    settings[1] = 100;
    BridgePort {
        net: INITIAL,
        bridge: BRIDGE,
        number,
        interface,
        state: 3,
        marks,
        settings,
        vlans: vlans(),
        tree: Some(BridgePortTree {
            root: [1; 8],
            cost: 4,
            bridge: [2; 8],
            port: 0x8001,
            since: at(0),
            acknowledges: false,
            is_pending: true,
            aged: Some(at(LATER)),
            forward: None,
            hold: Some(at(LATER)),
        }),
    }
}

fn station(last: u8, port: u16, is: StationIs) -> BridgeStation {
    BridgeStation {
        vlan: 7,
        address: [2, 0, 0, 2, 0, last],
        port,
        is,
        is_sticky: last == 1,
        is_automatic: false,
        heard: at(0),
        used: at(0),
    }
}

fn add(record: &mut Record, lo: &Left) {
    let names = ALL.map(|number| (number, alloc::format!("made{number}")));
    for (number, name) in names {
        let mut own = lo.clone();
        own.number = number;
        own.name = Name(name.into_bytes());
        own.marks = InterfaceMarks::MULTICAST;
        own.mtu = 1400;
        own.alias = Name(b"of others".as_slice().into());
        own.carrier_changes = [number, 2];
        own.counts.sent.dropped = 17;
        record.interfaces.push(own);
    }
    let on = |interface| InterfacePlace {
        net: INITIAL,
        interface,
    };
    let vlan = Vlan {
        lower: on(BELOW),
        protocol: 0x88a8,
        id: 20,
        flags: 5,
        has_own_address: true,
    };
    let macvlan = Macvlan {
        lower: on(BELOW),
        mode: 2,
    };
    let kinds = [
        MadeOf::Bridge(bridge().into()),
        MadeOf::Vlan(vlan),
        MadeOf::Macvlan(macvlan),
        MadeOf::Nothing,
        MadeOf::Nothing,
        MadeOf::Veth(on(OTHER)),
        MadeOf::Veth(on(ONE)),
    ];
    let made = ALL.into_iter().zip(kinds);
    let made = made.map(|(interface, is)| MadeInterface {
        net: INITIAL,
        interface,
        address: mac(interface),
        has_carrier: interface != MACVLAN,
        is,
    });
    record.made_interfaces = made.collect();
    record.bridge_ports = vec![port(3, VLAN), port(9, PORT)];
    record.bridge_stations = vec![BridgeStations {
        net: INITIAL,
        bridge: BRIDGE,
        stations: vec![
            station(0, 0, StationIs::Local),
            station(1, 3, StationIs::Static),
            station(2, 9, StationIs::Learned),
            station(3, 9, StationIs::Added),
        ],
    }];
}

/// All are there again with what somebody set of them, on those that they stood
/// on, and the bridge with its ports, its stations and its spanning tree.
pub fn made_interfaces_are_known_again() -> TestResult {
    let mut record = machine();
    let (_, interfaces) = record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    add(&mut record, interfaces.first().ok_or("no lo")?);
    let made = made::go_on(&record, |_| Ok(NetNs::INITIAL));
    let result = made
        .map_err(|_| "no such interfaces")
        .and_then(|()| are_the_same(&record));
    remove_all()?;
    result
}

/// Each kind keeps a discipline that somebody set.
pub fn made_interfaces_have_their_queues_again() -> TestResult {
    let mut record = machine();
    let (_, interfaces) = record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    add(&mut record, interfaces.first().ok_or("no lo")?);
    let made = made::go_on(&record, |_| Ok(NetNs::INITIAL));
    let result = made
        .map_err(|_| "no such interfaces")
        .and_then(|()| go_on_with_queues(&ALL));
    remove_all()?;
    result
}

/// The stations behind it are forgotten with it, and the way to the root is by
/// another one.
pub fn a_bridge_forgets_a_port_that_is_gone() -> TestResult {
    let mut record = machine();
    let (_, interfaces) = record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    add(&mut record, interfaces.first().ok_or("no lo")?);
    record.bridge_ports.insert(1, port(5, GONE));
    let stations = &mut record.bridge_stations[0].stations;
    let here = stations.clone();
    stations.push(station(4, 5, StationIs::Static));
    stations.push(station(5, 5, StationIs::Learned));
    if let MadeOf::Bridge(bridge) = &mut record.made_interfaces[0].is {
        let tree = bridge.tree.as_mut().expect("it has one");
        tree.root_port = 5;
    }
    let made = made::go_on(&record, |_| Ok(NetNs::INITIAL));
    let result = made
        .map_err(|_| "no such interfaces")
        .and_then(|()| has_forgotten(&here));
    remove_all()?;
    result
}

fn has_forgotten(here: &[BridgeStation]) -> TestResult {
    let made = made::recorded(&Net::INITIAL, INITIAL, &[(INITIAL, NetNs::INITIAL)]);
    let made = made.map_err(|_| "no record")?;
    let ports = made.ports.iter().map(|port| port.number);
    check(ports.eq([3, 9]), "other ports")?;
    let mut stations: Vec<_> = (made.stations.iter())
        .flat_map(|some| some.stations.clone())
        .collect();
    stations.sort_by_key(|station| station.address);
    check(stations == here, "a station is behind a port that is gone")?;
    let trees = made.interfaces.iter().filter_map(|one| match &one.is {
        MadeOf::Bridge(bridge) => bridge.tree.as_ref(),
        _ => None,
    });
    let mut roots = trees.map(|tree| tree.root_port);
    check(roots.next() == Some(3), "the root is behind another port")
}

/// What stands on another one goes with it.
fn remove_all() -> TestResult {
    let config = Net::INITIAL.config();
    for number in [BRIDGE, BELOW, PORT, ONE] {
        if let Some(link) = config.link(number) {
            let gone = links::delete(&link.interface, None);
            gone.map_err(|_| "an interface does not go")?;
        }
    }
    Ok(())
}

fn are_the_same(record: &Record) -> TestResult {
    let net = &Net::INITIAL;
    let nets = [(INITIAL, NetNs::INITIAL)];
    // The interfaces, the bridge, its ports, their VLANs, and the stations.
    let mut made = with_each_refused(8, || made::recorded(net, INITIAL, &nets))?;
    // A bridge has them in no order.
    for of_bridge in &mut made.stations {
        of_bridge.stations.sort_by_key(|station| station.address);
    }
    let (_, mut interfaces) = record::recorded(net, INITIAL).map_err(|_| "no interfaces")?;
    interfaces.retain(|one| ALL.contains(&one.number));
    let same = [
        (made.interfaces == record.made_interfaces, "other kinds"),
        (made.ports == record.bridge_ports, "other ports"),
        (made.stations == record.bridge_stations, "other stations"),
        (interfaces == record.interfaces, "other interfaces"),
    ];
    if same.iter().any(|(is_same, _)| !is_same) {
        log!(Error, "ktest: {made:?} with {interfaces:?}");
    }
    let config = net.config();
    let masters = ALL.map(|number| config.link(number).map(|link| link.master));
    let wanted = [0, BRIDGE, 0, 0, BRIDGE, 0, 0].map(Some);
    check(masters == wanted, "ports of another bridge")?;
    let wrong: Vec<_> = same.iter().filter(|(is_same, _)| !is_same).collect();
    wrong.first().map_or(Ok(()), |(_, why)| Err(*why))
}

/// The ends of a `veth` that had their link do not lose it while only one of
/// them is up yet.
pub fn a_veth_keeps_its_link() -> TestResult {
    let mut record = machine();
    let (_, interfaces) = record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    add(&mut record, interfaces.first().ok_or("no lo")?);
    let made = made::go_on(&record, |_| Ok(NetNs::INITIAL));
    let result = made
        .map_err(|_| "no such interfaces")
        .and_then(|()| raise_ends(&record));
    remove_all()?;
    result
}

fn raise_ends(record: &Record) -> TestResult {
    let net = &Net::INITIAL;
    let ends = [ONE, OTHER].map(|end| net.config().link(end).map(|link| link.interface.clone()));
    let [Some(one), Some(other)] = ends else {
        return Err("no ends");
    };
    for end in [&one, &other] {
        let left = record
            .interfaces
            .iter()
            .find(|left| left.number == end.index);
        let mut left = left.ok_or("an end is not in the record")?.clone();
        left.marks = left.marks.with(InterfaceMarks::UP);
        net.change(|draft| draft.raise_again(record, &left))
            .map_err(|_| "an end does not come up")?;
        check(one.carrier() && other.carrier(), "an end lost its link")?;
    }
    net.change(|draft| draft.set_flags(one.index, 0))
        .map_err(|_| "an end does not go down")?;
    check(!one.carrier() && !other.carrier(), "an end kept its link")
}

/// A port that forwarded does so while its card looks for its link, and what
/// was heard there stays. Without a link it closes after some time.
pub fn a_bridge_waits_for_the_links_of_its_ports() -> TestResult {
    let mut record = machine();
    let (_, interfaces) = record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    add(&mut record, interfaces.first().ok_or("no lo")?);
    // Without a spanning tree, whose thread would do as well.
    for made in &mut record.made_interfaces {
        made.has_carrier &= made.interface != PORT;
        if let MadeOf::Bridge(bridge) = &mut made.is {
            bridge.tree = None;
            bridge.settings[5] = 0;
        }
    }
    record.bridge_ports.retain(|port| port.interface == PORT);
    record.bridge_ports[0].tree = None;
    record.bridge_stations[0].stations = vec![station(2, 9, StationIs::Learned)];
    let made = made::go_on(&record, |_| Ok(NetNs::INITIAL));
    let result = made
        .map_err(|_| "no such interfaces")
        .and_then(|()| wait_for_link());
    remove_all()?;
    result
}

fn wait_for_link() -> TestResult {
    let net = &Net::INITIAL;
    for index in [PORT, BRIDGE] {
        net.change(|draft| draft.set_flags(index, flags::UP))
            .map_err(|_| "an interface does not come up")?;
    }
    let config = net.config();
    let interface = &config.link(BRIDGE).ok_or("no bridge")?.interface;
    let What::Bridge(bridge) = interface.what() else {
        return Err("another interface");
    };
    let state = || bridge.layout().switch.ports.first().map(|port| port.state);
    let stations = || {
        let made = made::recorded(net, INITIAL, &[(INITIAL, NetNs::INITIAL)]);
        let made = made.map_err(|_| "no record")?;
        let all = made.stations.iter().flat_map(|some| &some.stations);
        Ok::<_, &str>(all.filter(|one| one.is == StationIs::Learned).count())
    };
    links::went_on(interface, true);
    check(state() == Some(State::Forwarding), "a port did not wait")?;
    check(stations()? == 1, "a station is forgotten")?;
    work::start_orphans();
    bridge.stop_waiting();
    let until = time::now() + Duration::from_secs(5);
    while state() != Some(State::Disabled) {
        check(time::now() < until, "a port waits for ever")?;
        sched::sleep(Duration::from_millis(1));
    }
    check(stations()? == 0, "a station is behind a closed port")
}
