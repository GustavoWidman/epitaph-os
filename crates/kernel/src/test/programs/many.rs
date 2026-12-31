//! Many of a kind that go on. Programs rest until all of them are there, so
//! each is to take as long as each of a few.
//!
//! A change of a namespace goes through all that it has, so interfaces and
//! packet sockets are to go on in few of them. That tells more than their time,
//! which is much the same either way for as many as a test can wait for. So is
//! that of the queues of TUN devices, and nothing here looks at them.

use alloc::{format, sync::Arc, vec::Vec};
use core::time::Duration;

use abi::{
    socket::{AF_NETLINK, SOCK_RAW},
    Errno,
};
use cred::Cred;
use handover::{
    parts::{
        BridgePort, Host, Interface, InterfaceAddress, InterfaceMarks, InterfacePlace, Macvlan,
        MadeInterface, MadeOf, PacketMember, PacketSocket, Route, RouteHop, RoutePrefix, RouteRule,
        RouteWay, RuleAction, RuleMarks, TunDevice, Vlan, INITIAL,
    },
    Bytes as Name, Record, Why,
};
use net::route::{protocol, scope, table, Kind};

use super::{machine, made as samples, tuns};
use crate::{
    fs::nameless,
    log,
    namespace::{Net, NetNs},
    netdev::{
        config::{
            address_flags,
            record::{self, routes},
        },
        known, made,
        netlink::{self, NetlinkSocket, Protocol},
        packet,
        socket::LinkSocket,
    },
    process::work,
    sched,
    test::{check, net::wait_for_work, TestResult},
};

const PACKET_MR_MULTICAST: u16 = 0;
const RTMGRP_LINK: u32 = 1;
const PORT: u32 = 4712;

const FEW: u32 = 100;
const MANY: u32 = 2_000;
/// How often a few go on, of which the best time counts.
const ROUNDS: usize = 5;
/// How often many may, as others may have the CPU meanwhile.
const TRIES: usize = 3;
/// How many times as long as each of a few each of many may take, two and a
/// half. It is 1.3 times as long, for what the caches of the CPU hold, up to
/// twice beside other machines on a busy host, and three times or more if each
/// goes through all others.
const MOST: [u32; 2] = [5, 2];
/// How many changes of their namespace many may take.
const CHANGES: u64 = 100;
/// The number of the first interface.
const FIRST: u32 = 10;

/// What takes a while, by its name.
type Steps<const N: usize> = [(&'static str, Duration); N];

/// Fails if a step of `work` takes too long for each of many.
fn take_as_long<const N: usize>(
    work: impl Fn(u32) -> Result<Steps<N>, &'static str>,
) -> TestResult {
    let again = |best: &mut Steps<N>, count| {
        for ((_, best), (_, took)) in best.iter_mut().zip(work(count)?) {
            *best = took.min(*best);
        }
        Ok::<_, &str>(())
    };
    let is_slow = |few: &Steps<N>, many: &Steps<N>| {
        let mut both = few.iter().zip(many);
        let [most, of] = MOST;
        both.any(|((_, few), (_, many))| *many * FEW * of > *few * MANY * most)
    };
    let mut few = work(FEW)?;
    for _ in 1..ROUNDS {
        again(&mut few, FEW)?;
    }
    let mut many = work(MANY)?;
    for _ in 1..TRIES {
        if !is_slow(&few, &many) {
            return Ok(());
        }
        again(&mut few, FEW)?;
        again(&mut many, MANY)?;
    }
    if is_slow(&few, &many) {
        log!(Error, "ktest: {few:?} for {FEW} and {many:?} for {MANY}");
        return Err("each of many takes longer than each of a few");
    }
    Ok(())
}

/// How long the CPU was at `work`. The host of the machine may have it do
/// something else meanwhile, for longer than a few take and so only as many go
/// on. It says how long that was, which the time of a thread leaves out.
fn time_of(work: impl FnOnce() -> TestResult) -> Result<Duration, &'static str> {
    let task = sched::current();
    let from = task.time().ran;
    work()?;
    Ok(Duration::from_nanos(task.time().ran - from))
}

/// Fails if `work` takes many changes of `net`.
fn in_few_changes(net: &Net, work: impl FnOnce() -> TestResult) -> TestResult {
    let before = net.generation();
    work()?;
    let changes = net.generation() - before;
    if changes > CHANGES {
        log!(Error, "ktest: {changes} changes of a namespace");
    }
    check(changes <= CHANGES, "each goes on in a change of its own")
}

/// `count` TUN devices that are up, each with an address, a route, a rule and a
/// packet socket that has it receive a group.
fn devices(count: u32) -> Result<Record, &'static str> {
    let mut record = *machine();
    let (all, interfaces) =
        record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    let lo = interfaces.first().ok_or("no lo")?;
    let [_, tun] = &tuns::devices()[..] else {
        return Err("no device");
    };
    record.all_interfaces.push(all);
    record.interfaces.push(lo.clone());
    let socket = packet::PacketSocket::opened(true, 0, 0, NetNs::INITIAL);
    let socket = socket.map_err(|_| "no packet socket")?;
    let recorded = socket.record(1, INITIAL, &mut record);
    socket.close();
    recorded.map_err(|_| "a packet socket is not in the record")?;
    let socket = record.packet_sockets.pop().ok_or("no socket")?;
    for number in FIRST..FIRST + count {
        let name = Name(format!("tun{number}").into());
        let host = Host::V4((0x0a00_0000 + number).to_be_bytes());
        record.interfaces.push(Interface {
            number,
            name: name.clone(),
            marks: InterfaceMarks::UP,
            mtu: 1300,
            ..lo.clone()
        });
        record.tun_devices.push(TunDevice {
            interface: number,
            ..tun.clone()
        });
        let mut file = socket.file.clone();
        file.inode = nameless::next() + u64::from(number);
        let member = PacketMember {
            interface: number,
            kind: PACKET_MR_MULTICAST,
            len: 6,
            address: [1, 0, 0x5e, 0, 0, 1],
            times: 1,
        };
        record.packet_sockets.push(PacketSocket {
            number,
            file,
            protocol: 0x9302,
            interface: number,
            members: [member].into(),
            ..socket.clone()
        });
        record.addresses.push(InterfaceAddress {
            net: INITIAL,
            interface: number,
            host: host.clone(),
            prefix_len: 32,
            peer: None,
            broadcast: None,
            label: name.clone(),
            scope: scope::UNIVERSE,
            flags: address_flags::PERMANENT,
            protocol: 0,
            metric: 0,
            valid_until: None,
            preferred_until: None,
            temporary: None,
            attempt: 0,
            is_in_question: false,
        });
        record.routes.push(route(host, number));
        record.rules.push(rule(number, name));
    }
    Ok(record)
}

fn route(host: Host, interface: u32) -> Route {
    let hop = RouteHop {
        gateway: None,
        interface,
        is_on_link: false,
        weight: 1,
    };
    Route {
        net: INITIAL,
        table: table::MAIN,
        to: RoutePrefix { host, len: 32 },
        kind: Kind::Unicast.rtm(),
        type_of_service: 0,
        way: RouteWay::Hops([hop].into()),
        source: None,
        metric: 0,
        protocol: protocol::STATIC,
        scope: scope::LINK,
        preference: 0,
        metrics: None,
    }
}

/// One for what comes in by the interface `name`.
fn rule(priority: u32, name: Name) -> RouteRule {
    RouteRule {
        net: INITIAL,
        priority,
        from: None,
        to: None,
        comes_by: Some(name),
        leaves_by: None,
        type_of_service: 0,
        mark: 0,
        mask: 0,
        users: None,
        transport: 0,
        source_ports: None,
        ports: None,
        marks: RuleMarks::default(),
        action: RuleAction::Lookup(table::MAIN),
        passes_over: None,
        protocol: protocol::STATIC,
    }
}

/// Has `net` let go of its addresses and routes at once. As it ends, it takes
/// them from one interface after the other.
fn clear(net: &Net) -> TestResult {
    let cleared = net.change(|draft| {
        draft.clear_paths();
        Ok::<_, Errno>(())
    });
    cleared.map_err(|_| "a namespace keeps its addresses")
}

/// One that hears of the interfaces of `net`, as the only one of `record`.
fn listener(net: &NetNs, record: &mut Record) -> Result<Arc<NetlinkSocket>, &'static str> {
    let opener = Arc::new(Cred::root());
    let socket = NetlinkSocket::opened(SOCK_RAW, Protocol::Route, opener, net.clone());
    let socket = socket.map_err(|_| "no socket of netlink")?;
    let words = [AF_NETLINK, PORT, RTMGRP_LINK];
    let bound = socket.bind(words.map(u32::to_ne_bytes).as_flattened());
    bound.map_err(|_| "a socket of netlink is not bound")?;
    let recorded = socket.record(1, INITIAL, 1, record);
    recorded.map_err(|_| "a socket of netlink is not in the record")?;
    Ok(socket)
}

pub fn many_devices_go_on() -> TestResult {
    work::start_orphans();
    take_as_long(|count| {
        let mut record = devices(count)?;
        let net = NetNs::new(&Cred::root()).map_err(|_| "no new namespace")?;
        in_few_changes(&net, || {
            let all = &record.all_interfaces[0];
            let made = known::take_again(&net, all, &record.interfaces, &record.tun_devices);
            made.map_err(|_| "no such devices")
        })?;
        let there = net.config().links.len();
        let paths = time_of(|| {
            let paths = routes::go_on(&record, &net, INITIAL);
            paths.map_err(|_| "no addresses and routes")
        })?;
        let sockets = record.packet_sockets.iter().map(|left| {
            let no_ring = |_: &_| Err(Why::Value("a ring"));
            let socket = packet::PacketSocket::arrived(left, net.clone(), &record, no_ring);
            Ok((left.number, socket?))
        });
        let sockets = sockets.collect::<Result<Vec<_>, Why>>();
        let sockets = sockets.map_err(|_| "a packet socket does not arrive")?;
        in_few_changes(&net, || {
            let entered = packet::record::enter(&record, &sockets);
            let entered = entered.and_then(|()| packet::record::go_on(&record, &sockets));
            entered.map_err(|_| "packet sockets do not go on")
        })?;
        let listener = [(1, listener(&net, &mut record)?)];
        let heard = time_of(|| {
            let done = netlink::record::go_on(&record, &listener);
            done.map_err(|_| "netlink does not go on")
        })?;
        let [(_, listener)] = listener;
        let has_lost = listener.take_error().is_some();
        listener.close();
        let config = net.config();
        let addresses = config.addresses.len();
        let devices = config.links.iter().filter(|link| link.index() >= FIRST);
        let has_groups = devices.map(|link| link.multicast.len()).all(|len| len == 1);
        net.packets.clear();
        clear(&net)?;
        drop((net, config, sockets, listener));
        // They have to give their memory back before there are others.
        wait_for_work()?;
        check(there == count as usize + 1, "a device is not there")?;
        check(addresses == count as usize, "an address is not there")?;
        check(has_groups, "a packet socket gets no group")?;
        check(!has_lost, "netlink tells of other devices")?;
        Ok([("paths", paths), ("netlink", heard)])
    })
}

/// The most ports of a bridge here, and VLANs of an interface.
const PORTS: u32 = 1000;
/// Interfaces that somebody made, the last of `count`, after what they need.
type Kinds = fn(u32) -> Vec<MadeOf>;

fn on(interface: u32) -> InterfacePlace {
    InterfacePlace {
        net: INITIAL,
        interface: FIRST + interface,
    }
}

/// Each on the first one.
fn macvlans(count: u32) -> Vec<MadeOf> {
    let one = |_| {
        MadeOf::Macvlan(Macvlan {
            lower: on(0),
            mode: 4,
        })
    };
    [MadeOf::Nothing]
        .into_iter()
        .chain((1..count).map(one))
        .collect()
}

/// Some on each of the first ones.
fn vlans(count: u32) -> Vec<MadeOf> {
    let below = count.div_ceil(PORTS);
    let one = |at: u32| match at < below {
        true => MadeOf::Nothing,
        false => MadeOf::Vlan(Vlan {
            lower: on(at % below),
            protocol: 0x8100,
            id: (at / below) as u16,
            flags: 1,
            has_own_address: true,
        }),
    };
    (0..count).map(one).collect()
}

/// Pairs, of which one end may be a port.
fn veths(count: u32) -> Vec<MadeOf> {
    (0..count).map(|at| MadeOf::Veth(on(at ^ 1))).collect()
}

fn made_of(kinds: Vec<MadeOf>, ports: bool) -> Result<Record, &'static str> {
    let mut record = *machine();
    let (all, interfaces) =
        record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    let lo = interfaces.first().ok_or("no lo")?;
    record.all_interfaces.push(all);
    record.interfaces.push(lo.clone());
    let count = kinds.len() as u32;
    let bridges = match ports {
        true => (count / 2).div_ceil(PORTS),
        false => 0,
    };
    let kinds = kinds.into_iter();
    let bridge = |_| MadeOf::Bridge(samples::bridge_without_tree().into());
    for (number, is) in (FIRST..).zip(kinds.chain((0..bridges).map(bridge))) {
        record.interfaces.push(Interface {
            number,
            name: Name(format!("made{number}").into()),
            marks: InterfaceMarks::UP,
            mtu: 1400,
            ..lo.clone()
        });
        record.made_interfaces.push(MadeInterface {
            net: INITIAL,
            interface: number,
            address: [2, 0, 0, 0, (number >> 8) as u8, number as u8],
            has_carrier: true,
            is,
        });
    }
    for bridge in 0..bridges {
        let its = (bridge * PORTS..count / 2).take(PORTS as usize);
        record
            .bridge_ports
            .extend(its.zip(1..).map(|(at, number)| BridgePort {
                bridge: FIRST + count + bridge,
                tree: None,
                ..samples::port(number, FIRST + 2 * at)
            }));
    }
    Ok(record)
}

pub fn many_made_interfaces_go_on() -> TestResult {
    work::start_orphans();
    take_as_long(|count| {
        let time = |kinds: Kinds, with_bridges| {
            let record = made_of(kinds(count), with_bridges)?;
            let net = NetNs::new(&Cred::root()).map_err(|_| "no new namespace")?;
            let mut made = Duration::ZERO;
            in_few_changes(&net, || {
                made = time_of(|| {
                    let made = made::go_on(&record, |_| Ok(net.clone()));
                    made.map_err(|_| "no such interfaces")
                })?;
                Ok(())
            })?;
            in_few_changes(&net, || {
                let raised = routes::go_on(&record, &net, INITIAL);
                raised.map_err(|_| "they do not come up")
            })?;
            let config = net.config();
            let there = config.links.len();
            let ports = config.links.iter().filter(|link| link.master != 0).count();
            clear(&net)?;
            drop((net, config));
            wait_for_work()?;
            check(
                there == record.interfaces.len(),
                "an interface is not there",
            )?;
            check(ports == record.bridge_ports.len(), "a port is not there")?;
            Ok::<_, &str>(made)
        };
        let dummies: Kinds = |count| (0..count).map(|_| MadeOf::Nothing).collect();
        Ok([
            ("dummies", time(dummies, false)?),
            ("macvlans", time(macvlans, false)?),
            ("VLANs", time(vlans, false)?),
            ("ports of bridges", time(veths, true)?),
        ])
    })
}
