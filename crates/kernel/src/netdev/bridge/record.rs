//! Bridges in the record of the programs that the next kernel goes on with:
//! their settings, their ports, the stations that they know with the time when
//! each was heard, and what they know of the spanning tree. So a port that
//! forwards does so from the start and does not listen first.
//!
//! No group of multicast is known here, as frames to one go to every port. The
//! messages of a spanning tree that were on their way are lost, as any may be.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to see to it here.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{pin::Pin, sync::atomic::Ordering, time::Duration};

use abi::Errno;
use handover::{
    parts::{
        self, BridgePort, BridgePortMarks, BridgePortTree, BridgeStation, BridgeStations,
        BridgeTree, PortVlans, StationIs, VlanRange,
    },
    Why,
};
use net::{
    bridge::{Flags, Origin, State, Station, Vlans},
    netlink::ifla_br,
    spanning_tree::{self, Claim, Id, Times, Tree, Wanted},
    wire::ethernet::Mac,
    Instant,
};

use super::{tree::Speaker, Bridge, Layout, Member};
use crate::{
    inet,
    kexec::memory::{boxed, gather, list_of, push},
    netdev::Port,
    process::work::{self, By, Work},
    sched::timer::{self, Expiry, TimerKey},
};

/// How long a port that forwarded is waited for until its card has found its
/// link.
const PATIENCE: Duration = Duration::from_secs(10);

/// The marks have the bits of the flags, and there is one for each.
const _: () = {
    let pairs = [
        (BridgePortMarks::HAIRPIN, Flags::HAIRPIN),
        (BridgePortMarks::LEARNING, Flags::LEARNING),
        (BridgePortMarks::FLOOD, Flags::FLOOD),
        (BridgePortMarks::MULTICAST_FLOOD, Flags::MULTICAST_FLOOD),
        (BridgePortMarks::BROADCAST_FLOOD, Flags::BROADCAST_FLOOD),
        (BridgePortMarks::ISOLATED, Flags::ISOLATED),
        (BridgePortMarks::LOCKED, Flags::LOCKED),
    ];
    assert!(pairs.len() == super::SWITCHES.len());
    let mut at = 0;
    while at < pairs.len() {
        assert!(pairs[at].0 .0 == pairs[at].1 .0);
        at += 1;
    }
};
const FLAGS: u32 = BridgePortMarks::WORKS.0 - 1;

fn vlans_left(vlans: &Vlans) -> Result<PortVlans, Errno> {
    let all = vlans.ranges();
    let mut ranges = list_of(all.clone().count())?;
    ranges.extend(all.map(|(first, last, leaves_untagged)| VlanRange {
        first,
        last,
        leaves_untagged,
    }));
    Ok(PortVlans {
        untagged: vlans.pvid,
        ranges,
    })
}

fn vlans_again(left: &PortVlans) -> Vlans {
    let PortVlans { untagged, ranges } = left;
    let mut vlans = Vlans::default();
    for range in ranges {
        let VlanRange {
            first,
            last,
            leaves_untagged,
        } = *range;
        for vid in first..=last {
            vlans.add(vid, leaves_untagged, false);
        }
    }
    vlans.pvid = *untagged;
    vlans
}

fn nanos(time: Duration) -> u64 {
    time.as_nanos() as u64
}

fn tree_left(tree: &Tree) -> BridgeTree {
    let setup = tree.setup();
    let Times {
        max_age,
        hello,
        forward_delay,
    } = tree.times;
    let at = |time: Option<Instant>| time.map(Instant::nanos);
    BridgeTree {
        speaks: setup.speaks,
        is_up: setup.up,
        max_age: nanos(max_age),
        hello_time: nanos(hello),
        forward_delay: nanos(forward_delay),
        root: tree.root.0,
        cost: tree.cost,
        root_port: tree.root_port,
        is_changing: tree.change,
        has_seen_change: tree.detected,
        hello: at(tree.hello),
        notice: at(tree.notice),
        settled: at(tree.settled),
    }
}

fn port_of_tree_left(port: &spanning_tree::Port) -> BridgePortTree {
    let Claim {
        root,
        cost,
        bridge,
        port: number,
    } = port.claim;
    let at = |time: Option<Instant>| time.map(Instant::nanos);
    BridgePortTree {
        root: root.0,
        cost,
        bridge: bridge.0,
        port: number,
        since: port.since.nanos(),
        acknowledges: port.acknowledge,
        is_pending: port.pending,
        aged: at(port.aged),
        forward: at(port.forward),
        hold: at(port.hold),
    }
}

fn port_of_tree_again(left: &BridgePortTree, wanted: Wanted, state: State) -> spanning_tree::Port {
    let BridgePortTree {
        root,
        cost,
        bridge,
        port,
        since,
        acknowledges,
        is_pending,
        aged,
        forward,
        hold,
    } = left;
    let claim = Claim {
        root: Id(*root),
        cost: *cost,
        bridge: Id(*bridge),
        port: *port,
    };
    let mut again = spanning_tree::Port::again(wanted, state, claim, Instant(*since));
    (again.acknowledge, again.pending) = (*acknowledges, *is_pending);
    let at = |time: &Option<u64>| time.map(Instant);
    (again.aged, again.forward, again.hold) = (at(aged), at(forward), at(hold));
    again
}

impl Bridge {
    /// The bridge and its ports, of the interface `number` in the namespace
    /// `net`.
    pub fn recorded(
        &self,
        net: u32,
        number: u32,
    ) -> Result<(Box<parts::Bridge>, Vec<BridgePort>), Errno> {
        let Self {
            me: _,
            own: _,
            speaker,
            called: _,
            layout: _,
            chosen_mac,
            chosen_mtu,
            // They are in sections of their own.
            stations: _,
            known: _,
            // By the flags, and by packet sockets, which ask again.
            promiscuous: _,
            learned: _,
            sweeping: _,
            waits: _,
        } = self;
        let layout = self.layout();
        let Layout {
            switch,
            members,
            values,
            mac,
            // Of its ports or its interface.
            mtu: _,
            // The tree and the settings say it.
            hurried: _,
            most_learned: _,
        } = &*layout;
        let mut ports = list_of(members.len())?;
        for (port, member) in switch.ports.iter().zip(members) {
            ports.push(port_left(net, number, port, member)?);
        }
        let own = parts::Bridge {
            settings: *values,
            vlans: vlans_left(&switch.own)?,
            address: mac.map(|mac| mac.0),
            has_own_address: chosen_mac.load(Ordering::Relaxed),
            has_own_mtu: chosen_mtu.load(Ordering::Relaxed),
            tree: None,
        };
        let mut own = boxed(own)?;
        // Nothing here asks for memory.
        if let Some(speaker) = speaker.lock().as_deref() {
            own.tree = Some(tree_left(&speaker.tree));
            for left in &mut ports {
                // A bridge may be about to follow its tree.
                let port = speaker.tree.port(left.number);
                left.tree = port.map(port_of_tree_left);
                left.state = port.map_or(left.state, |port| port.state as u8);
            }
        }
        Ok((own, ports))
    }

    /// The stations that it knows.
    pub fn recorded_stations(&self, net: u32, number: u32) -> Result<Vec<BridgeStations>, Errno> {
        let mut all: Vec<BridgeStations> = Vec::new();
        let mut some = Vec::new();
        for shard in &self.stations {
            gather(&mut some, |take| {
                shard.lock().iter().for_each(|station| take(&station));
            })?;
            for (mac, vlan, station) in &some {
                let has_room = |last: &BridgeStations| last.stations.len() < BridgeStations::MOST;
                if !all.last().is_some_and(has_room) {
                    let next = BridgeStations {
                        net,
                        bridge: number,
                        stations: Vec::new(),
                    };
                    push(&mut all, next)?;
                }
                let last = all.last_mut().expect("it has just been added");
                push(&mut last.stations, station_left(*mac, *vlan, station))?;
            }
        }
        Ok(all)
    }

    /// Has the bridge, which is new, have those of `ports` that are there, with
    /// the interface of each, and know the `stations` that are behind them or
    /// the bridge itself. It leaves its ports as they are until it
    /// [goes on](Bridge::went_on).
    pub fn enter<'a>(
        &self,
        left: &parts::Bridge,
        ports: &[(&BridgePort, Arc<Port>)],
        stations: impl Iterator<Item = &'a BridgeStation>,
    ) -> Result<(), Errno> {
        self.lay_out(|layout| {
            for (left, port) in ports {
                let (port, member) = port_again(left, port).ok_or(Errno::EINVAL)?;
                // They come in the order of their numbers.
                layout.switch.ports.push(port);
                layout.members.push(member);
            }
            Ok(())
        })?;
        // They come in the order of their numbers.
        let place = |number: u16| ports.binary_search_by_key(&number, |(left, _)| left.number);
        for left in stations.filter(|left| left.port == 0 || place(left.port).is_ok()) {
            let (mac, vlan, station) = station_again(left);
            self.edit(self.shard(mac), |shard| shard.put(mac, vlan, station));
        }
        if let Some(tree) = &left.tree {
            let layout = self.layout();
            let tree = tree_again(tree, &layout, ports);
            *self.speaker.lock() = Some(Speaker::again(tree));
        }
        Ok(())
    }

    /// Has the bridge follow its ports, which are up again if they were.
    pub(in crate::netdev) fn went_on(&self) {
        if !self.waits.swap(false, Ordering::Relaxed) {
            return;
        }
        self.arm();
        if self.layout().members.iter().any(|member| member.awaited) {
            timer::arm(crate::time::now() + PATIENCE, self.late());
        }
    }

    /// Has a kernel thread take the ports that still have no link for closed.
    /// A timer cannot do that itself.
    pub fn stop_waiting(&self) {
        work::orphan(self.late());
    }

    fn late(&self) -> Arc<Late> {
        Arc::new(Late {
            bridge: self.me.clone(),
            place: work::Place::new(),
        })
    }
}

/// The end of the [`PATIENCE`], first as a timer and then as work.
struct Late {
    bridge: Weak<Bridge>,
    place: work::Place,
}

impl Expiry for Late {
    fn expire(self: Arc<Self>, _key: TimerKey) {
        work::orphan(self);
    }
}

impl Work for Late {
    fn run(self: Arc<Self>, _: By) {
        let Some(bridge) = self.bridge.upgrade() else {
            return;
        };
        // It fails if the bridge has gone, and its ports with it.
        let _ = bridge.change(|layout| {
            let all = layout.members.iter_mut();
            all.for_each(|member| member.awaited = false);
            Ok(())
        });
    }

    fn place(&self) -> Pin<&work::Place> {
        // SAFETY: each is made in an `Arc`, which it never leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }
}

fn port_left(
    net: u32,
    bridge: u32,
    port: &net::bridge::Port,
    member: &Member,
) -> Result<BridgePort, Errno> {
    let net::bridge::Port {
        number,
        state,
        flags,
        vlans,
    } = port;
    let Member {
        port: interface,
        values,
        // Those of the interface.
        mac: _,
        mtu: _,
        works,
        chosen_cost,
        awaited: _,
    } = member;
    let mut marks = BridgePortMarks(flags.0);
    for (is_set, mark) in [
        (works, BridgePortMarks::WORKS),
        (chosen_cost, BridgePortMarks::HAS_OWN_COST),
    ] {
        if *is_set {
            marks = marks.with(mark);
        }
    }
    let place = interface.place().ok_or(Errno::ENODEV)?;
    Ok(BridgePort {
        net,
        bridge,
        number: *number,
        interface: place.index,
        state: *state as u8,
        marks,
        settings: *values,
        vlans: vlans_left(vlans)?,
        tree: None,
    })
}

/// Whether this kernel has the state of the port `left`. This takes no memory.
pub fn check(left: &BridgePort) -> Result<(), Why> {
    State::new(left.state)
        .map(drop)
        .ok_or(Why::Value("no such state of a port"))
}

fn port_again(left: &BridgePort, interface: &Arc<Port>) -> Option<(net::bridge::Port, Member)> {
    let BridgePort {
        net: _,
        bridge: _,
        number,
        interface: _,
        state,
        marks,
        settings,
        vlans,
        // The caller has it make a tree of all.
        tree: _,
    } = left;
    let port = net::bridge::Port {
        number: *number,
        state: State::new(*state)?,
        flags: Flags(marks.0 & FLAGS),
        vlans: vlans_again(vlans),
    };
    let link = interface.link()?;
    let works = marks.contains(BridgePortMarks::WORKS);
    let member = Member {
        port: interface.clone(),
        values: *settings,
        mac: link.interface.mac,
        mtu: link.mtu,
        works,
        chosen_cost: marks.contains(BridgePortMarks::HAS_OWN_COST),
        awaited: works,
    };
    Some((port, member))
}

/// The tree of a bridge with `layout`, which has `ports`.
fn tree_again(left: &BridgeTree, layout: &Layout, ports: &[(&BridgePort, Arc<Port>)]) -> Tree {
    let BridgeTree {
        speaks,
        is_up,
        max_age,
        hello_time,
        forward_delay,
        root,
        cost,
        root_port,
        is_changing,
        has_seen_change,
        hello,
        notice,
        settled,
    } = left;
    let mut again = Vec::with_capacity(ports.len());
    let all = layout.switch.ports.iter().zip(&layout.members).zip(ports);
    for ((port, member), (left, _)) in all {
        if let Some(tree) = &left.tree {
            let wanted = member.wanted(port.number, member.works, None);
            again.push(port_of_tree_again(tree, wanted, port.state));
        }
    }
    let mut setup = super::tree::setup(layout, *is_up);
    setup.speaks = *speaks;
    let mut tree = Tree::again(setup, again);
    tree.times = Times {
        max_age: Duration::from_nanos(*max_age),
        hello: Duration::from_nanos(*hello_time),
        forward_delay: Duration::from_nanos(*forward_delay),
    };
    (tree.root, tree.cost, tree.root_port) = (Id(*root), *cost, *root_port);
    (tree.change, tree.detected) = (*is_changing, *has_seen_change);
    let at = |time: &Option<u64>| time.map(Instant);
    (tree.hello, tree.notice, tree.settled) = (at(hello), at(notice), at(settled));
    tree.excuse_silence(inet::now());
    tree.seek_lost_root(inet::now());
    tree
}

fn station_left(mac: Mac, vlan: u16, station: &Station) -> BridgeStation {
    let Station {
        port,
        origin,
        sticky,
        automatic,
        updated,
        used,
    } = *station;
    BridgeStation {
        vlan,
        address: mac.0,
        port,
        is: match origin {
            Origin::Learned => StationIs::Learned,
            Origin::Added => StationIs::Added,
            Origin::Static => StationIs::Static,
            Origin::Local => StationIs::Local,
        },
        is_sticky: sticky,
        is_automatic: automatic,
        heard: updated.nanos(),
        used: used.nanos(),
    }
}

fn station_again(left: &BridgeStation) -> (Mac, u16, Station) {
    let BridgeStation {
        vlan,
        address,
        port,
        is,
        is_sticky,
        is_automatic,
        heard,
        used,
    } = left;
    let station = Station {
        port: *port,
        origin: match is {
            StationIs::Learned => Origin::Learned,
            StationIs::Added => Origin::Added,
            StationIs::Static => Origin::Static,
            StationIs::Local => Origin::Local,
        },
        sticky: *is_sticky,
        automatic: *is_automatic,
        updated: Instant(*heard),
        used: Instant(*used),
    };
    (Mac(*address), *vlan, station)
}

/// The bridge of `left` without its ports, in no namespace yet.
pub fn arrived(left: &parts::Bridge) -> Arc<Port> {
    let parts::Bridge {
        settings,
        vlans,
        address,
        has_own_address,
        // It is that once its interface has its MTU.
        has_own_mtu: _,
        // It comes with the ports.
        tree: _,
    } = left;
    let port = super::port(*has_own_address);
    let bridge = super::above::bridge_of(&port).expect("it is one");
    bridge.waits.store(true, Ordering::Relaxed);
    let _ = bridge.lay_out(|layout| {
        layout.values = *settings;
        let get = |kind| layout.get(kind);
        let (filtering, protocol) = (get(ifla_br::VLAN_FILTERING), get(ifla_br::VLAN_PROTOCOL));
        let most = get(ifla_br::FDB_MAX_LEARNED) as usize;
        layout.switch.vlan_filtering = filtering != 0;
        layout.switch.vlan_protocol = protocol as u16;
        layout.switch.own = vlans_again(vlans);
        layout.most_learned = Some(most).filter(|&most| most != 0);
        layout.mac = address.map(Mac);
        Ok(())
    });
    port
}
