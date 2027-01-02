//! `bridge`: an interface that joins the links of others. A frame that comes
//! by a port leaves by the port its receiver was heard on, or by all, and the
//! bridge's own interface is one more station.
//!
//! What a frame needs to know of the ports and settings is a [`Layout`],
//! published for each CPU to read its own copy. The stations heard are split
//! by their address over locks that a frame holds for one look each.
//!
//! A port forwards while it and the bridge are up and it has its link, if
//! the spanning tree lets it: see [`tree`]. The bridge's own link is there
//! while some port forwards; its MAC is the lowest of its ports' and its MTU
//! the smallest, unless an administrator chose them. [`Bridge::refresh`]
//! brings all that in line after something about a port or the bridge
//! changed.
//!
//! Lock order: a configuration's writer, a bridge's speaker, a layout's
//! writer, a shard of stations. A link is announced under the first, and what
//! is said of a port has its place in the tree, so nobody announces one or
//! changes a configuration with any of the others: [`Bridge::finish`] does
//! that once they are free.

pub mod record;
mod tree;

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::Bound,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use ::filter::context::Hook;
use abi::Errno;
use net::{
    bridge::{Audience, Flags, Heard, Origin, State, Station, Stations, Switch},
    netlink::{ifla_br, ifla_brport},
    spanning_tree::Wanted,
    wire::{
        ethernet::{ethertype, Mac},
        ipv6,
    },
    Packet,
};
use spin::Once;

pub use self::tree::{start, PortReport, Report};
use self::tree::{Outcome, Speaker};
use super::{
    above, backlog, Count, Device, Frame, Kind, Link, Offloads, Port, What, ETHERNET_MTU, MIN_MTU,
};
use crate::{
    inet::{
        self,
        netfilter::{
            frame::{self as filter, Again, Way},
            Passage,
        },
    },
    sched::timer::{self, Expiry, TimerKey},
    sync::{IrqSpinLock, Published},
};

/// The largest MTU, as on Linux.
pub const MAX_MTU: usize = 65535;

pub const SHARDS: usize = 64;
/// The most stations one shard learns: any station on a link can send frames
/// from any address.
const MOST_IN_SHARD: usize = 1024;
/// How often stations that nobody heard for long are looked for.
const SWEEP: Duration = Duration::from_secs(10);

/// The addresses 802.1D keeps for the protocols of switches: those of
/// spanning trees, which pass here, pauses, which never do, and others, which
/// pass if the administrator says so.
const RESERVED: [u8; 5] = [0x01, 0x80, 0xc2, 0x00, 0x00];
/// `BR_KERNEL_STP` and `BR_USER_STP`, what [`ifla_br::STP_STATE`] is when it
/// is not zero, and `BR_STP_MODE_USER`, which chooses the second.
pub mod stp {
    pub const KERNEL: u64 = 1;
    pub const USER: u64 = 2;
    pub const MODE_USER: u64 = 1;
}

/// The forward delays a spanning tree may have.
const TREE_DELAYS: (u64, u64) = (200, 3000);

/// Where spanning trees speak.
pub const GROUP_ADDRESS: Mac = Mac([0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]);

/// A setting of a bridge or of a port, as netlink and sysfs have it.
pub struct Setting {
    /// The netlink attribute, and how many bytes it has.
    pub kind: u16,
    pub size: usize,
    /// The file in sysfs.
    pub name: &'static str,
    /// What it is until somebody sets it.
    pub initial: u64,
    /// The least and the most it may be. The settings of multicast are kept
    /// for who reads them: groups go to every port. So are those of counters
    /// that nothing here reads, and of a chain of arptables that nothing
    /// fills. [`Layout::set`] and [`Layout::set_port`] refuse what a
    /// network would miss.
    pub range: (u64, u64),
}

const fn setting(
    kind: u16,
    size: usize,
    name: &'static str,
    initial: u64,
    range: (u64, u64),
) -> Setting {
    Setting {
        kind,
        size,
        name,
        initial,
        range,
    }
}

const ANY: (u64, u64) = (0, u64::MAX);
const FLAG: (u64, u64) = (0, 1);

/// Times are in hundredths of a second.
pub const SETTINGS: [Setting; 34] = {
    use ifla_br::*;
    [
        setting(FORWARD_DELAY, 4, "forward_delay", 1500, ANY),
        setting(HELLO_TIME, 4, "hello_time", 200, (100, 1000)),
        setting(MAX_AGE, 4, "max_age", 2000, (600, 4000)),
        setting(AGEING_TIME, 4, "ageing_time", 30000, (0, u32::MAX as u64)),
        setting(STP_MODE, 4, "", 0, (0, 2)),
        setting(STP_STATE, 4, "stp_state", 0, ANY),
        setting(PRIORITY, 2, "priority", 32768, (0, 65535)),
        setting(VLAN_FILTERING, 1, "vlan_filtering", 0, FLAG),
        setting(
            VLAN_PROTOCOL,
            2,
            "vlan_protocol",
            ethertype::VLAN as u64,
            ANY,
        ),
        setting(GROUP_FWD_MASK, 2, "group_fwd_mask", 0, (0, 0xffff)),
        setting(MCAST_ROUTER, 1, "multicast_router", 1, (0, 2)),
        setting(MCAST_SNOOPING, 1, "multicast_snooping", 1, FLAG),
        setting(
            MCAST_QUERY_USE_IFADDR,
            1,
            "multicast_query_use_ifaddr",
            0,
            FLAG,
        ),
        setting(MCAST_QUERIER, 1, "multicast_querier", 0, FLAG),
        setting(MCAST_HASH_ELASTICITY, 4, "hash_elasticity", 16, ANY),
        setting(MCAST_HASH_MAX, 4, "hash_max", 4096, ANY),
        setting(
            MCAST_LAST_MEMBER_CNT,
            4,
            "multicast_last_member_count",
            2,
            ANY,
        ),
        setting(
            MCAST_STARTUP_QUERY_CNT,
            4,
            "multicast_startup_query_count",
            2,
            ANY,
        ),
        setting(
            MCAST_LAST_MEMBER_INTVL,
            8,
            "multicast_last_member_interval",
            100,
            ANY,
        ),
        setting(
            MCAST_MEMBERSHIP_INTVL,
            8,
            "multicast_membership_interval",
            26000,
            ANY,
        ),
        setting(
            MCAST_QUERIER_INTVL,
            8,
            "multicast_querier_interval",
            25500,
            ANY,
        ),
        setting(MCAST_QUERY_INTVL, 8, "multicast_query_interval", 12500, ANY),
        setting(
            MCAST_QUERY_RESPONSE_INTVL,
            8,
            "multicast_query_response_interval",
            1000,
            ANY,
        ),
        setting(
            MCAST_STARTUP_QUERY_INTVL,
            8,
            "multicast_startup_query_interval",
            3125,
            ANY,
        ),
        setting(NF_CALL_IPTABLES, 1, "nf_call_iptables", 0, FLAG),
        setting(NF_CALL_IP6TABLES, 1, "nf_call_ip6tables", 0, FLAG),
        setting(NF_CALL_ARPTABLES, 1, "nf_call_arptables", 0, FLAG),
        setting(VLAN_DEFAULT_PVID, 2, "default_pvid", 1, (0, 4094)),
        setting(VLAN_STATS_ENABLED, 1, "vlan_stats_enabled", 0, FLAG),
        setting(MCAST_STATS_ENABLED, 1, "multicast_stats_enabled", 0, FLAG),
        setting(MCAST_IGMP_VERSION, 1, "multicast_igmp_version", 2, (2, 3)),
        setting(MCAST_MLD_VERSION, 1, "multicast_mld_version", 1, (1, 2)),
        setting(VLAN_STATS_PER_PORT, 1, "vlan_stats_per_port", 0, FLAG),
        setting(FDB_MAX_LEARNED, 4, "", 0, ANY),
    ]
};

/// The settings of a port that are switches of [`Flags`].
pub const SWITCHES: [(Flags, u16, &str); 7] = {
    use ifla_brport::*;
    [
        (Flags::HAIRPIN, MODE, "hairpin_mode"),
        (Flags::LEARNING, LEARNING, "learning"),
        (Flags::FLOOD, UNICAST_FLOOD, "unicast_flood"),
        (Flags::MULTICAST_FLOOD, MCAST_FLOOD, "multicast_flood"),
        (Flags::BROADCAST_FLOOD, BCAST_FLOOD, "broadcast_flood"),
        (Flags::ISOLATED, ISOLATED, "isolated"),
        (Flags::LOCKED, LOCKED, "locked"),
    ]
};

/// The others.
pub const PORT_SETTINGS: [Setting; 13] = {
    use ifla_brport::*;
    [
        setting(PRIORITY, 2, "priority", 32, (0, 63)),
        setting(COST, 4, "path_cost", 100, (1, 65535)),
        setting(GUARD, 1, "bpdu_guard", 0, FLAG),
        setting(PROTECT, 1, "root_block", 0, FLAG),
        setting(FAST_LEAVE, 1, "multicast_fast_leave", 0, FLAG),
        setting(PROXYARP, 1, "proxyarp", 0, FLAG),
        setting(PROXYARP_WIFI, 1, "proxyarp_wifi", 0, FLAG),
        setting(MCAST_TO_UCAST, 1, "multicast_to_unicast", 0, FLAG),
        setting(MULTICAST_ROUTER, 1, "multicast_router", 1, (0, 3)),
        setting(GROUP_FWD_MASK, 2, "group_fwd_mask", 0, (0, 0xffff)),
        setting(NEIGH_SUPPRESS, 1, "neigh_suppress", 0, FLAG),
        setting(VLAN_TUNNEL, 1, "vlan_tunnel", 0, FLAG),
        setting(MCAST_EHT_HOSTS_LIMIT, 4, "", 512, ANY),
    ]
};

/// What a bridge holds of a port beside what its [`Switch`] does.
#[derive(Clone)]
pub struct Member {
    pub port: Arc<Port>,
    /// One for each of [`PORT_SETTINGS`].
    values: [u64; PORT_SETTINGS.len()],
    mac: Mac,
    mtu: usize,
    /// The port and the bridge were up, with a link, when the bridge looked
    /// last: it starts to forward when that comes to be.
    works: bool,
    /// An administrator chose the path cost: it follows the speed no more.
    chosen_cost: bool,
    /// It had a link under the last kernel, and counts as if it had it still
    /// until its card has found that.
    awaited: bool,
}

/// The path cost of a port, by the speed of its link.
fn cost_of(port: &Port) -> u64 {
    let speed = port.device().and_then(|device| device.speed_duplex());
    match speed.map(|(speed, _)| speed) {
        Some(100) => 19,
        Some(1000) => 5,
        Some(2500) => 4,
        Some(5000) => 3,
        Some(10_000) => 2,
        Some(speed) if speed > 10_000 && speed != u32::MAX => 1,
        _ => 100,
    }
}

impl Member {
    pub fn get(&self, kind: u16) -> u64 {
        let at = PORT_SETTINGS.iter().position(|s| s.kind == kind);
        at.map_or(0, |at| self.values[at])
    }

    fn put(&mut self, kind: u16, value: u64) {
        if let Some(at) = PORT_SETTINGS.iter().position(|s| s.kind == kind) {
            self.values[at] = value;
        }
    }

    /// The identifier of port `number` in the spanning tree.
    pub fn id(&self, number: u16) -> u16 {
        (self.get(ifla_brport::PRIORITY) as u16) << 10 | number
    }

    /// How the spanning tree is to have it as port `number`.
    fn wanted(&self, number: u16, works: bool, before: Option<State>) -> Wanted {
        Wanted {
            number,
            works,
            before,
            cost: self.get(ifla_brport::COST) as u32,
            id: self.id(number),
            guard: self.get(ifla_brport::GUARD) != 0,
            root_block: self.get(ifla_brport::PROTECT) != 0,
        }
    }
}

/// The ports and settings of a bridge.
#[derive(Clone)]
pub struct Layout {
    pub switch: Switch,
    /// Beside the ports of the switch.
    pub members: Vec<Member>,
    /// One for each of [`SETTINGS`].
    values: [u64; SETTINGS.len()],
    /// The address and the MTU of the bridge's own interface, as far as the
    /// ports or an administrator say them.
    mac: Option<Mac>,
    mtu: usize,
    /// How long a station that nobody hears counts while the spanning tree
    /// changes.
    hurried: Option<Duration>,
    /// The most stations that are learned, if there is a limit.
    most_learned: Option<usize>,
}

impl Layout {
    fn new() -> Layout {
        let mut switch = Switch::default();
        switch.own.add(1, true, true);
        Layout {
            switch,
            members: Vec::new(),
            values: core::array::from_fn(|at| SETTINGS[at].initial),
            mac: None,
            mtu: ETHERNET_MTU,
            hurried: None,
            most_learned: None,
        }
    }

    pub fn get(&self, kind: u16) -> u64 {
        let at = SETTINGS.iter().position(|s| s.kind == kind);
        at.map_or(0, |at| self.values[at])
    }

    /// Sets what the attribute `kind` names: `EOPNOTSUPP` for one there is
    /// not, `ERANGE` for a value it cannot have.
    pub fn set(&mut self, kind: u16, mut value: u64) -> Result<(), Errno> {
        let speaks = self.get(ifla_br::STP_STATE);
        let at = SETTINGS.iter().position(|s| s.kind == kind);
        let at = at.ok_or(Errno::EOPNOTSUPP)?;
        let (least, most) = SETTINGS[at].range;
        if !(least..=most).contains(&value) {
            return Err(Errno::ERANGE);
        }
        let (shortest, longest) = TREE_DELAYS;
        match kind {
            ifla_br::FORWARD_DELAY if speaks != 0 && !(shortest..=longest).contains(&value) => {
                return Err(Errno::ERANGE);
            }
            ifla_br::STP_MODE if speaks != 0 && value != self.values[at] => {
                return Err(Errno::EBUSY);
            }
            ifla_br::STP_STATE if value != 0 && speaks != 0 => value = speaks,
            ifla_br::STP_STATE if value != 0 => {
                value = match self.get(ifla_br::STP_MODE) {
                    stp::MODE_USER => stp::USER,
                    _ => stp::KERNEL,
                };
                let delay = self.get(ifla_br::FORWARD_DELAY);
                self.set(ifla_br::FORWARD_DELAY, delay.clamp(shortest, longest))?;
            }
            ifla_br::VLAN_FILTERING => self.switch.vlan_filtering = value != 0,
            ifla_br::VLAN_PROTOCOL => {
                let protocol = value as u16;
                if !matches!(protocol, ethertype::VLAN | ethertype::QINQ) {
                    return Err(Errno::EPROTONOSUPPORT);
                }
                self.switch.vlan_protocol = protocol;
            }
            ifla_br::VLAN_DEFAULT_PVID => self.move_pvid(value as u16),
            // Pauses, and what a bridge between bonds or ports with a login
            // must not pass.
            ifla_br::GROUP_FWD_MASK if value & 7 != 0 => return Err(Errno::EINVAL),
            // Switches that listen for the queries would miss them.
            ifla_br::MCAST_QUERIER if value != 0 => return Err(Errno::EOPNOTSUPP),
            ifla_br::FDB_MAX_LEARNED => {
                self.most_learned = Some(value as usize).filter(|&most| most != 0);
            }
            _ => {}
        }
        self.values[at] = value;
        Ok(())
    }

    /// Puts every port that is in the default VLAN as it was given into the
    /// VLAN `to` in its place, or into none for zero.
    fn move_pvid(&mut self, to: u16) {
        let from = self.get(ifla_br::VLAN_DEFAULT_PVID) as u16;
        let ports = self.switch.ports.iter_mut().map(|port| &mut port.vlans);
        for vlans in ports.chain([&mut self.switch.own]) {
            let usual = from == 0 && vlans.pvid == 0 || vlans.pvid == from && vlans.untagged(from);
            if !usual {
                continue;
            }
            if from != 0 {
                vlans.remove(from);
            }
            if to != 0 {
                vlans.add(to, true, true);
            }
        }
    }

    /// Sets what the attribute `kind` of a port names.
    pub fn set_port(&mut self, at: usize, kind: u16, value: u64) -> Result<(), Errno> {
        if let Some((flag, ..)) = SWITCHES.iter().find(|switch| switch.1 == kind) {
            self.switch.ports[at].flags.set(*flag, value != 0);
            return Ok(());
        }
        let found = PORT_SETTINGS.iter().position(|s| s.kind == kind);
        let found = found.ok_or(Errno::EOPNOTSUPP)?;
        let (least, most) = PORT_SETTINGS[found].range;
        if !(least..=most).contains(&value) {
            return Err(Errno::ERANGE);
        }
        match kind {
            ifla_brport::GROUP_FWD_MASK if value & 2 != 0 => return Err(Errno::EINVAL),
            // The bridge does not answer for others, and has no tunnels.
            ifla_brport::PROXYARP
            | ifla_brport::PROXYARP_WIFI
            | ifla_brport::NEIGH_SUPPRESS
            | ifla_brport::VLAN_TUNNEL
                if value != 0 =>
            {
                return Err(Errno::EOPNOTSUPP);
            }
            _ => {}
        }
        let member = &mut self.members[at];
        member.values[found] = value;
        member.chosen_cost |= kind == ifla_brport::COST;
        Ok(())
    }

    /// Puts a port in the state `raw` names: `EBUSY` if the spanning tree
    /// does that, and `ENETDOWN` for one that does not work, unless that
    /// state is off. The states between off and on are for a program that
    /// speaks for the spanning tree, and are on without.
    pub fn set_state(&mut self, at: usize, raw: u8) -> Result<(), Errno> {
        let mut state = State::new(raw).ok_or(Errno::EINVAL)?;
        if self.get(ifla_br::STP_STATE) == stp::KERNEL {
            return Err(Errno::EBUSY);
        }
        if state != State::Disabled {
            if !self.members[at].works {
                return Err(Errno::ENETDOWN);
            }
            if self.get(ifla_br::STP_STATE) == 0 {
                state = State::Forwarding;
            }
        }
        self.switch.ports[at].state = state;
        Ok(())
    }

    pub fn ageing(&self) -> Duration {
        let usual = || Duration::from_millis(self.get(ifla_br::AGEING_TIME) * 10);
        self.hurried.unwrap_or_else(usual)
    }

    /// Whether the bridge has a link: some port forwards.
    fn carrier(&self) -> bool {
        let mut ports = self.switch.ports.iter();
        ports.any(|port| port.state == State::Forwarding)
    }

    /// The identifier of the bridge in the spanning tree.
    pub fn id(&self) -> [u8; 8] {
        let mut id = [0; 8];
        let priority = self.get(ifla_br::PRIORITY) as u16;
        id[..2].copy_from_slice(&priority.to_be_bytes());
        id[2..].copy_from_slice(&self.mac.unwrap_or(Mac::ZERO).0);
        id
    }

    /// Where the member with the interface of `port` is.
    pub fn find(&self, port: &Port) -> Option<usize> {
        let is = |member: &Member| core::ptr::eq(&*member.port, port);
        self.members.iter().position(is)
    }
}

pub struct Bridge {
    me: Weak<Bridge>,
    /// The bridge's own interface.
    own: Once<Weak<Port>>,
    /// The spanning tree, while there is one.
    speaker: IrqSpinLock<Option<Box<Speaker>>>,
    /// The thread is to look at it, and will.
    called: AtomicBool,
    layout: Published<Layout>,
    /// An administrator chose the address or the MTU of the bridge's
    /// interface: it follows the ports no more.
    pub chosen_mac: AtomicBool,
    pub chosen_mtu: AtomicBool,
    /// [`SHARDS`] of them, apart from the rest, as whoever makes a bridge has no
    /// room for all on its stack.
    stations: Box<[IrqSpinLock<Stations>]>,
    /// How many of them were learned.
    known: AtomicUsize,
    /// Somebody looks at every frame on the bridge.
    promiscuous: AtomicBool,
    /// How many stations were learned since the last sweep found none, and
    /// the timer of the next.
    learned: AtomicUsize,
    sweeping: IrqSpinLock<Option<TimerKey>>,
    /// It is as the last kernel left it, and follows nothing until its ports
    /// are up again.
    waits: AtomicBool,
}

impl Bridge {
    fn own(&self) -> Option<Arc<Port>> {
        self.own.get()?.upgrade()
    }

    pub fn layout(&self) -> Arc<Layout> {
        self.layout.get().unwrap_or_else(|| Arc::new(Layout::new()))
    }

    pub fn members(&self) -> Vec<Arc<Port>> {
        let layout = self.layout();
        layout.members.iter().map(|m| m.port.clone()).collect()
    }

    fn shard(&self, mac: Mac) -> &IrqSpinLock<Stations> {
        let [.., a, b, c] = mac.0;
        &self.stations[usize::from(a ^ b ^ c) % SHARDS]
    }

    /// Changes the ports or settings through `change`, and brings the bridge
    /// in line.
    pub fn change<T>(
        &self,
        change: impl FnOnce(&mut Layout) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let result = self.lay_out(change)?;
        self.refresh();
        Ok(result)
    }

    // Apart, so that the stack holds no layout while the bridge follows.
    #[inline(never)]
    fn lay_out<T>(&self, change: impl FnOnce(&mut Layout) -> Result<T, Errno>) -> Result<T, Errno> {
        let mut published = self.layout.lock();
        let mut next = published
            .current()
            .map_or_else(Layout::new, |layout| Layout::clone(layout));
        let result = change(&mut next)?;
        published.publish(next);
        Ok(result)
    }

    /// Adds `port`, in the VLANs a new one is in. The caller has checked that
    /// it may be.
    pub(super) fn add(&self, port: &Arc<Port>) -> Result<u16, Errno> {
        let mut published = self.layout.lock();
        let current = published.current().ok_or(Errno::ENODEV)?;
        let mut next = Layout::clone(current);
        let number = next.switch.free_number().ok_or(Errno::EXFULL)?;
        let mut added = net::bridge::Port::new(number);
        let pvid = next.get(ifla_br::VLAN_DEFAULT_PVID) as u16;
        if pvid != 0 {
            added.vlans.add(pvid, true, true);
        }
        next.switch.add(added);
        let at = next.switch.place(number).expect("the port added");
        let member = Member {
            port: port.clone(),
            values: core::array::from_fn(|at| PORT_SETTINGS[at].initial),
            mac: Mac::ZERO,
            mtu: MAX_MTU,
            works: false,
            chosen_cost: false,
            awaited: false,
        };
        next.members.insert(at, member);
        published.publish(next);
        Ok(number)
    }

    /// Takes the ports `numbers` away, and what was heard there.
    pub(super) fn remove(&self, numbers: &[u16]) {
        let removed = self.change(|layout| {
            for &number in numbers {
                let at = layout.switch.place(number).ok_or(Errno::ENODEV)?;
                layout.switch.ports.remove(at);
                layout.members.remove(at);
            }
            Ok(())
        });
        if removed.is_ok() {
            self.sweep(|_, _, station| numbers.contains(&station.port));
        }
    }

    /// Brings the states of the ports, the link, the address and the MTU of
    /// the bridge's interface, and the stations that are this machine, in
    /// line with how the ports and that interface are.
    pub fn refresh(&self) {
        if self.waits.load(Ordering::Relaxed) {
            return;
        }
        let Some(own) = self.own() else {
            return;
        };
        let Some(interface) = own.interface() else {
            return;
        };
        let Some(outcome) = self.follow_ports(&own) else {
            return;
        };
        self.finish(&own, outcome, || ());
        // The layout is read again under the configuration's lock: of two
        // that follow the ports at once, the last sees what both are to.
        let _ = interface.net.change(|draft| {
            let layout = self.layout();
            if let (false, Some(mac)) = (self.chosen_mac.load(Ordering::Relaxed), layout.mac) {
                draft.follow_mac(interface.index, mac)?;
            }
            if !self.chosen_mtu.load(Ordering::Relaxed) {
                draft.take_mtu(interface.index, layout.mtu)?;
            }
            Ok::<_, Errno>(())
        });
    }

    /// Does what is left when the ports have followed something, and calls
    /// `rest` between two ports.
    fn finish(&self, own: &Port, outcome: Outcome, mut rest: impl FnMut()) {
        let closed = outcome.closed;
        if !closed.is_empty() {
            self.sweep(|_, _, station| {
                station.origin == Origin::Learned && closed.contains(&station.port)
            });
        }
        for port in outcome.changed {
            port.announce();
            rest();
        }
        if outcome.turned {
            own.announce();
            above::follow(own, false);
        }
        self.speak(outcome.messages, rest);
    }

    /// Brings the layout in line for [`Bridge::refresh`], and the spanning
    /// tree, which the interface `own` has if its settings say so.
    // Apart, so that the stack holds no layout while others follow.
    #[inline(never)]
    fn follow_ports(&self, own: &Port) -> Option<Outcome> {
        let link = own.link()?;
        let mut outcome = Outcome::default();
        {
            let mut speaker = self.speaker.lock();
            let mut published = self.layout.lock();
            let mut next = Layout::clone(published.current()?);
            let mut wanted = Vec::with_capacity(next.members.len());
            for (port, member) in next.switch.ports.iter().zip(&mut next.members) {
                let held = member.port.link();
                let has_link = member.port.carrier();
                member.awaited &= !has_link;
                let is_up = held.as_ref().is_some_and(Link::is_up);
                let there = is_up && (has_link || member.awaited);
                if there && has_link && !member.chosen_cost {
                    member.put(ifla_brport::COST, cost_of(&member.port));
                }
                let works = link.is_up() && there;
                let worked = core::mem::replace(&mut member.works, works);
                let before = worked.then_some(port.state);
                wanted.push(member.wanted(port.number, works, before));
                if let Some(held) = held {
                    member.mac = held.interface.mac;
                    member.mtu = held.mtu;
                }
            }
            let macs = next.members.iter().map(|member| member.mac);
            next.mac = match (self.chosen_mac.load(Ordering::Relaxed), macs.min()) {
                (true, _) => Some(link.interface.mac),
                // One that had no port yet keeps what it was made with.
                (false, None) => next.mac.map(|_| Mac::ZERO),
                (false, lowest) => lowest,
            };
            let mtus = next.members.iter().map(|member| member.mtu);
            next.mtu = mtus.min().unwrap_or(ETHERNET_MTU).max(MIN_MTU);
            self.know_own(&next, link.interface.mac);
            if speaker.is_none() {
                *speaker = Speaker::new(&next);
            }
            match speaker.as_deref_mut() {
                Some(speaker) => {
                    speaker.align(&next, link.is_up(), &wanted);
                    speaker.lead(&mut next, &mut outcome);
                    outcome.messages.extend(speaker.tree.take_messages());
                    speaker.arm(self);
                }
                None => {
                    // A program that speaks for the tree opens them.
                    let first = match next.get(ifla_br::STP_STATE) {
                        stp::USER => State::Blocking,
                        _ => State::Forwarding,
                    };
                    for (at, port) in wanted.iter().enumerate() {
                        let state = match (port.works, port.before) {
                            (false, _) => State::Disabled,
                            (true, before) => before.unwrap_or(first),
                        };
                        outcome.put(&mut next, at, state);
                    }
                }
            }
            if speaker
                .as_ref()
                .is_some_and(|speaker| speaker.tree.is_idle())
            {
                *speaker = None;
            }
            let carrier = next.carrier();
            published.publish(next);
            outcome.turned = own.note_carrier(carrier);
        }
        Some(outcome)
    }

    /// Makes the addresses of the bridge and of its ports, and no others,
    /// those of this machine.
    fn know_own(&self, layout: &Layout, made_with: Mac) {
        let ports = layout.switch.ports.iter().zip(&layout.members);
        let ports = ports.map(|(port, member)| (member.mac, port.number));
        let mut wanted: Vec<(Mac, u16)> = ports.collect();
        wanted.push((layout.mac.unwrap_or(made_with), 0));
        for shard in &self.stations {
            shard.lock().sweep(|mac, _, station| {
                let held = (mac, station.port);
                station.automatic && !wanted.contains(&held)
            });
        }
        let now = inet::now();
        for (mac, port) in wanted {
            self.edit(self.shard(mac), |shard| {
                let known = shard.get(mac, 0);
                if mac.is_unicast() && known.is_none_or(|known| known.origin != Origin::Local) {
                    let mut station = Station::new(port, Origin::Local, now);
                    station.automatic = true;
                    shard.put(mac, 0, station);
                }
            });
        }
    }

    /// Where the station `mac` of the VLAN `vid` is, if anybody heard it. An
    /// address of this machine is so in every VLAN.
    fn find(&self, layout: &Layout, mac: Mac, vid: u16, now: net::Instant) -> Option<Station> {
        let ageing = layout.ageing();
        let mut shard = self.shard(mac).lock();
        let found = shard.find(mac, vid, now, ageing);
        if found.is_some() || vid == 0 {
            return found;
        }
        let own = shard.get(mac, 0);
        own.filter(|station| station.origin == Origin::Local)
    }

    /// Changes the stations of a shard, and counts those that were learned.
    fn edit<R>(&self, shard: &IrqSpinLock<Stations>, change: impl FnOnce(&mut Stations) -> R) -> R {
        let mut shard = shard.lock();
        let before = shard.learned();
        let result = change(&mut shard);
        let after = shard.learned();
        if after > before {
            self.known.fetch_add(after - before, Ordering::Relaxed);
        } else if after < before {
            self.known.fetch_sub(before - after, Ordering::Relaxed);
        }
        result
    }

    /// Notes that `mac` is behind port `number`.
    fn hear(&self, layout: &Layout, mac: Mac, vid: u16, number: u16, now: net::Instant) {
        let full = |most| self.known.load(Ordering::Relaxed) >= most;
        let most = match layout.most_learned.is_some_and(full) {
            true => 0,
            false => MOST_IN_SHARD,
        };
        let heard = self.edit(self.shard(mac), |shard| {
            // This machine's addresses are in no VLAN in particular.
            let own = vid != 0 && shard.get(mac, 0).is_some_and(|s| s.origin == Origin::Local);
            match own {
                true => Heard::Known,
                false => shard.hear(mac, vid, number, now, most),
            }
        });
        if heard == Heard::New {
            self.learned.fetch_add(1, Ordering::Relaxed);
            self.arm();
            self.tell(mac, vid, &Station::new(number, Origin::Learned, now), true);
        }
    }

    /// A frame that came by port `number`.
    pub(super) fn input(&self, number: u16, frame: Frame) {
        let Some(layout) = self.layout.get() else {
            return;
        };
        let Some(from) = layout.switch.place(number) else {
            return;
        };
        let port = &layout.switch.ports[from];
        let drop = || layout.members[from].port.count(Count::ReceiveDropped);
        let header = frame.header;
        if header.dst.0[..5] == RESERVED && !passes(&layout, from, header.dst.0[5]) {
            // A port that is blocked listens to the tree all the same.
            if header.dst == GROUP_ADDRESS && header.src.is_unicast() {
                self.hear_tree(number, &frame);
            }
            return;
        }
        if !matches!(port.state, State::Learning | State::Forwarding) || !header.src.is_unicast() {
            return drop();
        }
        self.arrive(&layout, from, frame, None);
    }

    /// Takes a frame on that waited for what a program says of it, as far as the
    /// ports are still there.
    pub(crate) fn go_on(&self, frame: Frame, again: Again) {
        let Some(layout) = self.layout.get() else {
            return;
        };
        let place = |number: Option<u16>| number.and_then(|number| layout.switch.place(number));
        let (from, to) = (place(again.held.from), place(again.held.to));
        let (hook, ours) = (again.held.hook, again.held.ours);
        let is_there = from.is_some() == again.held.from.is_some();
        match (hook, from, to) {
            _ if !is_there => {}
            (Hook::Prerouting, Some(from), _) => self.arrive(&layout, from, frame, Some(again)),
            (Hook::Input, Some(from), _) => self.hand_up(&layout, from, frame, ours, Some(again)),
            (_, from, Some(to)) => self.send(&layout, from, to, frame, Some(again)),
            _ => {}
        }
    }

    /// Takes a frame through the first hook, or what is left of it if it goes on
    /// `again`, and to where its station is.
    fn arrive(&self, layout: &Layout, from: usize, mut frame: Frame, again: Option<Again>) {
        let port = &layout.switch.ports[from];
        let number = port.number;
        let drop = || layout.members[from].port.count(Count::ReceiveDropped);
        let way = Way {
            layout,
            from: Some(from),
            to: None,
            hook: Hook::Prerouting,
            ours: false,
        };
        match self.pass(&way, &mut frame, again) {
            Passage::On | Passage::Elsewhere => {}
            Passage::Stopped => return drop(),
            Passage::Taken => return,
        }
        let header = frame.header;
        let Some(vid) = layout.switch.enter(&port.vlans, header.tag) else {
            return drop();
        };
        // Source learning and destination lookup share the arrival time.
        let now = inet::now();
        if port.flags.has(Flags::LOCKED) {
            let there = self.find(layout, header.src, vid, now);
            if there.is_none_or(|station| station.port != number) {
                return drop();
            }
        } else if port.flags.has(Flags::LEARNING) {
            self.hear(layout, header.src, vid, number, now);
        }
        if port.state != State::Forwarding {
            return drop();
        }
        if header.dst.is_multicast() {
            self.flood(layout, Some(from), vid, &frame);
            return self.up(layout, from, vid, frame, false);
        }
        let there = self.find(layout, header.dst, vid, now);
        let ours = there.is_some_and(|station| station.origin == Origin::Local);
        if self.promiscuous.load(Ordering::Relaxed) && !ours {
            self.up(layout, from, vid, frame.clone(), false);
        }
        match there {
            _ if ours => self.up(layout, from, vid, frame, true),
            Some(station) => self.forward(layout, Some(from), vid, station.port, frame),
            None => self.flood(layout, Some(from), vid, &frame),
        }
    }

    /// Sends what this machine sends by the bridge.
    pub(super) fn send_own(&self, frame: Frame) {
        let Some(layout) = self.layout.get() else {
            return;
        };
        let header = frame.header;
        let Some(vid) = layout.switch.enter(&layout.switch.own, header.tag) else {
            return;
        };
        if header.dst.is_multicast() {
            return self.flood(&layout, None, vid, &frame);
        }
        match self.find(&layout, header.dst, vid, inet::now()) {
            Some(station) if station.origin == Origin::Local => {}
            Some(station) => self.forward(&layout, None, vid, station.port, frame),
            None => self.flood(&layout, None, vid, &frame),
        }
    }

    /// Hands `frame` to the bridge's own interface, for this machine if
    /// `ours` says so.
    fn up(&self, layout: &Layout, from: usize, vid: u16, mut frame: Frame, ours: bool) {
        let Some(tag) = layout
            .switch
            .leave(&layout.switch.own, vid, frame.header.tag)
        else {
            return;
        };
        frame.header.tag = tag;
        self.hand_up(layout, from, frame, ours, None);
    }

    fn hand_up(
        &self,
        layout: &Layout,
        from: usize,
        mut frame: Frame,
        ours: bool,
        again: Option<Again>,
    ) {
        let way = Way {
            layout,
            from: Some(from),
            to: None,
            hook: Hook::Input,
            ours,
        };
        if !self.pass(&way, &mut frame, again).goes_on() {
            return;
        }
        if let Some(own) = self.own() {
            backlog::receive_as(&own, frame, ours);
        }
    }

    /// Sends `frame` by port `number`, if it may go there.
    fn forward(
        &self,
        layout: &Layout,
        from: Option<usize>,
        vid: u16,
        number: u16,
        mut frame: Frame,
    ) {
        let Some(to) = layout.switch.place(number) else {
            return;
        };
        if !layout.switch.connects(from, to) {
            return;
        }
        let vlans = &layout.switch.ports[to].vlans;
        if let Some(tag) = layout.switch.leave(vlans, vid, frame.header.tag) {
            frame.header.tag = tag;
            self.send(layout, from, to, frame, None);
        }
    }

    #[inline]
    fn pass(&self, way: &Way, frame: &mut Frame, again: Option<Again>) -> Passage {
        if again.is_none() && !filter::needed(frame, way.hook) {
            return Passage::On;
        }
        let Some(port) = self.own() else {
            return Passage::Stopped;
        };
        let Some(place) = port.place.get() else {
            return Passage::Stopped;
        };
        let config = place.net.config();
        match config.link(place.index) {
            Some(own) if core::ptr::eq(&*own.interface.port, &*port) => {
                filter::bridge(&config, own, way, frame, again)
            }
            _ => Passage::Stopped,
        }
    }

    fn send(
        &self,
        layout: &Layout,
        from: Option<usize>,
        to: usize,
        mut frame: Frame,
        again: Option<Again>,
    ) {
        let hook = if from.is_some() {
            Hook::Forward
        } else {
            Hook::Output
        };
        let way = Way {
            layout,
            from,
            to: Some(to),
            hook,
            ours: false,
        };
        if self.pass(&way, &mut frame, again).goes_on() {
            let member = &layout.members[to];
            let longest = frame.filter.as_ref().map_or(0, |meta| meta.longest);
            let too_long = frame.packet.len() > member.mtu && frame.packet.gso.is_none();
            if longest != 0 && too_long {
                let mut pieces = pieces(&frame.packet, member.mtu, longest);
                frame.packet.leave_charge_to(&mut pieces);
                for packet in pieces {
                    backlog::send(&member.port, Frame::new(frame.header, packet));
                }
                return;
            }
            backlog::send(&member.port, frame);
        }
    }

    /// Sends `frame` by every port that frames like it leave by.
    fn flood(&self, layout: &Layout, from: Option<usize>, vid: u16, frame: &Frame) {
        let switch = &layout.switch;
        for to in switch.flood(from, Audience::of(frame.header.dst)) {
            let vlans = &switch.ports[to].vlans;
            if let Some(tag) = switch.leave(vlans, vid, frame.header.tag) {
                let mut frame = frame.clone();
                frame.header.tag = tag;
                self.send(layout, from, to, frame, None);
            }
        }
    }

    /// The stations in `shard` from one on, at most `most`, that somebody
    /// heard not long ago.
    pub fn some_stations(
        &self,
        shard: usize,
        from: Bound<(Mac, u16)>,
        most: usize,
    ) -> Vec<((Mac, u16), Station)> {
        let (now, ageing) = (inet::now(), self.layout().ageing());
        let shard = self.stations[shard].lock();
        let heard = shard.from(from).filter(|(.., s)| !s.expired(now, ageing));
        let some = heard.map(|(mac, vid, station)| ((mac, vid), station));
        some.take(most).collect()
    }

    pub fn count_learned(&self) -> usize {
        self.known.load(Ordering::Relaxed)
    }

    pub fn station(&self, mac: Mac, vid: u16) -> Option<Station> {
        self.shard(mac).lock().get(mac, vid)
    }

    /// Puts a station where an administrator says it is: `EEXIST` for one
    /// that is there unless `replace`, `ENOENT` for a new one unless
    /// `create`, `ENOSPC` when there are too many.
    pub fn put(
        &self,
        mac: Mac,
        vid: u16,
        station: Station,
        (create, exclusive): (bool, bool),
    ) -> Result<(), Errno> {
        let put = self.edit(self.shard(mac), |shard| {
            match shard.get(mac, vid) {
                None if !create => return Err(Errno::ENOENT),
                None if shard.len() >= 2 * MOST_IN_SHARD => return Err(Errno::ENOSPC),
                Some(_) if exclusive => return Err(Errno::EEXIST),
                Some(held) if held.automatic => return Ok(false),
                _ => shard.put(mac, vid, station),
            }
            Ok(true)
        })?;
        if !put {
            return Ok(());
        }
        self.learned.fetch_add(1, Ordering::Relaxed);
        self.arm();
        self.tell(mac, vid, &station, true);
        Ok(())
    }

    /// Forgets the stations `gone` picks, but not this machine's addresses.
    pub fn sweep(&self, mut gone: impl FnMut(Mac, u16, &Station) -> bool) -> usize {
        let mut count = 0;
        for shard in &self.stations {
            let swept = self.edit(shard, |shard| {
                shard.sweep(|mac, vid, station| !station.automatic && gone(mac, vid, station))
            });
            count += swept.len();
            for (mac, vid, station) in swept {
                self.tell(mac, vid, &station, false);
            }
        }
        count
    }

    /// Tells who listens that a station came, moved or went.
    fn tell(&self, mac: Mac, vid: u16, station: &Station, here: bool) {
        if let Some(own) = self.own() {
            super::netlink::station_changed(self, &own, (mac, vid), station, here);
        }
    }

    /// Has the stations swept in a while.
    fn arm(&self) {
        let mut sweeping = self.sweeping.lock();
        if sweeping.is_none() {
            let at = crate::time::now() + SWEEP;
            *sweeping = Some(timer::arm(at, Arc::new(Sweep(self.me.clone()))));
        }
    }

    /// The bridge's interface is gone.
    pub(super) fn end(&self) {
        *self.speaker.lock() = None;
        if let Some(key) = self.sweeping.lock().take() {
            timer::cancel(key);
        }
        for shard in &self.stations {
            self.edit(shard, |shard| shard.sweep(|_, _, _| true));
        }
    }
}

/// Whether frames to the reserved address that ends in `last` are forwarded
/// when they come by the port at `from`.
fn passes(layout: &Layout, from: usize, last: u8) -> bool {
    let own = layout.members[from].get(ifla_brport::GROUP_FWD_MASK);
    match last {
        0 => layout.get(ifla_br::STP_STATE) == 0 || own & 1 != 0,
        1 => false,
        2..=15 => (layout.get(ifla_br::GROUP_FWD_MASK) | own) & 1 << last != 0,
        _ => true,
    }
}

/// The timer that forgets stations nobody heard for long.
struct Sweep(Weak<Bridge>);

impl Expiry for Sweep {
    fn expire(self: Arc<Self>, _key: TimerKey) {
        let Some(bridge) = self.0.upgrade() else {
            return;
        };
        *bridge.sweeping.lock() = None;
        bridge.learned.store(0, Ordering::Relaxed);
        let (now, ageing) = (inet::now(), bridge.layout().ageing());
        let mut left = false;
        bridge.sweep(|_, _, station| {
            let gone = station.expired(now, ageing);
            left |= !gone && matches!(station.origin, Origin::Learned | Origin::Added);
            gone
        });
        if left || bridge.learned.load(Ordering::Relaxed) != 0 {
            bridge.arm();
        }
    }
}

impl Device for Bridge {
    fn transmit(&self, frame: Frame) {
        if let Some(own) = self.own() {
            backlog::across(&own, frame);
        }
    }

    fn offloads(&self) -> Offloads {
        Offloads::ALL
    }

    fn set_receive_mode(&self, promiscuous: bool, _all_multicast: bool) {
        self.promiscuous.store(promiscuous, Ordering::Relaxed);
    }

    fn what(&self) -> What<'_> {
        What::Bridge(self)
    }
}

/// What `packet`, put together for the rules from fragments of `longest` bytes
/// at most, goes on as over a link of `mtu`. One of IPv6 is cut as its sender
/// did, or dropped if the link does not take that, as no router may do it.
#[cold]
fn pieces(packet: &Packet, mtu: usize, longest: usize) -> Vec<Packet> {
    let front = packet.front();
    let cut = match front.first().map(|first| first >> 4) {
        Some(6) if longest <= mtu => {
            let length = longest.max(ipv6::MIN_MTU).min(mtu);
            net::frag::fragment(packet, length, inet::fragment_id(packet))
        }
        Some(4) if front.len() >= 6 => {
            let id = u16::from_be_bytes([front[4], front[5]]);
            net::frag::fragment(packet, mtu, id.into())
        }
        _ => return Vec::new(),
    };
    cut.unwrap_or_default()
}

/// A new one without ports, in no namespace yet, whose address was chosen if
/// `chosen` says so.
pub fn port(chosen: bool) -> Arc<Port> {
    let bridge = Arc::new_cyclic(|me| Bridge {
        me: me.clone(),
        own: Once::new(),
        speaker: IrqSpinLock::new(None),
        called: AtomicBool::new(false),
        layout: Published::new(),
        chosen_mac: AtomicBool::new(chosen),
        chosen_mtu: AtomicBool::new(false),
        stations: (0..SHARDS).map(|_| IrqSpinLock::default()).collect(),
        promiscuous: AtomicBool::new(false),
        known: AtomicUsize::new(0),
        learned: AtomicUsize::new(0),
        sweeping: IrqSpinLock::new(None),
        waits: AtomicBool::new(false),
    });
    bridge.layout.lock().publish(Layout::new());
    let port = Port::new(Kind::Ethernet, MAX_MTU, Some(bridge.clone()));
    bridge.own.call_once(|| Arc::downgrade(&port));
    port
}
