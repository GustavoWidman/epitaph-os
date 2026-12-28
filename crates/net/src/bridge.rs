//! What a bridge decides about a frame: the VLAN it is in, the port its
//! receiver is behind, and which ports it leaves by.
//!
//! A [`Switch`] has the ports and settings, which every frame reads and few
//! calls change. [`Stations`] has the MAC addresses heard, with the port
//! each was heard on and when; a caller may split it by the address to keep
//! the CPUs that learn apart. Neither sends anything nor reads a clock.
//!
//! The rules are those of Linux's bridge. The states of ports are settings
//! here; [`crate::spanning_tree`] says what they are to be when bridges
//! agree on them.

use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use core::{ops::Bound, time::Duration};

use crate::{
    time::Instant,
    wire::ethernet::{ethertype, Mac, Tag},
};

/// The highest number of a VLAN; zero and the one after this mean none.
pub const LAST_VLAN: u16 = 4094;
/// The most ports, Linux's `BR_MAX_PORTS` without its number zero.
pub const MOST_PORTS: u16 = 1023;

/// A set of VLANs.
#[derive(Clone, Copy, PartialEq, Eq)]
struct VlanSet([u64; 64]);

impl VlanSet {
    fn has(&self, vid: u16) -> bool {
        self.0[usize::from(vid / 64) % 64] & 1 << (vid % 64) != 0
    }

    fn put(&mut self, vid: u16, member: bool) {
        let word = &mut self.0[usize::from(vid / 64) % 64];
        let bit = 1 << (vid % 64);
        *word = if member { *word | bit } else { *word & !bit };
    }
}

/// The VLANs a port takes part in.
#[derive(Clone, PartialEq, Eq)]
pub struct Vlans {
    /// The VLAN of frames that come without a tag, or zero: they are
    /// dropped.
    pub pvid: u16,
    sets: Box<(VlanSet, VlanSet)>,
}

impl Default for Vlans {
    fn default() -> Vlans {
        let none = || VlanSet([0; 64]);
        Vlans {
            pvid: 0,
            sets: Box::new((none(), none())),
        }
    }
}

impl Vlans {
    pub fn has(&self, vid: u16) -> bool {
        self.sets.0.has(vid)
    }

    /// Whether the frames of `vid` leave without a tag.
    pub fn untagged(&self, vid: u16) -> bool {
        self.sets.1.has(vid)
    }

    /// Takes part in `vid`, whose frames leave with a tag or without, and
    /// which frames without one belong to if it is the `pvid`.
    pub fn add(&mut self, vid: u16, untagged: bool, pvid: bool) {
        self.sets.0.put(vid, true);
        self.sets.1.put(vid, untagged);
        if pvid {
            self.pvid = vid;
        } else if self.pvid == vid {
            self.pvid = 0;
        }
    }

    /// Leaves `vid`; whether the port was in it.
    pub fn remove(&mut self, vid: u16) -> bool {
        let was = self.has(vid);
        self.sets.0.put(vid, false);
        self.sets.1.put(vid, false);
        if self.pvid == vid {
            self.pvid = 0;
        }
        was
    }

    /// The VLANs in order.
    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        (1..=LAST_VLAN).filter(|&vid| self.has(vid))
    }

    /// The first and the last of VLANs in a row, and whether the frames of
    /// these leave without a tag.
    pub fn ranges(&self) -> impl Iterator<Item = (u16, u16, bool)> + Clone + '_ {
        let mut from = 1;
        core::iter::from_fn(move || {
            let first = (from..=LAST_VLAN).find(|&vid| self.has(vid))?;
            let untagged = self.untagged(first);
            let goes_on = |vid: &u16| self.has(*vid) && self.untagged(*vid) == untagged;
            let last = (first..=LAST_VLAN).take_while(goes_on).last()?;
            from = last + 1;
            Some((first, last, untagged))
        })
    }
}

/// `BR_STATE_*`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Disabled = 0,
    Listening = 1,
    Learning = 2,
    Forwarding = 3,
    Blocking = 4,
}

impl State {
    pub fn new(raw: u8) -> Option<State> {
        Some(match raw {
            0 => State::Disabled,
            1 => State::Listening,
            2 => State::Learning,
            3 => State::Forwarding,
            4 => State::Blocking,
            _ => return None,
        })
    }
}

/// What can be switched on and off for a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flags(pub u32);

impl Flags {
    /// Frames may go back out of the port they came by.
    pub const HAIRPIN: Flags = Flags(1);
    /// What comes by the port teaches where stations are.
    pub const LEARNING: Flags = Flags(1 << 1);
    /// Frames to unknown stations leave by the port, frames to a group do,
    /// and frames to everybody do.
    pub const FLOOD: Flags = Flags(1 << 2);
    pub const MULTICAST_FLOOD: Flags = Flags(1 << 3);
    pub const BROADCAST_FLOOD: Flags = Flags(1 << 4);
    /// The port exchanges frames only with ports that are not isolated.
    pub const ISOLATED: Flags = Flags(1 << 5);
    /// Only stations that were put there may send by the port.
    pub const LOCKED: Flags = Flags(1 << 6);

    pub fn has(self, flag: Flags) -> bool {
        self.0 & flag.0 != 0
    }

    pub fn set(&mut self, flag: Flags, on: bool) {
        self.0 = if on {
            self.0 | flag.0
        } else {
            self.0 & !flag.0
        };
    }
}

impl Default for Flags {
    fn default() -> Flags {
        Flags(
            Flags::LEARNING.0
                | Flags::FLOOD.0
                | Flags::MULTICAST_FLOOD.0
                | Flags::BROADCAST_FLOOD.0,
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Port {
    /// From one on; the stations are told apart by it.
    pub number: u16,
    pub state: State,
    pub flags: Flags,
    pub vlans: Vlans,
}

impl Port {
    pub fn new(number: u16) -> Port {
        Port {
            number,
            state: State::Disabled,
            flags: Flags::default(),
            vlans: Vlans::default(),
        }
    }
}

/// The ports of a bridge and what it does with VLANs.
#[derive(Clone, PartialEq, Eq)]
pub struct Switch {
    /// Whether the VLAN of a frame matters. Without, tags pass as they are.
    pub vlan_filtering: bool,
    /// The protocol of the tags that count: [`ethertype::VLAN`] or
    /// [`ethertype::QINQ`].
    pub vlan_protocol: u16,
    /// By number.
    pub ports: Vec<Port>,
    /// The VLANs of the bridge's own interface.
    pub own: Vlans,
}

impl Default for Switch {
    fn default() -> Switch {
        Switch {
            vlan_filtering: false,
            vlan_protocol: ethertype::VLAN,
            ports: Vec::new(),
            own: Vlans::default(),
        }
    }
}

/// Whom a frame is for, as flooding tells them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audience {
    /// A station nobody heard of.
    Unknown,
    Group,
    Everybody,
}

impl Audience {
    /// The audience of frames to `dst`, which no port is known for.
    pub fn of(dst: Mac) -> Audience {
        match dst {
            Mac::BROADCAST => Audience::Everybody,
            dst if dst.is_multicast() => Audience::Group,
            _ => Audience::Unknown,
        }
    }
}

impl Switch {
    /// Where port `number` is among the ports.
    pub fn place(&self, number: u16) -> Option<usize> {
        self.ports
            .binary_search_by_key(&number, |port| port.number)
            .ok()
    }

    /// The smallest number no port has.
    pub fn free_number(&self) -> Option<u16> {
        (1..=MOST_PORTS).find(|&number| self.place(number).is_none())
    }

    pub fn add(&mut self, port: Port) {
        let at = self.ports.partition_point(|p| p.number < port.number);
        self.ports.insert(at, port);
    }

    /// The VLAN of a frame that comes by a port of `vlans` with `tag`: zero
    /// while VLANs do not matter, `None` when the port does not take it.
    pub fn enter(&self, vlans: &Vlans, tag: Option<Tag>) -> Option<u16> {
        if !self.vlan_filtering {
            return Some(0);
        }
        let given = tag.filter(|tag| tag.protocol == self.vlan_protocol);
        match given.map_or(0, Tag::vid) {
            0 => Some(vlans.pvid).filter(|&pvid| pvid != 0),
            vid => vlans.has(vid).then_some(vid),
        }
    }

    /// The tag a frame of the VLAN `vid`, which came with `tag`, leaves with
    /// by a port of `vlans`; `None` when it does not leave there.
    pub fn leave(&self, vlans: &Vlans, vid: u16, tag: Option<Tag>) -> Option<Option<Tag>> {
        if !self.vlan_filtering {
            return Some(tag);
        }
        if !vlans.has(vid) {
            return None;
        }
        if vlans.untagged(vid) {
            return Some(tag.filter(|tag| tag.protocol != self.vlan_protocol));
        }
        let tag = tag.filter(|tag| tag.protocol == self.vlan_protocol);
        let tag = tag.unwrap_or(Tag {
            protocol: self.vlan_protocol,
            control: 0,
        });
        Some(Some(tag.with_vid(vid)))
    }

    /// Whether a frame may go from port `from`, `None` for the bridge's own
    /// interface, to the port at `to`.
    pub fn connects(&self, from: Option<usize>, to: usize) -> bool {
        let there = &self.ports[to];
        if there.state != State::Forwarding {
            return false;
        }
        let Some(from) = from else {
            return true;
        };
        if from == to {
            return there.flags.has(Flags::HAIRPIN);
        }
        let here = &self.ports[from];
        !(here.flags.has(Flags::ISOLATED) && there.flags.has(Flags::ISOLATED))
    }

    /// The places of the ports a frame for `audience` from `from` leaves by,
    /// VLANs aside.
    pub fn flood(
        &self,
        from: Option<usize>,
        audience: Audience,
    ) -> impl Iterator<Item = usize> + '_ {
        let needed = match audience {
            Audience::Unknown => Flags::FLOOD,
            Audience::Group => Flags::MULTICAST_FLOOD,
            Audience::Everybody => Flags::BROADCAST_FLOOD,
        };
        (0..self.ports.len())
            .filter(move |&to| self.ports[to].flags.has(needed) && self.connects(from, to))
    }
}

/// How an entry of [`Stations`] came to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// A frame came from the station.
    Learned,
    /// An administrator put it there; it ages all the same, or it does not,
    /// but both move when the station is heard elsewhere unless the last
    /// is asked for with `sticky`.
    Added,
    Static,
    /// The address is one of the bridge itself, or of the interface of one of
    /// its ports: its frames are for this machine.
    Local,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Station {
    /// The number of the port it is behind, zero for the bridge itself.
    pub port: u16,
    pub origin: Origin,
    /// It stays at its port wherever it is heard.
    pub sticky: bool,
    /// The entry follows the addresses of interfaces, and nobody put it
    /// there.
    pub automatic: bool,
    /// When it was heard last, and when a frame was for it.
    pub updated: Instant,
    pub used: Instant,
}

impl Station {
    pub fn new(port: u16, origin: Origin, now: Instant) -> Station {
        Station {
            port,
            origin,
            sticky: false,
            automatic: false,
            updated: now,
            used: now,
        }
    }

    /// Whether the address is this machine's.
    pub fn is_local(&self) -> bool {
        self.origin == Origin::Local
    }

    /// Whether the station stays until an administrator takes it away.
    pub fn stays(&self) -> bool {
        matches!(self.origin, Origin::Static | Origin::Local)
    }

    /// Whether nobody heard the station for `ageing`.
    pub fn expired(&self, now: Instant, ageing: Duration) -> bool {
        !self.stays() && now.since(self.updated) >= ageing
    }
}

/// What hearing a station changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    /// Nothing but the time, or nothing at all.
    Known,
    /// There was no such station, or it was behind another port.
    New,
    /// A station of that address may not send there.
    Refused,
}

/// Where stations are, by their address and VLAN.
#[derive(Default)]
pub struct Stations {
    entries: BTreeMap<u64, Station>,
    /// Those that were learned.
    learned: usize,
}

/// How exact the times of stations are: one heard twice within this is
/// written once.
const GRAIN: Duration = Duration::from_millis(100);

fn key(mac: Mac, vid: u16) -> u64 {
    let [a, b, c, d, e, f] = mac.0;
    u64::from_be_bytes([a, b, c, d, e, f, 0, 0]) | u64::from(vid)
}

fn unkey(key: u64) -> (Mac, u16) {
    let bytes = key.to_be_bytes();
    (
        Mac::from_slice(&bytes),
        u16::from_be_bytes([bytes[6], bytes[7]]),
    )
}

impl Stations {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many were learned.
    pub fn learned(&self) -> usize {
        self.learned
    }

    fn count(&mut self, gone: Option<Station>, new: Option<Station>) {
        let learned = |station: &Station| station.origin == Origin::Learned;
        self.learned += usize::from(new.as_ref().is_some_and(learned));
        self.learned -= usize::from(gone.as_ref().is_some_and(learned));
    }

    pub fn get(&self, mac: Mac, vid: u16) -> Option<Station> {
        self.entries.get(&key(mac, vid)).copied()
    }

    /// The station a frame is for, which is in use then; none that has
    /// expired.
    pub fn find(&mut self, mac: Mac, vid: u16, now: Instant, ageing: Duration) -> Option<Station> {
        let station = self.entries.get_mut(&key(mac, vid))?;
        if station.expired(now, ageing) {
            return None;
        }
        if now.since(station.used) >= GRAIN {
            station.used = now;
        }
        Some(*station)
    }

    /// Notes that `mac` sent a frame by `port`. With `most` entries there is
    /// no room for another.
    pub fn hear(&mut self, mac: Mac, vid: u16, port: u16, now: Instant, most: usize) -> Heard {
        let full = self.entries.len() >= most;
        let Some(station) = self.entries.get_mut(&key(mac, vid)) else {
            if full {
                return Heard::Known;
            }
            let station = Station::new(port, Origin::Learned, now);
            self.put(mac, vid, station);
            return Heard::New;
        };
        if station.origin == Origin::Local {
            return Heard::Refused;
        }
        if station.port == port {
            if now.since(station.updated) >= GRAIN {
                station.updated = now;
            }
            return Heard::Known;
        }
        if station.sticky {
            return Heard::Known;
        }
        station.port = port;
        station.updated = now;
        Heard::New
    }

    pub fn put(&mut self, mac: Mac, vid: u16, station: Station) {
        let gone = self.entries.insert(key(mac, vid), station);
        self.count(gone, Some(station));
    }

    pub fn remove(&mut self, mac: Mac, vid: u16) -> Option<Station> {
        let gone = self.entries.remove(&key(mac, vid));
        self.count(gone, None);
        gone
    }

    /// Removes the stations `gone` picks and returns them.
    pub fn sweep(
        &mut self,
        mut gone: impl FnMut(Mac, u16, &Station) -> bool,
    ) -> Vec<(Mac, u16, Station)> {
        let mut swept = Vec::new();
        self.entries.retain(|&at, station| {
            let (mac, vid) = unkey(at);
            let gone = gone(mac, vid, station);
            if gone {
                swept.push((mac, vid, *station));
            }
            !gone
        });
        for (.., station) in &swept {
            self.count(Some(*station), None);
        }
        swept
    }

    pub fn iter(&self) -> impl Iterator<Item = (Mac, u16, Station)> + '_ {
        self.from(Bound::Unbounded)
    }

    /// The stations from the one with an address and a VLAN on, in the order
    /// of these.
    pub fn from(&self, first: Bound<(Mac, u16)>) -> impl Iterator<Item = (Mac, u16, Station)> + '_ {
        let first = first.map(|(mac, vid)| key(mac, vid));
        let entries = self.entries.range((first, Bound::Unbounded));
        entries.map(|(&at, station)| {
            let (mac, vid) = unkey(at);
            (mac, vid, *station)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Mac = Mac([2, 0, 0, 0, 0, 0xa]);
    const B: Mac = Mac([2, 0, 0, 0, 0, 0xb]);
    const AGEING: Duration = Duration::from_secs(300);

    fn at(seconds: u64) -> Instant {
        Instant(1) + Duration::from_secs(seconds)
    }

    fn switch(ports: u16) -> Switch {
        let mut switch = Switch::default();
        for _ in 0..ports {
            let number = switch.free_number().unwrap();
            switch.add(Port {
                state: State::Forwarding,
                ..Port::new(number)
            });
        }
        switch
    }

    fn tag(vid: u16) -> Tag {
        Tag {
            protocol: ethertype::VLAN,
            control: 5 << 13 | vid,
        }
    }

    #[test]
    fn a_walk_goes_on_behind_a_station() {
        let mut stations = Stations::default();
        for (mac, vid) in [(B, 0), (A, 7), (A, 0)] {
            stations.hear(mac, vid, 1, at(0), 10);
        }
        let from = |first| stations.from(first).map(|(mac, vid, _)| (mac, vid));
        assert!(from(Bound::Unbounded).eq([(A, 0), (A, 7), (B, 0)]));
        assert!(from(Bound::Included((A, 7))).eq([(A, 7), (B, 0)]));
        // Of a station that nobody heard.
        assert!(from(Bound::Excluded((A, 3))).eq([(A, 7), (B, 0)]));
    }

    #[test]
    fn a_station_is_where_it_was_heard_last() {
        let mut stations = Stations::default();
        assert_eq!(stations.hear(A, 0, 1, at(0), 10), Heard::New);
        assert_eq!(stations.hear(A, 0, 1, at(1), 10), Heard::Known);
        assert_eq!(stations.find(A, 0, at(2), AGEING).unwrap().port, 1);
        assert_eq!(stations.find(A, 7, at(2), AGEING), None);
        assert_eq!(stations.hear(A, 0, 2, at(3), 10), Heard::New);
        assert_eq!(stations.find(A, 0, at(3), AGEING).unwrap().port, 2);
        // Frames for it do not keep it, frames from it do.
        assert!(stations.find(A, 0, at(302), AGEING).is_some());
        assert!(stations.find(A, 0, at(303), AGEING).is_none());
        let swept = stations.sweep(|_, _, station| station.expired(at(303), AGEING));
        assert_eq!(swept.len(), 1);
        assert!(stations.is_empty());
    }

    #[test]
    fn stations_put_there_stay() {
        let mut stations = Stations::default();
        let mut fixed = Station::new(1, Origin::Static, at(0));
        stations.put(A, 0, fixed);
        assert!(stations.find(A, 0, at(10_000), AGEING).is_some());
        assert_eq!(stations.hear(A, 0, 2, at(0), 10), Heard::New);
        fixed.sticky = true;
        stations.put(A, 0, fixed);
        assert_eq!(stations.hear(A, 0, 2, at(0), 10), Heard::Known);
        assert_eq!(stations.get(A, 0).unwrap().port, 1);
        // Nobody else sends as this machine.
        stations.put(B, 0, Station::new(0, Origin::Local, at(0)));
        assert_eq!(stations.hear(B, 0, 2, at(0), 10), Heard::Refused);
        assert_eq!(stations.get(B, 0).unwrap().port, 0);
    }

    #[test]
    fn a_full_table_learns_nothing_more() {
        let mut stations = Stations::default();
        for n in 0..20u8 {
            stations.hear(Mac([2, 0, 0, 0, 0, n]), 0, 1, at(0), 10);
        }
        assert_eq!((stations.len(), stations.learned()), (10, 10));
        let moved = stations.hear(Mac([2, 0, 0, 0, 0, 3]), 0, 2, at(0), 10);
        assert_eq!(moved, Heard::New);
        let all: Vec<u16> = stations.iter().map(|(_, vid, _)| vid).collect();
        assert_eq!(all, [0; 10]);
        // Only what was learned counts, however it goes.
        let fixed = Station::new(1, Origin::Static, at(0));
        stations.put(Mac([2, 0, 0, 0, 0, 3]), 0, fixed);
        assert_eq!((stations.len(), stations.learned()), (10, 9));
        stations.remove(Mac([2, 0, 0, 0, 0, 4]), 0);
        stations.remove(Mac([2, 0, 0, 0, 0, 4]), 0);
        assert_eq!(stations.learned(), 8);
        stations.sweep(|_, _, station| !station.stays());
        assert_eq!((stations.len(), stations.learned()), (1, 0));
    }

    #[test]
    fn flooding_leaves_out_where_it_came_from() {
        let mut switch = switch(4);
        let flood = |switch: &Switch, from, audience| -> Vec<usize> {
            switch.flood(from, audience).collect()
        };
        assert_eq!(flood(&switch, None, Audience::Unknown), [0, 1, 2, 3]);
        assert_eq!(flood(&switch, Some(1), Audience::of(A)), [0, 2, 3]);
        switch.ports[1].flags.set(Flags::HAIRPIN, true);
        assert_eq!(flood(&switch, Some(1), Audience::Group), [0, 1, 2, 3]);
        switch.ports[0].flags.set(Flags::FLOOD, false);
        switch.ports[2].flags.set(Flags::BROADCAST_FLOOD, false);
        assert_eq!(flood(&switch, Some(3), Audience::Unknown), [1, 2]);
        let everybody = Audience::of(Mac::BROADCAST);
        assert_eq!(flood(&switch, Some(3), everybody), [0, 1]);
        switch.ports[1].state = State::Blocking;
        assert_eq!(flood(&switch, Some(3), everybody), [0]);
        assert!(!switch.connects(None, 1));
    }

    #[test]
    fn isolated_ports_do_not_meet() {
        let mut switch = switch(3);
        for at in [0, 1] {
            switch.ports[at].flags.set(Flags::ISOLATED, true);
        }
        assert!(!switch.connects(Some(0), 1) && !switch.connects(Some(1), 0));
        assert!(switch.connects(Some(0), 2) && switch.connects(Some(2), 1));
        assert!(switch.connects(None, 0));
    }

    #[test]
    fn vlans_keep_frames_apart() {
        let mut switch = switch(1);
        let mut vlans = Vlans::default();
        // Without filtering, every tag passes as it is.
        assert_eq!(switch.enter(&vlans, Some(tag(9))), Some(0));
        assert_eq!(switch.leave(&vlans, 0, Some(tag(9))), Some(Some(tag(9))));
        switch.vlan_filtering = true;
        assert_eq!(switch.enter(&vlans, None), None);
        vlans.add(1, true, true);
        vlans.add(9, false, false);
        assert_eq!(switch.enter(&vlans, None), Some(1));
        assert_eq!(switch.enter(&vlans, Some(tag(0))), Some(1));
        assert_eq!(switch.enter(&vlans, Some(tag(9))), Some(9));
        assert_eq!(switch.enter(&vlans, Some(tag(8))), None);
        // The tag goes where the port is said to have none, and comes with
        // the frame's priority where it has one.
        assert_eq!(switch.leave(&vlans, 1, Some(tag(1))), Some(None));
        assert_eq!(switch.leave(&vlans, 9, Some(tag(0))), Some(Some(tag(9))));
        let plain = switch.leave(&vlans, 9, None).unwrap().unwrap();
        assert_eq!((plain.protocol, plain.control), (ethertype::VLAN, 9));
        assert_eq!(switch.leave(&vlans, 8, None), None);
        // A tag of another protocol is freight.
        switch.vlan_protocol = ethertype::QINQ;
        assert_eq!(switch.enter(&vlans, Some(tag(9))), Some(1));
        assert_eq!(switch.leave(&vlans, 1, Some(tag(9))), Some(Some(tag(9))));
        assert_eq!(vlans.iter().collect::<Vec<_>>(), [1, 9]);
        vlans.add(10, false, false);
        let ranges: Vec<_> = vlans.ranges().collect();
        assert_eq!(ranges, [(1, 1, true), (9, 10, false)]);
        vlans.remove(10);
        assert!(vlans.remove(1) && !vlans.remove(1));
        assert_eq!(vlans.pvid, 0);
        vlans.add(LAST_VLAN, false, true);
        let last = (LAST_VLAN, LAST_VLAN, false);
        assert_eq!(vlans.ranges().last(), Some(last));
        vlans.add(LAST_VLAN, false, false);
        assert_eq!(vlans.pvid, 0);
    }

    #[test]
    fn port_numbers_are_the_smallest_free() {
        let mut switch = switch(3);
        switch.ports.remove(1);
        assert_eq!(switch.free_number(), Some(2));
        switch.add(Port::new(2));
        let numbers: Vec<u16> = switch.ports.iter().map(|port| port.number).collect();
        assert_eq!(numbers, [1, 2, 3]);
        assert_eq!(switch.place(3), Some(2));
        while let Some(number) = switch.free_number() {
            switch.add(Port::new(number));
        }
        assert_eq!(switch.ports.len(), usize::from(MOST_PORTS));
    }
}
