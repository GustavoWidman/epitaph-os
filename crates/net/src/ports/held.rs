//! Who holds a port, and who may hold it too.
//!
//! A socket that a program bound, that listens or that takes datagrams is there
//! itself. Connections can be very many on one port and nobody looks for one of
//! them here, so they are only counted, those with equal rights together. So are
//! datagram sockets with a peer, which are among the [`peers`](super::peers).

use alloc::{collections::BTreeMap, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::Range,
};

/// What the holder of a port has of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hold {
    /// The bound address, which can be a wildcard. An IPv6 socket bound to an
    /// IPv4-mapped address has the IPv4 one.
    pub addr: IpAddr,
    /// The only interface it takes traffic from, or zero.
    pub device: u32,
    /// Whose it is. That of a closed connection does not count any more.
    pub uid: Option<u32>,
    /// It is an IPv6 socket's.
    pub v6: bool,
    pub v6only: bool,
    pub reuseaddr: bool,
    pub reuseport: bool,
    pub listening: bool,
}

impl Hold {
    fn takes(&self, dst: IpAddr) -> bool {
        match self.addr {
            IpAddr::V4(v4) if v4.is_unspecified() => dst.is_ipv4(),
            IpAddr::V6(v6) if v6.is_unspecified() => dst.is_ipv6() || !self.v6only,
            addr => addr == dst,
        }
    }

    /// Whether two addresses can take the same traffic.
    fn overlaps(&self, other: &Hold) -> bool {
        let wild = |hold: &Hold| hold.addr.is_unspecified();
        match (self.addr, other.addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a == b || wild(self) || wild(other),
            (IpAddr::V6(a), IpAddr::V6(b)) => a == b || wild(self) || wild(other),
            (IpAddr::V4(_), IpAddr::V6(_)) => wild(other) && !other.v6only,
            (IpAddr::V6(_), IpAddr::V4(_)) => wild(self) && !self.v6only,
        }
    }

    /// Whether both can get the same traffic on one port.
    fn meets(&self, held: &Hold) -> bool {
        let apart = self.device != 0 && held.device != 0 && self.device != held.device;
        !apart && self.overlaps(held)
    }

    /// Whether both are of one `SO_REUSEPORT` group, whose sockets take turns.
    fn is_grouped_with(&self, other: &Hold) -> bool {
        let reuseaddr = self.reuseaddr;
        self.reuseport
            && *self
                == Hold {
                    reuseaddr,
                    ..*other
                }
    }

    /// Whether `self`, being bound, may not share the port with `held`, as
    /// Linux's `inet_bind_conflict` rules.
    fn conflicts(&self, held: &Hold) -> bool {
        if !self.meets(held) {
            return false;
        }
        if self.reuseaddr && held.reuseaddr && !held.listening && !self.listening {
            return false;
        }
        let same_user = held.uid.is_none() || self.uid == held.uid;
        !(self.reuseport && held.reuseport && same_user)
    }
}

/// A socket that holds a port, by what `S` finds it.
#[derive(Clone)]
pub struct Holder<S> {
    pub hold: Hold,
    /// The peer of a connected socket.
    pub remote: Option<SocketAddr>,
    pub socket: S,
}

/// How closely a socket fits what it can take, in the order in which that
/// counts.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Rank {
    /// It has the address itself or is connected.
    is_close: bool,
    is_connected: bool,
    has_device: bool,
    /// An IPv6 one can take IPv4 traffic too.
    is_v4: bool,
}

impl<S> Holder<S> {
    /// None if it does not take traffic from `src` to `dst` by `index`.
    pub(super) fn rank(&self, dst: IpAddr, src: SocketAddr, index: Option<u32>) -> Option<Rank> {
        let hold = &self.hold;
        let is_its_peer = self.remote.is_none_or(|remote| remote == src);
        let is_elsewhere = hold.device != 0 && index.is_some_and(|index| index != hold.device);
        let is_connected = self.remote.is_some();
        (is_its_peer && !is_elsewhere && hold.takes(dst)).then_some(Rank {
            is_close: is_connected || !hold.addr.is_unspecified(),
            is_connected,
            has_device: hold.device != 0,
            is_v4: !hold.v6,
        })
    }

    /// The last that came goes before others that are as close, but IPv6 ones
    /// that share by `SO_REUSEPORT` are behind all others in the order in which
    /// they came.
    pub(super) fn is_behind(&self) -> bool {
        self.hold.v6 && self.hold.reuseport
    }

    /// Whether it gets what `src` sends to the group or broadcast address `dst`
    /// by the interface `index`.
    pub(super) fn gets(&self, dst: IpAddr, src: SocketAddr, index: u32) -> bool {
        self.hold.takes(dst)
            && (self.hold.device == 0 || self.hold.device == index)
            && self.remote.is_none_or(|peer| peer == src)
    }
}

/// Connections by their holds. Mostly all on a port have the same.
#[derive(Default)]
enum Counts {
    #[default]
    None,
    One(Hold, usize),
    Many(BTreeMap<Hold, usize>),
}

impl Counts {
    fn add(&mut self, hold: Hold) {
        match self {
            Counts::None => *self = Counts::One(hold, 1),
            Counts::One(held, count) if *held == hold => *count += 1,
            Counts::One(held, count) => {
                *self = Counts::Many(BTreeMap::from([(*held, *count), (hold, 1)]));
            }
            Counts::Many(counts) => *counts.entry(hold).or_default() += 1,
        }
    }

    fn remove(&mut self, hold: &Hold) {
        match self {
            Counts::One(held, count) if held == hold => {
                *count -= 1;
                if *count == 0 {
                    *self = Counts::None;
                }
            }
            Counts::Many(counts) => {
                let Some(count) = counts.get_mut(hold) else {
                    return;
                };
                *count -= 1;
                if *count == 0 {
                    counts.remove(hold);
                }
                // The tree takes several times the room of one.
                if counts.len() == 1 {
                    if let Some((hold, count)) = counts.pop_first() {
                        *self = Counts::One(hold, count);
                    }
                }
            }
            _ => {}
        }
    }

    /// Whether one is of the `SO_REUSEPORT` group of `hold`.
    fn has_of_group(&self, hold: &Hold) -> bool {
        match self {
            Counts::None => false,
            Counts::One(held, _) => held.is_grouped_with(hold),
            Counts::Many(counts) => [false, true].into_iter().any(|reuseaddr| {
                let same = Hold { reuseaddr, ..*hold };
                hold.reuseport && counts.contains_key(&same)
            }),
        }
    }

    fn holds(&self) -> impl Iterator<Item = &Hold> {
        let (one, many) = match self {
            Counts::None => (None, None),
            Counts::One(hold, _) => (Some(hold), None),
            Counts::Many(counts) => (None, Some(counts.keys())),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }
}

/// The holders of one port.
pub struct Holders<S> {
    /// By the address, as a port can have very many with one each, and a packet
    /// is for few of them: first those with either wildcard, which both can take
    /// IPv4 traffic. Those with one address are in the order in which they came.
    sockets: Vec<Holder<S>>,
    connections: Counts,
}

impl<S> Default for Holders<S> {
    fn default() -> Holders<S> {
        Holders {
            sockets: Vec::new(),
            connections: Counts::None,
        }
    }
}

impl<S> Holders<S> {
    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty() && matches!(self.connections, Counts::None)
    }

    pub fn sockets(&self) -> &[Holder<S>] {
        &self.sockets
    }

    fn holds(&self) -> impl Iterator<Item = &Hold> {
        let sockets = self.sockets.iter().map(|holder| &holder.hold);
        sockets.chain(self.connections.holds())
    }

    /// Whether a program may bind the port with `hold`.
    pub fn admits(&self, hold: &Hold) -> bool {
        !self.holds().any(|held| hold.conflicts(held))
    }

    /// Whether the port can go to a socket that leaves it to the system, which
    /// shares it with nobody that can get the same traffic, whatever
    /// `SO_REUSEADDR` and `SO_REUSEPORT` say.
    pub fn is_free_for(&self, hold: &Hold) -> bool {
        !self.holds().any(|held| hold.meets(held))
    }

    /// Whether all that hold the port are connections, which share it with any
    /// other whose addresses differ.
    pub fn is_for_connections(&self) -> bool {
        let connected = |holder: &Holder<S>| holder.remote.is_some() && !holder.hold.listening;
        self.sockets.iter().all(connected)
    }

    /// The list that [`Holders::add`] puts a socket in, for who has to see to its
    /// memory first, as a program can have very many share a port.
    pub fn list(&mut self) -> &mut Vec<Holder<S>> {
        &mut self.sockets
    }

    /// The last of those with its address.
    pub fn add(&mut self, holder: Holder<S>) {
        let end = self.places_at(holder.hold.addr).end;
        self.sockets.insert(end, holder);
    }

    /// Where the sockets with `addr` are in the list, or those with a wildcard.
    fn places_at(&self, addr: IpAddr) -> Range<usize> {
        let key = |addr: IpAddr| (!addr.is_unspecified()).then_some(addr);
        let before = |held: &Holder<S>| key(held.hold.addr) < key(addr);
        let start = self.sockets.partition_point(before);
        let same = |held: &Holder<S>| key(held.hold.addr) == key(addr);
        start..start + self.sockets[start..].partition_point(same)
    }

    /// The sockets that can take traffic to `dst`: those with the address itself,
    /// and those with a wildcard.
    fn near(&self, dst: IpAddr) -> [&[Holder<S>]; 2] {
        const ANY: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        [dst, ANY].map(|addr| &self.sockets[self.places_at(addr)])
    }

    /// Takes out the socket that `is` the one that is meant.
    pub fn remove(&mut self, is: impl Fn(&S) -> bool) -> Option<Holder<S>> {
        let place = self.sockets.iter().position(|held| is(&held.socket))?;
        Some(self.sockets.remove(place))
    }

    /// Counts one more connection with `hold`.
    pub fn count(&mut self, hold: Hold) {
        self.connections.add(hold);
    }

    /// Counts one fewer.
    pub fn discount(&mut self, hold: &Hold) {
        self.connections.remove(hold);
    }

    /// Changes what a socket has of the port, unless it would listen where
    /// another does that does not share.
    pub fn update(&mut self, is: impl Fn(&S) -> bool, change: impl FnOnce(&mut Holder<S>)) -> bool {
        let Some(place) = self.sockets.iter().position(|held| is(&held.socket)) else {
            return true;
        };
        let old = self.sockets[place].hold;
        change(&mut self.sockets[place]);
        let new = self.sockets[place].hold;
        let mut others = self.sockets.iter().enumerate();
        let is_taken = new.listening
            && !old.listening
            && others.any(|(at, other)| {
                at != place && other.hold.listening && new.conflicts(&other.hold)
            });
        if is_taken {
            self.sockets[place].hold.listening = false;
        } else if new.listening && !old.listening || new.addr != old.addr {
            // It counts who came last to listen or to an address.
            let holder = self.sockets.remove(place);
            self.add(holder);
        }
        !is_taken
    }

    /// The socket that takes traffic from `src` to `dst`, of those that are
    /// `eligible`. Traffic that came in by the interface `index` goes past the
    /// sockets bound to another.
    ///
    /// As on Linux a socket with the address itself or a connected one goes
    /// before those bound to a wildcard. Among either, the [closest](Rank) gets
    /// it, and of equal ones the last that came. But the first that shares by
    /// `SO_REUSEPORT` gets it for its group, whose sockets take turns by `turn`,
    /// unless one of them is connected.
    pub fn find(
        &self,
        dst: IpAddr,
        src: SocketAddr,
        index: Option<u32>,
        turn: impl Fn() -> u64,
        eligible: impl Fn(&Hold) -> bool,
    ) -> Option<&S> {
        let mut near = self.near(dst).into_iter();
        near.find_map(|sockets| self.find_among(sockets, (dst, src, index), &turn, &eligible))
    }

    /// The same for `sockets`, which have one address or a wildcard.
    fn find_among<'a>(
        &self,
        sockets: &'a [Holder<S>],
        (dst, src, index): (IpAddr, SocketAddr, Option<u32>),
        turn: impl Fn() -> u64,
        eligible: impl Fn(&Hold) -> bool,
    ) -> Option<&'a S> {
        let before = sockets.iter().rev().filter(|held| !held.is_behind());
        let behind = sockets.iter().filter(|held| held.is_behind());
        let mut best: Option<(Rank, &Holder<S>)> = None;
        // How many of the best one's group take turns, if the group gets it.
        let mut sharers = 0;
        for holder in before.chain(behind) {
            if !eligible(&holder.hold) {
                continue;
            }
            let Some(rank) = holder.rank(dst, src, index) else {
                continue;
            };
            if let Some((most, _)) = best {
                if rank <= most || sharers > 0 && rank.is_close == most.is_close {
                    continue;
                }
            }
            best = Some((rank, holder));
            sharers = match holder.remote {
                None if holder.hold.reuseport => self.sharers(sockets, &holder.hold),
                _ => 0,
            };
        }
        let (_, holder) = best?;
        if sharers == 0 {
            return Some(&holder.socket);
        }
        let mut group = (sockets.iter()).filter(|held| held.hold.is_grouped_with(&holder.hold));
        let next = group.nth((turn() % sharers) as usize);
        next.map(|held| &held.socket)
    }

    /// How many of `sockets` have the port with `hold`, or none if one that has
    /// it is connected.
    fn sharers(&self, sockets: &[Holder<S>], hold: &Hold) -> u64 {
        if self.connections.has_of_group(hold) {
            return 0;
        }
        let mut group = (sockets.iter()).filter(|held| held.hold.is_grouped_with(hold));
        let count = group.try_fold(0, |count, held| held.remote.is_none().then(|| count + 1));
        count.unwrap_or(0)
    }

    /// All sockets that get what `src` sends to the group or broadcast address
    /// `dst` by the interface `index`.
    pub fn recipients(&self, dst: IpAddr, src: SocketAddr, index: u32) -> impl Iterator<Item = &S> {
        let gets = move |holder: &&Holder<S>| holder.gets(dst, src, index);
        let got = self.near(dst).into_iter().flatten().filter(gets);
        got.map(|holder| &holder.socket)
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, collections::BTreeSet, net::Ipv6Addr, vec::Vec};

    use super::*;

    const HERE: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const ANY: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

    fn hold(addr: IpAddr) -> Hold {
        Hold {
            addr,
            device: 0,
            uid: Some(1000),
            v6: false,
            v6only: false,
            reuseaddr: false,
            reuseport: false,
            listening: false,
        }
    }

    fn holder(hold: Hold, socket: u32) -> Holder<u32> {
        Holder {
            hold,
            remote: None,
            socket,
        }
    }

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, 2], port))
    }

    fn found(holders: &Holders<u32>, turn: u64) -> Option<u32> {
        let socket = holders.find(HERE, peer(1), None, || turn, |_| true);
        socket.copied()
    }

    #[test]
    fn counts() {
        let mut holders: Holders<u32> = Holders::default();
        let other = Hold {
            uid: Some(1001),
            ..hold(HERE)
        };
        for _ in 0..3 {
            holders.count(hold(HERE));
        }
        assert!(!holders.admits(&hold(ANY)) && holders.is_for_connections());
        holders.count(other);
        holders.count(other);
        for _ in 0..3 {
            assert_eq!(holders.holds().count(), 2);
            holders.discount(&hold(HERE));
        }
        // One that is not there changes nothing.
        holders.discount(&hold(HERE));
        assert!(matches!(holders.connections, Counts::One(_, 2)));
        assert_eq!(holders.holds().collect::<Vec<_>>(), [&other]);
        holders.discount(&other);
        holders.discount(&other);
        assert!(holders.is_empty() && holders.admits(&hold(ANY)));
    }

    #[test]
    fn who_may_share() {
        let reuse = |addr| Hold {
            reuseaddr: true,
            ..hold(addr)
        };
        let port = |uid| Hold {
            reuseport: true,
            uid,
            ..hold(HERE)
        };
        let elsewhere = IpAddr::from([10, 0, 0, 9]);
        for (held, new, admits) in [
            (hold(HERE), hold(HERE), false),
            (hold(HERE), hold(elsewhere), true),
            (hold(HERE), hold(ANY), false),
            (reuse(HERE), reuse(ANY), true),
            (reuse(HERE), hold(HERE), false),
            (port(Some(1)), port(Some(1)), true),
            (port(Some(1)), port(Some(2)), false),
            // A closed connection is nobody's.
            (port(None), port(Some(2)), true),
        ] {
            let mut connections: Holders<u32> = Holders::default();
            connections.count(held);
            let mut sockets = Holders::default();
            sockets.add(holder(held, 1));
            assert_eq!(connections.admits(&new), admits, "{held:?} {new:?}");
            assert_eq!(sockets.admits(&new), admits, "{held:?} {new:?}");
            let is_free = held.addr != HERE || new.addr == elsewhere;
            assert_eq!(sockets.is_free_for(&new), is_free, "{held:?} {new:?}");
            assert!(connections.is_for_connections() && !sockets.is_for_connections());
        }
    }

    #[test]
    fn the_last_gets_it() {
        let mut holders = Holders::default();
        for socket in 0..5 {
            holders.add(holder(hold(HERE), socket));
        }
        assert_eq!(found(&holders, 3), Some(4));
        holders.remove(|&socket| socket == 1);
        assert_eq!(found(&holders, 3), Some(4));
        holders.remove(|&socket| socket == 4);
        assert_eq!(found(&holders, 3), Some(3));
        // A closer address goes before.
        holders.add(holder(hold(ANY), 9));
        assert_eq!(found(&holders, 3), Some(3));
        holders.update(|&socket| socket == 0, |held| held.remote = Some(peer(1)));
        assert_eq!(found(&holders, 3), Some(0));
        holders.update(|&socket| socket == 0, |held| held.remote = Some(peer(2)));
        assert_eq!(found(&holders, 3), Some(3));
    }

    /// A packet passes over the sockets with other addresses, bound or connected,
    /// however many a program has on the port.
    #[test]
    fn other_addresses_are_passed_over() {
        let share = |addr| Hold {
            reuseport: true,
            ..hold(addr)
        };
        let mut holders = Holders::default();
        for number in 0..1000_u32 {
            let elsewhere = IpAddr::V4(Ipv4Addr::from(0x7f00_0000 + number));
            holders.add(holder(share(elsewhere), number));
            holders.count(share(elsewhere));
        }
        for (socket, addr) in [(1000, ANY), (1001, HERE)] {
            holders.add(holder(share(addr), socket));
            let looked = Cell::new(0);
            let look = |_: &Hold| {
                looked.set(looked.get() + 1);
                true
            };
            assert_eq!(holders.find(HERE, peer(1), None, || 0, look), Some(&socket));
            assert_eq!(looked.get(), 1);
        }
        let group: Vec<_> = holders.recipients(HERE, peer(1), 7).collect();
        assert_eq!(group, [&1001, &1000]);
        holders.update(|&socket| socket == 1001, |held| held.hold.addr = ANY);
        assert_eq!(
            holders.find(HERE, peer(1), None, || 1, |_| true),
            Some(&1001)
        );
    }

    #[test]
    fn turns() {
        let mut holders = Holders::default();
        let sharing = Hold {
            reuseport: true,
            ..hold(HERE)
        };
        for socket in 0..4 {
            holders.add(holder(sharing, socket));
        }
        let all: BTreeSet<_> = (0..4).filter_map(|turn| found(&holders, turn)).collect();
        assert_eq!(all.len(), 4);
    }

    /// What goes to an address of either family gets to `wants` of two sockets
    /// that came in this order.
    fn choose(sockets: [Hold; 2], dst: IpAddr, wants: u32) {
        let mut holders = Holders::default();
        holders.add(holder(sockets[0], 0));
        holders.add(holder(sockets[1], 1));
        let got = holders.find(dst, peer(1), Some(7), || 0, |_| true);
        assert_eq!(got, Some(&wants), "{dst} of {sockets:?}");
    }

    #[test]
    fn the_closest_gets_it() {
        let here6 = IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]);
        let any6 = Hold {
            v6: true,
            ..hold(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        };
        let on_device = |hold| Hold { device: 7, ..hold };
        let share = |hold| Hold {
            reuseport: true,
            ..hold
        };
        // The address goes before the interface, that before the family, and
        // then the last gets it.
        for (closer, other) in [
            (hold(HERE), on_device(hold(ANY))),
            (on_device(hold(HERE)), hold(HERE)),
            (on_device(any6), hold(ANY)),
            (hold(ANY), any6),
        ] {
            choose([closer, other], HERE, 0);
            choose([other, closer], HERE, 1);
        }
        choose([any6, any6], here6, 1);
        choose([any6, hold(ANY)], here6, 0);
        // Groups go by their order alone: the last IPv4 one, then the first
        // IPv6 one. But the address goes before that too.
        for (first, second, wants) in [
            (on_device(hold(ANY)), hold(ANY), 1),
            (hold(ANY), on_device(any6), 0),
            (on_device(any6), hold(ANY), 1),
            (any6, on_device(any6), 0),
            (hold(HERE), hold(ANY), 0),
        ] {
            choose([share(first), share(second)], HERE, wants);
        }
    }

    /// A group with a connected socket goes by how close it is.
    #[test]
    fn a_connected_one_in_a_group() {
        let share = |device| Hold {
            reuseport: true,
            device,
            ..hold(ANY)
        };
        let mut holders = Holders::default();
        for (socket, device) in [(0, 7), (1, 0), (2, 0)] {
            holders.add(holder(share(device), socket));
        }
        let find = |holders: &Holders<u32>, from, turn| {
            let socket = holders.find(HERE, peer(from), Some(7), || turn, |_| true);
            socket.copied()
        };
        assert_eq!(find(&holders, 1, 0), Some(1));
        assert_eq!(find(&holders, 1, 1), Some(2));
        holders.update(|&socket| socket == 2, |held| held.remote = Some(peer(1)));
        assert_eq!(find(&holders, 1, 0), Some(2));
        assert_eq!(find(&holders, 2, 0), Some(0));
    }

    #[test]
    fn listeners() {
        let mut holders = Holders::default();
        let reuse = Hold {
            reuseaddr: true,
            ..hold(HERE)
        };
        holders.add(holder(reuse, 1));
        holders.add(holder(reuse, 2));
        let listen = |held: &mut Holder<u32>| held.hold.listening = true;
        assert!(holders.update(|&socket| socket == 1, listen));
        assert!(!holders.update(|&socket| socket == 2, listen));
        let second = holders.sockets().iter().find(|held| held.socket == 2);
        assert!(second.is_some_and(|held| !held.hold.listening));
        holders.remove(|&socket| socket == 1);
        assert!(holders.update(|&socket| socket == 2, listen));
    }

    /// A socket that `connect` gave an address and that lost it again is the last
    /// that came to the wildcard.
    #[test]
    fn the_last_at_an_address_gets_it() {
        let mut holders = Holders::default();
        holders.add(holder(hold(ANY), 0));
        holders.add(holder(hold(ANY), 1));
        assert_eq!(found(&holders, 0), Some(1));
        for addr in [HERE, ANY] {
            holders.update(|&socket| socket == 0, |held| held.hold.addr = addr);
            assert_eq!(found(&holders, 0), Some(0));
        }
    }

    #[test]
    fn the_last_to_listen_gets_it() {
        let share = |device| Hold {
            reuseport: true,
            device,
            ..hold(HERE)
        };
        let mut holders = Holders::default();
        holders.add(holder(share(0), 0));
        holders.add(holder(share(7), 1));
        for socket in [1, 0] {
            assert!(holders.update(|&held| held == socket, |held| held.hold.listening = true));
        }
        let got = holders.find(HERE, peer(1), Some(7), || 0, |hold| hold.listening);
        assert_eq!(got, Some(&0));
    }
}
