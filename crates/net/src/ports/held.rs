//! Who holds a port, and who may hold it too.
//!
//! A socket that a program bound, that listens or that takes datagrams is there
//! itself. Connections can be very many on one port and nobody looks for one of
//! them here, so they are only counted, those with equal rights together.

use alloc::{collections::BTreeMap, vec::Vec};
use core::net::{IpAddr, SocketAddr};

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
    /// Whether it takes traffic to `dst`, and how closely: 2 for its own
    /// address, 1 for a wildcard.
    fn takes(&self, dst: IpAddr) -> Option<u32> {
        match self.addr {
            IpAddr::V4(v4) if v4.is_unspecified() => dst.is_ipv4().then_some(1),
            IpAddr::V6(v6) if v6.is_unspecified() => (dst.is_ipv6() || !self.v6only).then_some(1),
            addr => (addr == dst).then_some(2),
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
pub struct Holder<S> {
    pub hold: Hold,
    /// The peer of a connected socket.
    pub remote: Option<SocketAddr>,
    pub socket: S,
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
    /// In the order in which they came.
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

    pub fn add(&mut self, holder: Holder<S>) {
        self.sockets.push(holder);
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
        }
        !is_taken
    }

    /// The socket that takes traffic from `src` to `dst` best, of those that are
    /// `eligible`. Traffic that came in by the interface `index` goes past the
    /// sockets bound to another. Of equal ones the last that came gets it, as on
    /// Linux, but `SO_REUSEPORT` ones take turns by `turn`.
    pub fn find(
        &self,
        dst: IpAddr,
        src: SocketAddr,
        index: Option<u32>,
        turn: impl FnOnce() -> u64,
        eligible: impl Fn(&Hold) -> bool,
    ) -> Option<&S> {
        let score = |holder: &Holder<S>| -> Option<u32> {
            let hold = &holder.hold;
            if !eligible(hold) {
                return None;
            }
            let mut score = hold.takes(dst)?;
            match holder.remote {
                Some(remote) if remote != src => return None,
                Some(_) => score += 8,
                None => {}
            }
            match index {
                _ if hold.device == 0 => {}
                Some(index) if hold.device != index => return None,
                _ => score += 4,
            }
            Some(score)
        };
        let mut best: Option<(u32, &Holder<S>)> = None;
        let mut group = 0;
        for holder in self.sockets.iter().rev() {
            let Some(score) = score(holder) else {
                continue;
            };
            match best {
                Some((most, _)) if score < most => {}
                Some((most, _)) if score == most => group += u64::from(holder.hold.reuseport),
                _ => {
                    best = Some((score, holder));
                    group = u64::from(holder.hold.reuseport);
                }
            }
        }
        let (most, last) = best?;
        if !last.hold.reuseport || group == 1 {
            return Some(&last.socket);
        }
        let mut sharers = (self.sockets.iter())
            .filter(|holder| holder.hold.reuseport && score(holder) == Some(most));
        sharers
            .nth((turn() % group) as usize)
            .map(|holder| &holder.socket)
    }

    /// All sockets that get what `src` sends to the group or broadcast address
    /// `dst` by the interface `index`.
    pub fn recipients(&self, dst: IpAddr, src: SocketAddr, index: u32) -> impl Iterator<Item = &S> {
        let gets = move |holder: &&Holder<S>| {
            holder.hold.takes(dst).is_some()
                && (holder.hold.device == 0 || holder.hold.device == index)
                && holder.remote.is_none_or(|peer| peer == src)
        };
        self.sockets
            .iter()
            .filter(gets)
            .map(|holder| &holder.socket)
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, net::Ipv4Addr, vec::Vec};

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
        assert!(!holders.sockets()[1].hold.listening);
        holders.remove(|&socket| socket == 1);
        assert!(holders.update(|&socket| socket == 2, listen));
    }
}
