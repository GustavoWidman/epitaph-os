//! Sockets that take datagrams from one peer each, found by the hash of the port
//! and the peer. A server can have very many on one port.

use alloc::{
    collections::{btree_map::Entry, BTreeMap},
    vec::Vec,
};
use core::net::{IpAddr, SocketAddr};

use super::held::{Hold, Holder};

/// A connected socket with its port.
pub type Peer<S> = (u16, Holder<S>);

/// Those of one part of a table. Who asks knows the hash.
pub struct Peers<S> {
    /// Each list in the order in which they came.
    lists: BTreeMap<u64, Vec<Peer<S>>>,
}

impl<S> Default for Peers<S> {
    fn default() -> Peers<S> {
        Peers {
            lists: BTreeMap::new(),
        }
    }
}

impl<S> Peers<S> {
    /// Adds `peer`, unless `make_room` finds none for it in its list, of which a
    /// program can make a long one.
    pub fn add<E>(
        &mut self,
        hash: u64,
        peer: Peer<S>,
        make_room: impl FnOnce(&mut Vec<Peer<S>>) -> Result<(), E>,
    ) -> Result<(), E> {
        match self.lists.entry(hash) {
            Entry::Occupied(mut entry) => {
                let list = entry.get_mut();
                make_room(list)?;
                list.push(peer);
            }
            Entry::Vacant(entry) => {
                let mut list = Vec::new();
                make_room(&mut list)?;
                list.push(peer);
                entry.insert(list);
            }
        }
        Ok(())
    }

    /// What the first that `is` the one that is meant has.
    pub fn get(&self, hash: u64, is: impl Fn(&S) -> bool) -> Option<&Holder<S>> {
        let mut list = self.lists.get(&hash)?.iter();
        list.find_map(|(_, held)| is(&held.socket).then_some(held))
    }

    /// Takes out the first that `is` the one that is meant.
    pub fn remove(&mut self, hash: u64, is: impl Fn(&S) -> bool) -> Option<Holder<S>> {
        let Entry::Occupied(mut entry) = self.lists.entry(hash) else {
            return None;
        };
        let list = entry.get_mut();
        let place = list.iter().position(|(_, held)| is(&held.socket))?;
        let (_, gone) = list.remove(place);
        if list.is_empty() {
            entry.remove();
        }
        Some(gone)
    }

    /// The socket on `port` that is connected to `src` and takes what that sends
    /// to `dst`, of those that are `eligible`: the closest, and of equal ones the
    /// last that came, as [`Holders::find`](super::held::Holders::find) has it.
    pub fn find(
        &self,
        hash: u64,
        (port, dst, src): (u16, IpAddr, SocketAddr),
        index: Option<u32>,
        eligible: impl Fn(&Hold) -> bool,
    ) -> Option<&S> {
        let list = self.lists.get(&hash)?;
        let held = || {
            let held = list.iter().filter(|(own, _)| *own == port);
            held.map(|(_, held)| held)
        };
        let before = held().rev().filter(|held| !held.is_behind());
        let behind = held().filter(|held| held.is_behind());
        let ranked = before.chain(behind).filter_map(|held| {
            let rank = held.rank(dst, src, index)?;
            eligible(&held.hold).then_some((rank, held))
        });
        let best = ranked.reduce(|best, next| if next.0 > best.0 { next } else { best });
        best.map(|(_, held)| &held.socket)
    }

    /// All sockets on `port` that get what `src` sends to the group or broadcast
    /// address `dst` by the interface `index`.
    pub fn recipients(
        &self,
        hash: u64,
        (port, dst, src): (u16, IpAddr, SocketAddr),
        index: u32,
    ) -> impl Iterator<Item = &S> {
        let list = self.lists.get(&hash).into_iter().flatten();
        list.filter(move |(own, held)| *own == port && held.gets(dst, src, index))
            .map(|(_, held)| &held.socket)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Peer<S>> {
        self.lists.values().flatten()
    }
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;
    use std::vec::Vec;

    use super::*;

    const HERE: IpAddr = IpAddr::V4(core::net::Ipv4Addr::new(10, 0, 0, 1));

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, 2], port))
    }

    fn hold(device: u32) -> Hold {
        Hold {
            addr: HERE,
            device,
            uid: Some(1000),
            v6: false,
            v6only: false,
            reuseaddr: false,
            reuseport: true,
            listening: false,
        }
    }

    fn add(peers: &mut Peers<u32>, hash: u64, port: u16, (device, from): (u32, u16), socket: u32) {
        let holder = Holder {
            hold: hold(device),
            remote: Some(peer(from)),
            socket,
        };
        let added = peers.add(hash, (port, holder), |_| Ok::<_, Infallible>(()));
        added.unwrap();
    }

    fn find(peers: &Peers<u32>, port: u16, from: u16) -> Option<u32> {
        let found = peers.find(1, (port, HERE, peer(from)), Some(7), |_| true);
        found.copied()
    }

    #[test]
    fn the_peer_and_the_port_count_also_with_one_hash() {
        let mut peers = Peers::default();
        add(&mut peers, 1, 443, (0, 1), 0);
        add(&mut peers, 1, 443, (0, 2), 1);
        add(&mut peers, 1, 444, (0, 1), 2);
        add(&mut peers, 2, 443, (0, 3), 3);
        assert_eq!(find(&peers, 443, 1), Some(0));
        assert_eq!(find(&peers, 443, 2), Some(1));
        assert_eq!(find(&peers, 444, 1), Some(2));
        assert_eq!(find(&peers, 443, 3), None);
        let elsewhere = IpAddr::from([10, 0, 0, 9]);
        let found = peers.find(1, (443, elsewhere, peer(1)), None, |_| true);
        assert_eq!(found, None);
        let group: Vec<_> = peers.recipients(1, (443, HERE, peer(1)), 7).collect();
        assert_eq!(group, [&0]);
        assert_eq!(peers.iter().count(), 4);
        assert!(peers.remove(1, |&socket| socket == 3).is_none());
        for socket in 0..3 {
            assert!(peers.get(1, |&held| held == socket).is_some());
            assert!(peers.remove(1, |&held| held == socket).is_some());
        }
        assert_eq!(peers.lists.len(), 1);
    }

    #[test]
    fn the_closest_gets_it_and_then_the_last() {
        let mut peers = Peers::default();
        add(&mut peers, 1, 443, (7, 1), 0);
        add(&mut peers, 1, 443, (0, 1), 1);
        add(&mut peers, 1, 443, (8, 1), 2);
        assert_eq!(find(&peers, 443, 1), Some(0));
        add(&mut peers, 1, 443, (7, 1), 3);
        assert_eq!(find(&peers, 443, 1), Some(3));
        peers.remove(1, |&socket| socket == 3);
        peers.remove(1, |&socket| socket == 0);
        assert_eq!(find(&peers, 443, 1), Some(1));
    }

    #[test]
    fn one_without_room_leaves_nothing() {
        let mut peers = Peers::default();
        let holder = Holder {
            hold: hold(0),
            remote: Some(peer(1)),
            socket: 0,
        };
        assert_eq!(peers.add(1, (443, holder), |_| Err(())), Err(()));
        assert!(peers.lists.is_empty());
    }
}
