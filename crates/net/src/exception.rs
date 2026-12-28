//! What routers on the way said of single destinations: the size their path
//! takes, and a better first router, as Linux keeps it in its next hop
//! exceptions.

use alloc::collections::{BTreeMap, BTreeSet};
use core::{net::IpAddr, time::Duration};

use crate::Instant;

/// How long a path's size is believed, `mtu_expires`.
pub const LASTS: Duration = Duration::from_secs(600);
/// The least IPv4 MTU an error is believed with, `min_pmtu`.
pub const MIN_V4_MTU: usize = 552;

/// How many parts the destinations of a machine are in, by their [`Place`], so
/// that each can have a lock of its own.
pub const PARTS: usize = 64;
/// The most destinations kept in a part. One more takes the place of the one
/// that was learned of the longest ago.
const CAPACITY: usize = 4096 / PARTS;

/// A bit for each group of destinations of a part, set if something is known of
/// one of them.
pub type Marks = [u64; 8];

/// Where a destination is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub part: usize,
    /// The word in the [`Marks`] of the part that has its bit.
    pub word: usize,
    pub bit: u64,
}

impl Place {
    /// The place of the destination with `hash`, which has a
    /// [secret key](crate::hash::Secret).
    #[inline]
    pub fn of(hash: u64) -> Place {
        Place {
            part: hash as usize % PARTS,
            word: (hash >> 6) as usize % Marks::default().len(),
            bit: 1 << (hash >> 9 & 63),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exception {
    /// The largest packet, or zero for what the route says.
    pub mtu: usize,
    pub gateway: Option<IpAddr>,
    pub until: Instant,
}

/// What is known of the destinations of one part.
#[derive(Default)]
pub struct Exceptions {
    known: BTreeMap<IpAddr, Exception>,
    /// When each ends, the first one first.
    ends: BTreeSet<(Instant, IpAddr)>,
}

impl Exceptions {
    pub const fn new() -> Exceptions {
        Exceptions {
            known: BTreeMap::new(),
            ends: BTreeSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.known.len()
    }

    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }

    pub fn get(&self, now: Instant, dst: IpAddr) -> Option<Exception> {
        self.known
            .get(&dst)
            .copied()
            .filter(|known| known.until > now)
    }

    /// Takes what `change` makes of the exception for `dst`.
    pub fn learn(&mut self, now: Instant, dst: IpAddr, change: impl FnOnce(&mut Exception)) {
        let until = now + LASTS;
        let mut known = self.get(now, dst).unwrap_or(Exception {
            mtu: 0,
            gateway: None,
            until,
        });
        change(&mut known);
        known.until = until;
        if let Some(old) = self.known.insert(dst, known) {
            self.ends.remove(&(old.until, dst));
        }
        self.ends.insert((until, dst));
        self.trim(now);
    }

    /// Whether some of them have ended, which [`Exceptions::trim`] forgets.
    pub fn have_ended(&self, now: Instant) -> bool {
        self.ends.first().is_some_and(|&(end, _)| end <= now)
    }

    /// Forgets what has ended, and the oldest that are too many.
    pub fn trim(&mut self, now: Instant) {
        while let Some(&(end, first)) = self.ends.first() {
            if end > now && self.known.len() <= CAPACITY {
                break;
            }
            self.ends.pop_first();
            self.known.remove(&first);
        }
    }

    /// The marks of all destinations that something is kept of, each of which
    /// is at its `place`.
    pub fn marks(&self, place: impl Fn(IpAddr) -> Place) -> Marks {
        let mut marks = Marks::default();
        for &dst in self.known.keys() {
            let place = place(dst);
            marks[place.word] |= place.bit;
        }
        marks
    }

    /// Forgets all, as when the routes change.
    pub fn clear(&mut self) {
        self.known.clear();
        self.ends.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{Ends, Secret};
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn what_is_learned_ends() {
        let mut exceptions = Exceptions::new();
        let now = Instant(5);
        let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        exceptions.learn(now, dst, |known| known.mtu = 1400);
        let gateway = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        exceptions.learn(now, dst, |known| known.gateway = gateway);
        let known = exceptions.get(now, dst).unwrap();
        assert_eq!((known.mtu, known.gateway), (1400, gateway));
        assert_eq!(exceptions.get(now + LASTS, dst), None);
    }

    #[test]
    fn each_destination_has_its_mark() {
        let place = |dst| {
            let dst = SocketAddr::new(dst, 0);
            Place::of(Secret([1, 2]).hash(Ends::new(dst, dst, 0).words()))
        };
        let has = |marks: &Marks, dst| {
            let place = place(dst);
            marks[place.word] & place.bit != 0
        };
        let v4 = |n: u32| IpAddr::V4(Ipv4Addr::from(0xc000_0200 + n));
        let v6 = |n: u32| IpAddr::V6(Ipv6Addr::from((0x2001_0db8 << 96) + (u128::from(n) << 64)));
        let mut exceptions = Exceptions::new();
        for n in 0..20 {
            exceptions.learn(Instant(1), v4(n), |known| known.mtu = 1400);
            exceptions.learn(Instant(1), v6(n), |known| known.mtu = 1400);
        }
        let marks = exceptions.marks(place);
        assert!((0..20).all(|n| has(&marks, v4(n)) && has(&marks, v6(n))));
        assert!(!exceptions.have_ended(Instant(1)));
        assert!(exceptions.have_ended(Instant(1) + LASTS));
        exceptions.trim(Instant(1) + LASTS);
        assert_eq!(exceptions.marks(place), Marks::default());

        // Neighbors are in different parts, and few share a mark.
        for make in [&v4 as &dyn Fn(u32) -> IpAddr, &v6] {
            let places = (0..4096).map(|n| place(make(n)));
            let mut parts = [0; PARTS];
            let mut marks = [Marks::default(); PARTS];
            for place in places {
                assert!(place.bit != 0);
                parts[place.part] += 1;
                marks[place.part][place.word] |= place.bit;
            }
            assert!(
                parts.iter().all(|count| (32..128).contains(count)),
                "{parts:?}"
            );
            let set: u32 = marks.iter().flatten().map(|word| word.count_ones()).sum();
            assert!(set > 3500, "{set}");
        }
    }

    #[test]
    fn strangers_fill_no_memory() {
        let mut exceptions = Exceptions::new();
        let address = |n: u32| IpAddr::V4(Ipv4Addr::from(n));
        for n in 0..10_000 {
            exceptions.learn(Instant(1), address(n), |known| known.mtu = 1300);
        }
        assert_eq!(exceptions.len(), CAPACITY);
        let later = Instant(1) + LASTS;
        exceptions.learn(later, address(20_000), |known| known.mtu = 1300);
        assert_eq!(exceptions.len(), 1);
    }

    #[test]
    fn a_new_one_takes_the_place_of_the_oldest() {
        let mut exceptions = Exceptions::new();
        let address = |n: u64| IpAddr::V4(Ipv4Addr::from(n as u32));
        let count = CAPACITY as u64;
        for n in 0..count {
            exceptions.learn(Instant(n), address(n), |known| known.mtu = 1300);
        }
        // The first one is told of again, so the second is the oldest.
        let now = Instant(count);
        exceptions.learn(now, address(0), |known| known.mtu = 1400);
        exceptions.learn(now, address(count), |known| known.mtu = 1500);
        assert_eq!(exceptions.len(), CAPACITY);
        let mtu = |n| exceptions.get(now, address(n)).map(|known| known.mtu);
        assert_eq!(mtu(count), Some(1500));
        assert_eq!((mtu(0), mtu(1), mtu(2)), (Some(1400), None, Some(1300)));
    }
}
