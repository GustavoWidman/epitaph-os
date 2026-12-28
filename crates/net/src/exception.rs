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

/// The most destinations kept. One more takes the place of the one that was
/// learned of the longest ago.
const CAPACITY: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exception {
    /// The largest packet, or zero for what the route says.
    pub mtu: usize,
    pub gateway: Option<IpAddr>,
    pub until: Instant,
}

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
        while let Some(&(end, first)) = self.ends.first() {
            if end > now && self.known.len() <= CAPACITY {
                break;
            }
            self.ends.pop_first();
            self.known.remove(&first);
        }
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
    use core::net::Ipv4Addr;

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
