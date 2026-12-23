//! When there are too many handshakes to answer them all, and how many a
//! source that proved its address may still have.

use alloc::collections::BTreeMap;
use core::{net::IpAddr, ops::Bound, time::Duration};

use net::Instant;

/// The most handshake messages that wait at a time.
pub const WAITING: usize = 4096;
/// From this many on, a sender has to prove its address.
const MANY: usize = WAITING / 8;
/// It has to for this long after there were as many.
const CALM: Duration = Duration::from_secs(1);

/// Whether there is too much to do.
#[derive(Default)]
pub struct Load {
    last: Option<Instant>,
}

impl Load {
    pub const fn new() -> Load {
        Load { last: None }
    }

    /// Whether there is, with `waiting` messages.
    pub fn is_high(&mut self, waiting: usize, now: Instant) -> bool {
        if waiting >= MANY {
            self.last = Some(now);
        }
        self.last.take_if(|last| *last + CALM <= now);
        self.last.is_some()
    }
}

/// A message costs a twentieth of a second, and a source saves up for five.
const COST: Duration = Duration::from_millis(50);
const MOST: Duration = Duration::from_millis(250);
/// Who sent nothing for this long has saved up in full.
const FORGET: Duration = Duration::from_secs(1);
/// How many sources are known at a time.
const SOURCES: usize = 1 << 16;
/// How many of them are looked at for each message, to forget some.
const LOOKS: usize = 8;

/// A network of machines, and in it an address of IPv4 or a network of IPv6.
type Source = (u64, bool, u64);

struct Saved {
    time: Duration,
    at: Instant,
}

/// Holds each source to a rate. An IPv6 source is a network of 64 bits,
/// which is what a customer gets. One address may be a machine in each of
/// several networks that know nothing of each other.
#[derive(Default)]
pub struct Limiter {
    sources: BTreeMap<Source, Saved>,
    /// The last one that was looked at.
    looked: Option<Source>,
}

impl Limiter {
    pub const fn new() -> Limiter {
        Limiter {
            sources: BTreeMap::new(),
            looked: None,
        }
    }

    /// Whether `source` of `network` may have one more.
    pub fn allow(&mut self, network: u64, source: IpAddr, now: Instant) -> bool {
        self.sweep(now, LOOKS);
        let source = match source {
            IpAddr::V4(address) => (network, false, u64::from(address.to_bits())),
            IpAddr::V6(address) => (network, true, (address.to_bits() >> 64) as u64),
        };
        let full = self.sources.len() >= SOURCES;
        let saved = match self.sources.get_mut(&source) {
            Some(saved) => saved,
            None if full => return false,
            None => self.sources.entry(source).or_insert(Saved {
                time: MOST,
                at: now,
            }),
        };
        let time = MOST.min(saved.time + now.since(saved.at));
        saved.at = now;
        let left = time.checked_sub(COST);
        saved.time = left.unwrap_or(time);
        left.is_some()
    }

    /// Looks at `count` sources, going round from where the last call ended,
    /// and forgets those who sent nothing for some time. Says whether that was
    /// the end of a round.
    pub fn sweep(&mut self, now: Instant, count: usize) -> bool {
        for _ in 0..count {
            let from = self.looked.map_or(Bound::Unbounded, Bound::Excluded);
            let next = self.sources.range((from, Bound::Unbounded)).next();
            let next = next.map(|(source, saved)| (*source, saved.at + FORGET <= now));
            self.looked = next.map(|(source, _)| source);
            match next {
                Some((source, true)) => drop(self.sources.remove(&source)),
                Some(_) => {}
                None => return true,
            }
        }
        false
    }

    /// How many sources it knows.
    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(millis: u64) -> Instant {
        Instant(0) + Duration::from_millis(millis)
    }

    #[test]
    fn load_is_high_for_a_while_after_many() {
        let mut load = Load::new();
        assert!(!load.is_high(511, at(0)));
        assert!(load.is_high(512, at(10)));
        assert!(load.is_high(0, at(1009)));
        assert!(!load.is_high(0, at(1010)));
        assert!(!load.is_high(511, at(1011)));
    }

    #[test]
    fn a_source_has_a_burst_and_then_a_rate() {
        let mut limiter = Limiter::new();
        let one = "192.0.2.1".parse().unwrap();
        let other = "192.0.2.2".parse().unwrap();
        assert!((0..5).all(|_| limiter.allow(1, one, at(100))));
        assert!(!limiter.allow(1, one, at(100)));
        assert!(limiter.allow(1, other, at(100)));
        assert!(limiter.allow(2, one, at(100)));
        assert!(!limiter.allow(1, one, at(149)));
        assert!(limiter.allow(1, one, at(150)));
        assert!(!limiter.allow(1, one, at(199)));
        assert!(limiter.allow(1, one, at(200)));
        // It saves up for no more than the burst.
        assert!((0..5).all(|_| limiter.allow(1, one, at(900))));
        assert!(!limiter.allow(1, one, at(900)));
    }

    #[test]
    fn a_network_of_ipv6_is_one_source() {
        let mut limiter = Limiter::new();
        let host = |n: u32| format!("2001:db8:0:{}::{n}", n / 100);
        let mut allow = |n| limiter.allow(1, host(n).parse().unwrap(), at(5));
        assert!((0..5).all(&mut allow));
        assert!(!(5..99).any(&mut allow));
        assert!(allow(100));
    }

    #[test]
    fn it_knows_so_many_sources_and_forgets_them() {
        let mut limiter = Limiter::new();
        let address = |n: usize| IpAddr::V4((n as u32).into());
        assert!((0..SOURCES).all(|n| limiter.allow(1, address(n), at(1500))));
        assert!(!limiter.allow(1, address(SOURCES), at(1500)));
        assert!(limiter.allow(1, address(0), at(1500)));
        assert!(limiter.allow(1, address(SOURCES), at(2500)));
        // Each message has it forget only a few.
        assert!(limiter.len() >= SOURCES - LOOKS);
        // The first round began with those.
        assert!(!limiter.sweep(at(2500), 1));
        assert!(limiter.sweep(at(2500), SOURCES + 1));
        assert!(limiter.sweep(at(2500), SOURCES + 1));
        assert_eq!(limiter.len(), 1);
        assert!(limiter.sweep(at(3499), SOURCES));
        assert_eq!(limiter.len(), 1);
        assert!(limiter.sweep(at(3500), 2));
        assert!(limiter.is_empty());
    }
}
