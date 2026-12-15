//! What routers on the way said of single destinations: the size their path
//! takes, and a better first router, as Linux keeps it in its next hop
//! exceptions.

use alloc::collections::BTreeMap;
use core::{net::IpAddr, time::Duration};

use crate::Instant;

/// How long a path's size is believed, `mtu_expires`.
pub const LASTS: Duration = Duration::from_secs(600);
/// The least IPv4 MTU an error is believed with, `min_pmtu`.
pub const MIN_V4_MTU: usize = 552;

/// The most destinations kept. One more than that is not learned of until
/// others have ended.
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
}

impl Exceptions {
    pub const fn new() -> Exceptions {
        Exceptions {
            known: BTreeMap::new(),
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
        if self.known.len() >= CAPACITY && !self.known.contains_key(&dst) {
            self.known.retain(|_, known| known.until > now);
            if self.known.len() >= CAPACITY {
                return;
            }
        }
        self.known.insert(dst, known);
    }

    /// Forgets all, as when the routes change.
    pub fn clear(&mut self) {
        self.known.clear();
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
}
