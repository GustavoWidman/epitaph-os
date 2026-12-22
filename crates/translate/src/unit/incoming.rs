//! Which jumps lead to a guest address. The index grows with the number of
//! jumps, so that a short program does not pay for the size that a long
//! one needs to find the few it asks for.

use super::Link;
use alloc::{vec, vec::Vec};

const SMALLEST: usize = 1024;
/// Jumps for each bucket before there are twice as many buckets.
const FULL: usize = 4;

/// External edges by the address they lead to. A unit is named by its host
/// address.
#[derive(Debug)]
pub struct Incoming {
    buckets: Vec<Vec<(usize, Link)>>,
    count: usize,
}

impl Default for Incoming {
    fn default() -> Self {
        Self {
            buckets: vec![Vec::new(); SMALLEST],
            count: 0,
        }
    }
}

impl Incoming {
    fn bucket(&self, target: u64) -> usize {
        let bits = self.buckets.len().ilog2();
        (target.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (u64::BITS - bits)) as usize
    }

    /// The jumps to `target`, each with the unit it is in.
    pub fn to(&self, target: u64) -> impl Iterator<Item = (usize, Link)> + '_ {
        self.buckets[self.bucket(target)]
            .iter()
            .copied()
            .filter(move |(_, link)| link.target == target)
    }

    pub fn insert(&mut self, from: usize, link: Link) {
        if self.count == self.buckets.len() * FULL {
            self.grow();
        }
        let bucket = self.bucket(link.target);
        self.buckets[bucket].push((from, link));
        self.count += 1;
    }

    pub fn remove(&mut self, from: usize, link: Link) {
        let bucket = self.bucket(link.target);
        let edges = &mut self.buckets[bucket];
        let same = |&(unit, edge): &(usize, Link)| unit == from && edge.offset == link.offset;
        if let Some(at) = edges.iter().position(same) {
            edges.swap_remove(at);
            self.count -= 1;
        }
    }

    fn grow(&mut self) {
        let buckets = vec![Vec::new(); self.buckets.len() * 2];
        for (from, link) in core::mem::replace(&mut self.buckets, buckets)
            .into_iter()
            .flatten()
        {
            let bucket = self.bucket(link.target);
            self.buckets[bucket].push((from, link));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_each_jump_while_it_grows_and_after_removals() {
        const UNITS: usize = 40_000;
        let target = |unit: usize| 0x40_0000 + (unit % 9_000) as u64 * 4;
        let link = |unit, offset| Link {
            offset,
            target: target(unit),
        };
        let mut incoming = Incoming::default();
        for unit in 0..UNITS {
            incoming.insert(unit, link(unit, 8));
            incoming.insert(unit, link(unit, 16));
        }
        assert!(incoming.buckets.len() * FULL >= incoming.count);
        for unit in (0..UNITS).step_by(2) {
            incoming.remove(unit, link(unit, 8));
        }
        // One that is gone already changes nothing.
        incoming.remove(0, link(0, 8));
        assert_eq!(incoming.count, UNITS * 3 / 2);
        for first in 0..9_000 {
            let mut found: Vec<_> = incoming
                .to(target(first))
                .map(|(unit, link)| (unit, link.offset))
                .collect();
            found.sort_unstable();
            let expected: Vec<_> = (first..UNITS)
                .step_by(9_000)
                .flat_map(|unit| [(unit, 8), (unit, 16)])
                .filter(|&(unit, offset)| offset == 16 || unit % 2 == 1)
                .collect();
            assert_eq!(found, expected);
        }
        assert_eq!(incoming.to(1).count(), 0);
    }
}
