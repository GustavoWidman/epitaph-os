//! A hash table whose chains and size nobody outside can steer: the hash has a
//! secret key, a [`net::hash::Secret`], and its user computes it once for what
//! may be several lookups.

use alloc::{boxed::Box, vec::Vec};
use core::ops::Bound;

type Link<T> = Option<Box<Node<T>>>;

#[derive(Clone)]
struct Node<T> {
    hash: u64,
    value: T,
    next: Link<T>,
}

/// Values by their hash, in chains of one on average.
#[derive(Clone)]
pub struct Map<T> {
    /// Empty, or a power of two of them.
    chains: Vec<Link<T>>,
    len: usize,
}

impl<T> Default for Map<T> {
    fn default() -> Map<T> {
        Map::new()
    }
}

impl<T> Map<T> {
    pub const fn new() -> Map<T> {
        Map {
            chains: Vec::new(),
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn chain(&self, hash: u64) -> usize {
        hash as usize & (self.chains.len() - 1)
    }

    #[inline]
    pub fn get(&self, hash: u64, is: impl Fn(&T) -> bool) -> Option<&T> {
        if self.chains.is_empty() {
            return None;
        }
        let mut link = self.chains[self.chain(hash)].as_deref();
        while let Some(node) = link {
            if node.hash == hash && is(&node.value) {
                return Some(&node.value);
            }
            link = node.next.as_deref();
        }
        None
    }

    /// Adds a value, which the caller knows is not there.
    pub fn insert(&mut self, hash: u64, value: T) {
        if self.len == self.chains.len() {
            self.resize((self.chains.len() * 2).max(8));
        }
        let chain = self.chain(hash);
        let next = self.chains[chain].take();
        self.chains[chain] = Some(Box::new(Node { hash, value, next }));
        self.len += 1;
    }

    /// Bound the storage retained when a set has given up most of its
    /// elements and returned their charges to the namespace.
    pub(crate) fn compact(&mut self) {
        if self.len == 0 {
            self.chains = Vec::new();
        } else if self.chains.len() > 8 && self.len <= self.chains.len() / 4 {
            self.resize((2 * self.len).next_power_of_two().max(8));
        }
    }

    fn resize(&mut self, size: usize) {
        let mut chains = Vec::new();
        chains.resize_with(size, || None);
        let old = core::mem::replace(&mut self.chains, chains);
        for mut link in old {
            while let Some(mut node) = link {
                link = node.next.take();
                let chain = self.chain(node.hash);
                node.next = self.chains[chain].take();
                self.chains[chain] = Some(node);
            }
        }
    }

    pub fn remove(&mut self, hash: u64, is: impl Fn(&T) -> bool) -> Option<T> {
        if self.chains.is_empty() {
            return None;
        }
        let chain = self.chain(hash);
        let mut link = &mut self.chains[chain];
        while !matches!(link, Some(node) if node.hash == hash && is(&node.value)) {
            link = &mut link.as_mut()?.next;
        }
        let node = link.take()?;
        *link = node.next;
        self.len -= 1;
        Some(node.value)
    }

    /// Takes out the values that `keep` is false for.
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        for chain in &mut self.chains {
            let mut link = &mut *chain;
            loop {
                match link {
                    None => break,
                    Some(node) if keep(&node.value) => {
                        link = &mut link.as_mut().expect("a node").next;
                    }
                    Some(node) => {
                        *link = node.next.take();
                        self.len -= 1;
                    }
                }
            }
        }
    }

    /// Reads at most `left` values, resuming at a chain and a position
    /// within it. The cursor owns no reference across changes to the map.
    pub(crate) fn page(
        &self,
        cursor: &mut (usize, usize),
        left: &mut usize,
        mut visit: impl FnMut(&T),
    ) -> bool {
        while let Some(chain) = self.chains.get(cursor.0) {
            let nodes = core::iter::successors(chain.as_deref(), |node| node.next.as_deref());
            for node in nodes.skip(cursor.1) {
                if *left == 0 {
                    return false;
                }
                visit(&node.value);
                cursor.1 += 1;
                *left -= 1;
            }
            *cursor = (cursor.0 + 1, 0);
        }
        true
    }

    /// The values from `place` on, each with its place, in an order that is
    /// the same however many others come and go: that of the hashes with
    /// their bits reversed. A larger map splits each chain in two that are
    /// next to each other in it.
    pub fn from(&self, place: u64) -> impl Iterator<Item = (u64, &T)> {
        let bits = self.chains.len().checked_ilog2().unwrap_or_default();
        // A map with chains has eight at least.
        let first = place.checked_shr(u64::BITS - bits).unwrap_or_default();
        (first..self.chains.len() as u64).flat_map(move |at| {
            let chain = at.reverse_bits() >> (u64::BITS - bits);
            let nodes = core::iter::successors(self.chains[chain as usize].as_deref(), |node| {
                node.next.as_deref()
            });
            let nodes = nodes.map(|node| (node.hash.reverse_bits(), &node.value));
            let mut next = (place, 0);
            core::iter::from_fn(move || {
                let places = nodes.clone().enumerate();
                let left = places.filter(|&(at, (place, _))| (place, at) >= next);
                let (at, found) = left.min_by_key(|&(at, (place, _))| (place, at))?;
                next = (found.0, at + 1);
                Some(found)
            })
        })
    }

    /// What `pick` makes of the values from a place on, each with its place:
    /// `most`, and then all others in the place of the last. If they are
    /// fewer there are no more.
    pub fn some<U>(
        &self,
        from: Bound<u64>,
        most: usize,
        pick: impl Fn(&T) -> Option<U>,
    ) -> Vec<(u64, U)> {
        let first = match from {
            Bound::Unbounded => Some(0),
            Bound::Included(place) => Some(place),
            Bound::Excluded(place) => place.checked_add(1),
        };
        let mut some: Vec<(u64, U)> = Vec::new();
        for (place, value) in first.into_iter().flat_map(|first| self.from(first)) {
            if some.len() >= most && some.last().is_some_and(|&(last, _)| last != place) {
                break;
            }
            some.extend(pick(value).map(|value| (place, value)));
        }
        some
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.chains.iter().flat_map(|chain| {
            core::iter::successors(chain.as_deref(), |node| node.next.as_deref())
                .map(|node| &node.value)
        })
    }
}

/// Ends a long chain node by node instead of by recursion.
impl<T> Drop for Map<T> {
    fn drop(&mut self) {
        for chain in &mut self.chains {
            let mut link = chain.take();
            while let Some(mut node) = link {
                link = node.next.take();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use net::hash::Secret;

    use super::*;

    #[test]
    fn values_come_and_go() {
        let secret = Secret([1, 2]);
        let hash = |value: u64| secret.hash(&[value]);
        let mut map = Map::new();
        for value in 0..1000u64 {
            map.insert(hash(value), value);
        }
        assert_eq!(map.len(), 1000);
        for value in 0..1000 {
            assert_eq!(map.get(hash(value), |&v| v == value), Some(&value));
        }
        assert_eq!(map.remove(hash(5), |&v| v == 5), Some(5));
        assert_eq!(map.remove(hash(5), |&v| v == 5), None);
        map.retain(|&value| value % 2 == 0);
        assert_eq!(map.len(), 500);
        assert_eq!(map.iter().count(), 500);
        assert!(map.iter().all(|value| value % 2 == 0));
    }

    #[test]
    fn a_walk_goes_on_while_others_come_and_go() {
        let secret = Secret([3, 4]);
        let hash = |value: u64| secret.hash(&[value]);
        let mut map = Map::new();
        assert_eq!(map.from(0).count(), 0);
        // Some have the same hash.
        let hash = |value: u64| hash(value / 2);
        for value in 0..1000 {
            map.insert(hash(value), value);
        }
        let (mut seen, mut place, mut more) = (Vec::<u64>::new(), 0, 1000);
        loop {
            let first = map.from(place).next();
            let Some((at, value)) = first.map(|(at, &value)| (at, value)) else {
                break;
            };
            let twins = map.from(at).take_while(|&(other, _)| other == at);
            let twins: Vec<u64> = twins.map(|(_, &value)| value).collect();
            assert!(twins.contains(&value) && twins.len() <= 2);
            assert!(map.from(place).map(|(at, _)| at).is_sorted());
            seen.extend(&twins);
            // Those that were seen go, and the map gets larger and smaller.
            for twin in twins {
                map.remove(hash(twin), |&value| value == twin);
            }
            for _ in 0..if more < 4000 { 7 } else { 0 } {
                map.insert(hash(more), more);
                more += 1;
            }
            map.compact();
            let Some(next) = at.checked_add(1) else {
                break;
            };
            place = next;
        }
        for value in 0..1000 {
            assert_eq!(seen.iter().filter(|&&one| one == value).count(), 1);
        }
    }
}
