//! A hash table whose chains and size nobody outside can steer: the hash has a
//! secret key, a [`net::hash::Secret`], and its user computes it once for what
//! may be several lookups.

use alloc::{boxed::Box, vec::Vec};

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
}
