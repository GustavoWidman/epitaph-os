//! A hash table whose chains and size nobody outside can steer: the hash is
//! SipHash-1-3 with a secret key, which its user computes once for what may
//! be several lookups.

use alloc::{boxed::Box, vec::Vec};

/// The key of a hash, which only this machine knows.
#[derive(Clone, Copy)]
pub struct Secret(pub [u64; 2]);

impl Secret {
    /// SipHash-1-3 of `words`.
    #[inline]
    pub fn hash(&self, words: &[u64]) -> u64 {
        let [k0, k1] = self.0;
        let mut v = [
            k0 ^ 0x736f_6d65_7073_6575,
            k1 ^ 0x646f_7261_6e64_6f6d,
            k0 ^ 0x6c79_6765_6e65_7261,
            k1 ^ 0x7465_6462_7974_6573,
        ];
        for &word in words {
            v[3] ^= word;
            round(&mut v);
            v[0] ^= word;
        }
        let last = (words.len() as u64 * 8) << 56;
        v[3] ^= last;
        round(&mut v);
        v[0] ^= last;
        v[2] ^= 0xff;
        for _ in 0..3 {
            round(&mut v);
        }
        v[0] ^ v[1] ^ v[2] ^ v[3]
    }

    /// The hash of `bytes`, at most 64 of them.
    pub fn hash_bytes(&self, bytes: &[u8]) -> u64 {
        let mut words = [0; 8];
        for (word, chunk) in words.iter_mut().zip(bytes.chunks(8)) {
            let mut raw = [0; 8];
            raw[..chunk.len()].copy_from_slice(chunk);
            *word = u64::from_le_bytes(raw);
        }
        self.hash(&words[..bytes.len().div_ceil(8).min(words.len())])
    }
}

#[inline]
fn round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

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
    fn a_hash_depends_on_every_bit() {
        let secret = Secret([7, 9]);
        let all = secret.hash(&[1, 2, 3]);
        for bit in 0..64 {
            assert_ne!(all, secret.hash(&[1 ^ 1 << bit, 2, 3]));
            assert_ne!(all, Secret([7 ^ 1 << bit, 9]).hash(&[1, 2, 3]));
        }
        assert_ne!(secret.hash(&[0]), secret.hash(&[0, 0]));
        assert_eq!(secret.hash_bytes(&[1, 0, 0]), secret.hash(&[1]));
    }
}
