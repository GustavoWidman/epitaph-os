//! The longest-prefix match of a routing table: a path-compressed trie
//! that takes five bits of the address a step, so that an address finds
//! its route among thousands in a few nodes.
//!
//! A node at depth `len`, a multiple of five, stands for the addresses
//! that share its first `len` bits. It holds the values of the prefixes up
//! to four bits longer, and a child for each value of the next five bits
//! under which there is something longer, each counted by a bitmap. A chain
//! of nodes with one child and no value is left out.
//!
//! Nodes are shared: a copy of a trie is one reference, and a change copies
//! the nodes between the root and what it changes. A lookup follows
//! references and touches no count.

use alloc::{sync::Arc, vec::Vec};

/// Bits a node takes.
const STRIDE: u8 = 5;

/// A key's bits from the top, and how many of them count. The rest are
/// zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub bits: u128,
    pub len: u8,
}

impl Key {
    /// The depth of the node that holds the key's value.
    fn depth(self) -> u8 {
        self.len / STRIDE * STRIDE
    }

    /// The last address with the key's bits.
    pub fn last(self) -> u128 {
        self.bits | u128::MAX.checked_shr(self.len.into()).unwrap_or(0)
    }

    /// Whether `other` is the key or has it as its start.
    pub fn holds(self, other: Key) -> bool {
        self.len <= other.len && mask(other.bits, self.len) == self.bits
    }
}

#[derive(Clone, Debug)]
struct Node<T> {
    bits: u128,
    len: u8,
    /// Which values and which children there are: the prefix `i` of the
    /// `l` bits after `len` is bit `2^l - 1 + i` of `inner`.
    inner: u32,
    outer: u32,
    values: Vec<T>,
    children: Vec<Arc<Node<T>>>,
}

/// The first `len` bits of `bits`.
fn mask(bits: u128, len: u8) -> u128 {
    match len {
        0 => 0,
        len => bits & (u128::MAX << (128 - len)),
    }
}

/// The five bits of `bits` after the first `len`.
fn slot(bits: u128, len: u8) -> u32 {
    ((bits << len) >> (128 - STRIDE)) as u32
}

/// How many of the bits under `bit` are set.
fn rank(map: u32, bit: u32) -> usize {
    (map & ((1 << bit) - 1)).count_ones() as usize
}

impl<T> Node<T> {
    fn empty(key: Key, len: u8) -> Node<T> {
        Node {
            bits: mask(key.bits, len),
            len,
            inner: 0,
            outer: 0,
            values: Vec::new(),
            children: Vec::new(),
        }
    }

    fn covers(&self, bits: u128) -> bool {
        mask(bits, self.len) == self.bits
    }

    /// The bit of `inner` for the prefix of `bits` that is `more` bits
    /// longer than the node.
    fn inner_bit(&self, bits: u128, more: u8) -> u32 {
        (1 << more) - 1 + (slot(bits, self.len) >> (STRIDE - more))
    }

    fn child(&self, bits: u128) -> Option<&Arc<Node<T>>> {
        let slot = slot(bits, self.len);
        (self.outer & 1 << slot != 0).then(|| &self.children[rank(self.outer, slot)])
    }

    fn value(&self, bit: u32) -> Option<&T> {
        (self.inner & 1 << bit != 0).then(|| &self.values[rank(self.inner, bit)])
    }

    fn find<'a, R>(&'a self, bits: u128, take: &mut impl FnMut(&'a T) -> Option<R>) -> Option<R> {
        if !self.covers(bits) {
            return None;
        }
        if let Some(found) = self.child(bits).and_then(|child| child.find(bits, take)) {
            return Some(found);
        }
        if self.inner == 0 {
            return None;
        }
        (0..STRIDE)
            .rev()
            .find_map(|more| take(self.value(self.inner_bit(bits, more))?))
    }

    fn walk<'a>(&'a self, from: u128, visit: &mut impl FnMut(Key, &'a T) -> bool) -> bool {
        for slot in 0..1 << STRIDE {
            // What starts with these five bits: the shorter keys are the
            // node's own.
            let bits = self.bits | (u128::from(slot) << (128 - STRIDE)) >> self.len;
            for more in (0..STRIDE).filter(|more| slot % (1 << (STRIDE - more)) == 0) {
                let len = self.len + more;
                let value = self.value(self.inner_bit(bits, more));
                let key = Key { bits, len };
                if value.is_some_and(|value| key.last() >= from && !visit(key, value)) {
                    return false;
                }
            }
            if self.outer & 1 << slot != 0 {
                let child = &self.children[rank(self.outer, slot)];
                let (bits, len) = (child.bits, child.len);
                let under = Key { bits, len };
                if under.last() >= from && !child.walk(from, visit) {
                    return false;
                }
            }
        }
        true
    }
}

impl<T: Clone> Node<T> {
    fn add_child(&mut self, child: Arc<Node<T>>) {
        let slot = slot(child.bits, self.len);
        self.children.insert(rank(self.outer, slot), child);
        self.outer |= 1 << slot;
    }

    /// The value at `key` under `node`, made by `make` when there is none.
    fn entry(node: &mut Arc<Node<T>>, key: Key, make: impl FnOnce() -> T) -> &mut T {
        let depth = key.depth();
        let shared = (node.bits ^ key.bits).leading_zeros() as u8;
        let meet = shared.min(depth).min(node.len) / STRIDE * STRIDE;
        if meet < node.len {
            // The key leaves the path above the node: a node where they
            // part, or that holds the key itself.
            let mut fork = Node::empty(key, meet);
            fork.add_child(node.clone());
            *node = Arc::new(fork);
        }
        let node = Arc::make_mut(node);
        if depth > node.len {
            if node.child(key.bits).is_none() {
                node.add_child(Arc::new(Node::empty(key, depth)));
            }
            let at = rank(node.outer, slot(key.bits, node.len));
            return Node::entry(&mut node.children[at], key, make);
        }
        let bit = node.inner_bit(key.bits, key.len - depth);
        let at = rank(node.inner, bit);
        if node.inner & 1 << bit == 0 {
            node.values.insert(at, make());
            node.inner |= 1 << bit;
        }
        &mut node.values[at]
    }

    /// Removes the value at `key` under `node`. Returns whether the node is
    /// to go too.
    fn remove(node: &mut Arc<Node<T>>, key: Key) -> bool {
        if !node.covers(key.bits) || key.depth() < node.len {
            return false;
        }
        let this = Arc::make_mut(node);
        if key.depth() == this.len {
            let bit = this.inner_bit(key.bits, key.len - this.len);
            if this.inner & 1 << bit != 0 {
                this.values.remove(rank(this.inner, bit));
                this.inner &= !(1 << bit);
            }
        } else {
            let slot = slot(key.bits, this.len);
            if this.outer & 1 << slot != 0 {
                let at = rank(this.outer, slot);
                if Node::remove(&mut this.children[at], key) {
                    this.children.remove(at);
                    this.outer &= !(1 << slot);
                }
            }
        }
        if this.inner == 0 && this.children.len() == 1 {
            let only = this.children.remove(0);
            *node = only;
            return false;
        }
        node.inner == 0 && node.outer == 0
    }
}

/// Values by prefix.
#[derive(Clone, Debug)]
pub struct Trie<T> {
    root: Option<Arc<Node<T>>>,
}

impl<T> Default for Trie<T> {
    fn default() -> Trie<T> {
        Trie { root: None }
    }
}

impl<T> Trie<T> {
    pub fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// Offers `take` the values of the prefixes of `bits`, the longest
    /// first, until it takes one.
    #[inline]
    pub fn find<'a, R>(
        &'a self,
        bits: u128,
        mut take: impl FnMut(&'a T) -> Option<R>,
    ) -> Option<R> {
        self.root.as_ref()?.find(bits, &mut take)
    }

    pub fn get(&self, key: Key) -> Option<&T> {
        let mut node = self.root.as_ref()?;
        loop {
            if !node.covers(key.bits) || key.depth() < node.len {
                return None;
            }
            if key.depth() == node.len {
                return node.value(node.inner_bit(key.bits, key.len - node.len));
            }
            node = node.child(key.bits)?;
        }
    }

    /// Offers `visit` the values in the order of their bits, of the same bits
    /// the shortest key first, until it returns `false`. Those that end
    /// before `from` are left out. Returns whether that was all.
    pub fn walk<'a>(&'a self, from: u128, mut visit: impl FnMut(Key, &'a T) -> bool) -> bool {
        (self.root.as_ref()).is_none_or(|root| root.walk(from, &mut visit))
    }
}

impl<T: Clone> Trie<T> {
    /// The value at `key`, made by `make` when there is none.
    pub fn entry(&mut self, key: Key, make: impl FnOnce() -> T) -> &mut T {
        let root = self
            .root
            .get_or_insert_with(|| Arc::new(Node::empty(key, key.depth())));
        Node::entry(root, key, make)
    }

    pub fn remove(&mut self, key: Key) {
        if self
            .root
            .as_mut()
            .is_some_and(|root| Node::remove(root, key))
        {
            self.root = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn key(bits: u128, len: u8) -> Key {
        Key {
            bits: mask(bits, len),
            len,
        }
    }

    /// Checks that no node is without use, and that depths are multiples of
    /// the stride.
    fn check(node: &Node<u32>, root: bool) {
        assert_eq!(node.len % STRIDE, 0);
        assert_eq!(node.values.len(), node.inner.count_ones() as usize);
        assert_eq!(node.children.len(), node.outer.count_ones() as usize);
        assert!(node.inner != 0 || node.children.len() > 1, "root: {root}");
        for child in &node.children {
            assert!(child.len > node.len && node.covers(child.bits));
            check(child, false);
        }
    }

    #[test]
    fn agrees_with_a_list_of_prefixes() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for most in [32u8, 128] {
            let mut trie = Trie::default();
            let mut list = BTreeMap::new();
            let mut address = |crowded: bool| {
                let wide = u128::from(random()) << 64 | u128::from(random());
                // Half of the addresses share their first bits.
                let bits = if crowded {
                    wide >> 100 << 96 | 10 << 120
                } else {
                    wide
                };
                (mask(bits, most), (random() % (u64::from(most) + 1)) as u8)
            };
            for step in 0..20_000u32 {
                let (bits, len) = address(step % 2 == 0);
                let key = key(bits, len);
                if step % 3 == 2 {
                    let gone = list.keys().nth(step as usize % (list.len() + 1)).copied();
                    if let Some((bits, len)) = gone {
                        trie.remove(Key { bits, len });
                        list.remove(&(bits, len));
                    }
                    trie.remove(key);
                    list.remove(&(key.bits, key.len));
                } else {
                    *trie.entry(key, || 0) = step;
                    list.insert((key.bits, key.len), step);
                }
                if step % 500 == 0 {
                    if let Some(root) = &trie.root {
                        check(root, true);
                    }
                    let mut walked = Vec::new();
                    assert!(trie.walk(0, |key, &value| {
                        walked.push(((key.bits, key.len), value));
                        true
                    }));
                    assert!(walked.into_iter().eq(list.clone()));
                    let (from, _) = address(true);
                    let last = |(bits, len)| Key { bits, len }.last();
                    let rest = list.iter().filter(|(&key, _)| last(key) >= from);
                    let rest: Vec<u32> = rest.map(|(_, &value)| value).take(9).collect();
                    let mut walked = Vec::new();
                    trie.walk(from, |_, &value| {
                        walked.push(value);
                        walked.len() < 9
                    });
                    assert_eq!(walked, rest);
                    for (&(bits, len), value) in &list {
                        assert_eq!(trie.get(Key { bits, len }), Some(value));
                    }
                }
                let (wanted, _) = address(step % 4 < 3);
                let mut seen = Vec::new();
                let none: Option<()> = trie.find(wanted, |&value| {
                    seen.push(value);
                    None
                });
                assert!(none.is_none());
                if step % 50 == 0 {
                    let mut all: Vec<_> = (list.iter())
                        .filter(|((bits, len), _)| mask(wanted, *len) == *bits)
                        .map(|((_, len), value)| (core::cmp::Reverse(*len), *value))
                        .collect();
                    all.sort();
                    let all: Vec<u32> = all.into_iter().map(|(_, value)| value).collect();
                    assert_eq!(seen, all);
                }
            }
            for (bits, len) in list.into_keys() {
                trie.remove(Key { bits, len });
            }
            assert!(trie.is_empty());
        }
    }

    #[test]
    fn keys_of_one_length_come_in_their_order() {
        let mut trie = Trie::default();
        let ids = [70_000u32, 3, 1 << 31, 16, 15, u32::MAX, 0, 17];
        for id in ids {
            trie.entry(key(u128::from(id) << 94, 34), || id);
        }
        let mut sorted = ids.to_vec();
        sorted.sort_unstable();
        let mut found = Vec::new();
        trie.walk(0, |_, &id| {
            found.push(id);
            true
        });
        assert_eq!(found, sorted);
    }

    #[test]
    fn a_copy_keeps_what_it_had() {
        let mut trie = Trie::default();
        for n in 0..1000u32 {
            *trie.entry(key(u128::from(n) << 100, 28), || n) = n;
        }
        let before = trie.clone();
        trie.remove(key(5 << 100, 28));
        *trie.entry(key(6 << 100, 28), || 0) = 42;
        *trie.entry(key(1 << 127, 1), || 0) = 43;
        assert_eq!(before.get(key(5 << 100, 28)), Some(&5));
        assert_eq!(before.get(key(6 << 100, 28)), Some(&6));
        assert_eq!(before.get(key(1 << 127, 1)), None);
        assert_eq!(trie.get(key(5 << 100, 28)), None);
        assert_eq!(trie.get(key(6 << 100, 28)), Some(&42));
    }
}
