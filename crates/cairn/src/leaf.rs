//! A leaf of the tree in memory: a node as it is on the disk, but with its
//! items in the order in which they came, and two short lists beside it that
//! have them in the order of their keys.

use super::*;
use core::ops::Range;
use tree::{HEADER, ITEM_HEADER, NODE};

/// The bytes that a leaf takes at least between two splits.
///
/// A split leaves neither part with more than `NODE - HEADER - SPLIT` bytes
/// of items, whatever these are and wherever the new one goes. So a part
/// splits again only after more than `SPLIT` bytes came to it, and no byte
/// counts for two splits, as it comes to one leaf once. Items with `n` bytes
/// in all that go to one leaf, and to those that come of it, split
/// `1 + n / SPLIT` times at most, the first time for what was there before.
/// One item alone never makes more than one leaf.
///
/// There are two places to split at, and both keep to that. `most` is what a
/// leaf splits with at most: a full one and the largest item.
///
/// - The first item that starts in the second half begins the right part. The
///   left one has less than `most / 2 + LARGEST` bytes, which is
///   `NODE - HEADER - SPLIT`, and the right one no more than `most / 2`.
/// - Or the left part takes as many items as `NODE - HEADER - SPLIT` allows.
///   Another item would have been too much for it, so it has more than
///   `NODE - HEADER - SPLIT - LARGEST` bytes, which is `most / 2`. That
///   leaves less than `most / 2` for the right one.
pub(super) const SPLIT: usize = (NODE - HEADER - LARGEST) / 2 - LARGEST;
const LARGEST: usize = ITEM_HEADER + tree::MAX_VALUE;
/// The most bytes of items that a part of a leaf has after a split.
pub(super) const MOST_LEFT: usize = NODE - HEADER - SPLIT;
/// An item with fewer than this many after it goes to the end of its leaf.
///
/// What is made in the order of its keys always does, or nearly so, as the
/// items of one object come in any order. A split in the middle would leave
/// every leaf half empty behind it.
const LATE: usize = 4;

/// A key as a number in the same order. Those with an object number of more
/// than 56 bits, which no volume reaches, all have the same.
fn wide(Key(object, kind, rest): Key) -> u128 {
    match object >> 56 {
        0 => u128::from(object) << 72 | u128::from(kind) << 64 | u128::from(rest),
        _ => u128::MAX,
    }
}

pub(super) struct Leaf {
    /// An item goes behind all others. One that goes leaves a hole, and what
    /// is behind the last is zero.
    node: Vec<u8>,
    /// Where each item starts in `node`, in the order of the keys.
    starts: Vec<u16>,
    /// 32 bits of each key in the same order, those after what `first` and
    /// `last` have in common. Most searches read only these and one item.
    hints: Vec<u32>,
    /// No key is before the first or after the last.
    first: u128,
    last: u128,
    /// Where the next item goes.
    end: usize,
    /// What the items have in all, without the holes.
    bytes: usize,
    /// Whether the items are in the order of their keys in `node`.
    in_order: bool,
    /// Where the disk has it, unless it changed since.
    pub saved: Option<Pointer>,
}

impl Default for Leaf {
    fn default() -> Self {
        Self::with_room(0)
    }
}

impl Leaf {
    /// An empty leaf with lists for `items` items.
    fn with_room(items: usize) -> Self {
        Self {
            node: vec![0; NODE],
            starts: Vec::with_capacity(items),
            hints: Vec::with_capacity(items),
            first: u128::MAX,
            last: 0,
            end: HEADER,
            bytes: 0,
            in_order: true,
            saved: None,
        }
    }

    /// The leaf that `node` is, of which `starts` says where the items are.
    /// Their keys follow each other.
    pub fn read(node: &[u8], starts: Vec<u16>, end: usize, saved: Pointer) -> Self {
        let mut leaf = Self {
            node: node.to_vec(),
            hints: Vec::with_capacity(starts.len()),
            starts,
            first: u128::MAX,
            last: 0,
            end,
            bytes: end - HEADER,
            in_order: true,
            saved: Some(saved),
        };
        leaf.find_hints();
        leaf
    }

    pub fn len(&self) -> usize {
        self.starts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    /// What its items take in a node.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// About how much memory it takes: its node, and lists that have room for
    /// a third more than they need.
    pub fn memory(&self) -> usize {
        NODE + 256 + 8 * self.len()
    }

    fn key_at(&self, start: u16) -> Key {
        let mut item = &self.node[usize::from(start)..];
        Key::decode(&mut item).unwrap_or_default()
    }

    fn value_at(&self, start: u16) -> Range<usize> {
        let start = usize::from(start) + ITEM_HEADER;
        let len = self.node[start - 4..start].try_into();
        let len = len.map_or(0, u32::from_le_bytes);
        start..start + len as usize
    }

    pub fn key(&self, slot: usize) -> Key {
        self.key_at(self.starts[slot])
    }

    pub fn item(&self, slot: usize) -> (Key, &[u8]) {
        let start = self.starts[slot];
        (self.key_at(start), &self.node[self.value_at(start)])
    }

    /// The value to change, which keeps its length.
    pub fn value_mut(&mut self, slot: usize) -> &mut [u8] {
        let value = self.value_at(self.starts[slot]);
        &mut self.node[value]
    }

    /// What an item takes in a node.
    fn size(&self, slot: usize) -> usize {
        ITEM_HEADER + self.value_at(self.starts[slot]).len()
    }

    fn shift(&self) -> u32 {
        (self.first ^ self.last).leading_zeros().min(96)
    }

    fn hint(shift: u32, key: u128) -> u32 {
        ((key << shift) >> 96) as u32
    }

    /// Which item has `key`, or which one would be after it.
    pub fn find(&self, key: Key) -> core::result::Result<usize, usize> {
        let number = wide(key);
        if number < self.first {
            return Err(0);
        }
        if number > self.last {
            return Err(self.len());
        }
        let hint = Self::hint(self.shift(), number);
        let start = self.hints.partition_point(|&other| other < hint);
        // Few have the same, unless their keys differ in the end only.
        let end = match self.hints.get(start + 4) {
            Some(&other) if other == hint => {
                start + self.hints[start..].partition_point(|&other| other == hint)
            }
            _ => {
                let same = self.hints[start..].iter().take(4);
                start + same.take_while(|&&other| other == hint).count()
            }
        };
        self.starts[start..end]
            .binary_search_by(|&at| self.key_at(at).cmp(&key))
            .map(|slot| start + slot)
            .map_err(|slot| start + slot)
    }

    /// The items with keys of `low..=high`.
    pub fn within(&self, low: Key, high: Key) -> impl Iterator<Item = (Key, &[u8])> {
        let (Ok(start) | Err(start)) = self.find(low);
        let end = self.find(high).map_or_else(|slot| slot, |slot| slot + 1);
        (start..end).map(|slot| self.item(slot))
    }

    /// Finds the hints of all items.
    fn find_hints(&mut self) {
        let ends = (self.starts.first(), self.starts.last());
        (self.first, self.last) = match ends {
            (Some(&first), Some(&last)) => (wide(self.key_at(first)), wide(self.key_at(last))),
            _ => (u128::MAX, 0),
        };
        self.renew_hints();
    }

    fn renew_hints(&mut self) {
        let shift = self.shift();
        let mut hints = core::mem::take(&mut self.hints);
        hints.clear();
        let keys = self.starts.iter().map(|&start| wide(self.key_at(start)));
        hints.extend(keys.map(|key| Self::hint(shift, key)));
        self.hints = hints;
    }

    /// Adds an item before the one at `slot`. There is room for it behind the
    /// others.
    fn insert(&mut self, slot: usize, key: Key, value: &[u8]) {
        let item = &mut self.node[self.end..][..ITEM_HEADER + value.len()];
        item[..8].copy_from_slice(&key.0.to_le_bytes());
        item[8] = key.1;
        item[9..17].copy_from_slice(&key.2.to_le_bytes());
        item[17..21].copy_from_slice(&(value.len() as u32).to_le_bytes());
        item[21..].copy_from_slice(value);
        let size = item.len();
        self.in_order &= slot == self.len();
        self.starts.insert(slot, self.end as u16);
        self.end += size;
        self.bytes += size;

        let number = wide(key);
        let shift = self.shift();
        self.first = self.first.min(number);
        self.last = self.last.max(number);
        match self.shift() == shift {
            true => self.hints.insert(slot, Self::hint(shift, number)),
            false => self.renew_hints(),
        }
    }

    pub fn remove(&mut self, slot: usize) {
        self.bytes -= self.size(slot);
        self.starts.remove(slot);
        self.hints.remove(slot);
    }

    /// A leaf with the items of `slots`, in order and without holes.
    fn part(&self, slots: Range<usize>) -> Self {
        // Others will come.
        let mut part = Self::with_room(slots.len() + 16);
        for &start in &self.starts[slots] {
            let item = usize::from(start)..self.value_at(start).end;
            let to = part.end..part.end + item.len();
            part.starts.push(part.end as u16);
            part.end = to.end;
            part.node[to].copy_from_slice(&self.node[item]);
        }
        part.bytes = part.end - HEADER;
        part.find_hints();
        part
    }

    /// Gives `key` a value. `found` is what [`find`](Self::find) says of it.
    /// Returns the right part of the leaf if that takes a second one.
    pub fn set(
        &mut self,
        found: core::result::Result<usize, usize>,
        key: Key,
        value: &[u8],
    ) -> Option<Self> {
        if let Ok(slot) = found {
            let old = self.value_mut(slot);
            if old.len() == value.len() {
                old.copy_from_slice(value);
                return None;
            }
            self.remove(slot);
        }
        let (Ok(slot) | Err(slot)) = found;
        let size = ITEM_HEADER + value.len();
        if HEADER + self.bytes + size <= NODE {
            if self.end + size > NODE {
                *self = self.part(0..self.len());
            }
            self.insert(slot, key, value);
            return None;
        }

        // Which item begins the right part, with the new one among them.
        let sizes = (0..=self.len()).map(|at| match at.cmp(&slot) {
            Ordering::Less => self.size(at),
            Ordering::Equal => size,
            Ordering::Greater => self.size(at - 1),
        });
        let is_late = slot + LATE > self.len();
        let half = (self.bytes + size) / 2;
        let mut left = 0;
        let count = sizes
            .take_while(|size| {
                let is_right = match is_late {
                    true => left + size > MOST_LEFT,
                    false => left >= half,
                };
                left += size;
                !is_right
            })
            .count();
        let goes_left = slot < count;
        let middle = count - usize::from(goes_left);
        let mut right = self.part(middle..self.len());
        *self = self.part(0..middle);
        match goes_left {
            true => self.insert(slot, key, value),
            false => right.insert(slot - middle, key, value),
        }
        Some(right)
    }

    /// Takes the items of `other`, whose keys are all after its own. There is
    /// room for them in one node.
    pub fn append(&mut self, other: &Self) {
        if self.end + other.bytes > NODE {
            *self = self.part(0..self.len());
        }
        for slot in 0..other.len() {
            let (key, value) = other.item(slot);
            self.insert(self.len(), key, value);
        }
    }

    /// The node to write, with its items in order. The first bytes are for
    /// the header.
    pub fn node(&mut self) -> (&mut [u8], usize) {
        if !self.in_order || self.end != HEADER + self.bytes {
            *self = self.part(0..self.len());
        }
        (&mut self.node, self.end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::power::Rng;

    /// How a leaf splits that has items of these `sizes` and gets one of
    /// `size` at `slot`: what each part has.
    fn split(sizes: &[usize], slot: usize, size: usize) -> Option<[usize; 2]> {
        let mut leaf = Leaf::default();
        for (i, size) in sizes.iter().enumerate() {
            let key = Key(1, EXTENT, 2 * i as u64 + 1);
            let value = vec![i as u8; size - ITEM_HEADER];
            assert!(leaf.set(leaf.find(key), key, &value).is_none());
        }
        let key = Key(1, EXTENT, 2 * slot as u64);
        let right = leaf.set(leaf.find(key), key, &vec![0; size - ITEM_HEADER])?;
        assert_eq!(leaf.len() + right.len(), sizes.len() + 1);
        assert!(leaf.key(leaf.len() - 1) < right.key(0));
        Some([leaf.bytes(), right.bytes()])
    }

    /// Splits have the least room left with the largest item right at the
    /// place to split, so this has it at all places around there, in leaves
    /// that are full to the last byte, with every kind of new item everywhere.
    #[test]
    fn both_parts_of_a_split_have_room() {
        const FULL: usize = NODE - HEADER;
        let mut most = [0; 2];
        for before in (0..=FULL - LARGEST).step_by(61).chain([
            MOST_LEFT - LARGEST,
            (FULL + LARGEST) / 2 - 1,
            (FULL + LARGEST) / 2,
        ]) {
            // Small items make up what the large one leaves.
            let small = |bytes: usize| -> Vec<usize> {
                let count = bytes / 200;
                let mut sizes = vec![200; count];
                match sizes.last_mut() {
                    Some(last) => *last += bytes % 200,
                    None if bytes >= ITEM_HEADER => sizes.push(bytes),
                    None => {}
                }
                sizes
            };
            let mut sizes = small(before);
            sizes.push(LARGEST);
            sizes.extend(small(FULL - LARGEST - before));
            for size in [ITEM_HEADER, 100, 2000, LARGEST - 1, LARGEST] {
                let len = sizes.len();
                for slot in [0, 1, len / 2, len - 4, len - 3, len - 1, len] {
                    let Some(parts) = split(&sizes, slot, size) else {
                        // A few bytes were too little for an item.
                        assert!(sizes.iter().sum::<usize>() + size <= FULL);
                        continue;
                    };
                    for (most, part) in most.iter_mut().zip(parts) {
                        assert!(part <= MOST_LEFT, "{parts:?}");
                        *most = part.max(*most);
                    }
                }
            }
        }
        // It comes to that, so the bound could not be any better.
        assert_eq!(most[0], MOST_LEFT);
        assert!(most[1] > (FULL + LARGEST) / 2 - 200, "{most:?}");
    }

    /// Items that go to a full leaf, and to those that come of it, make no
    /// more leaves than [`SPLIT`] says. The worst that they can do is to go
    /// to the one with the least room each time, until it splits so that one
    /// part has as little again.
    #[test]
    fn few_bytes_make_few_leaves() {
        for is_late in [true, false] {
            for item in [ITEM_HEADER, 37, 100, 1000, SPLIT, LARGEST - 1, LARGEST] {
                let (made, bytes) = fill_fullest(item, is_late);
                assert!(made > 10, "{item} {is_late}: {made} by {bytes} bytes");
                // With small ones it comes to that, so the bound could hardly
                // be any better.
                if is_late && item == ITEM_HEADER {
                    let least = bytes / (SPLIT + 200 + 2 * ITEM_HEADER);
                    assert!(made > least, "{made} by {bytes} bytes");
                }
            }
        }
    }

    /// A leaf with the same items, whose keys have room for others in between.
    fn with_gaps(leaf: &Leaf) -> Leaf {
        let mut other = Leaf::default();
        for slot in 0..leaf.len() {
            other.insert(slot, Key(1, EXTENT, (slot as u64) << 40), leaf.item(slot).1);
        }
        other
    }

    /// Gives items of `item` bytes to a full leaf and those that come of it.
    /// Returns how many came, and by how many bytes.
    fn fill_fullest(item: usize, is_late: bool) -> (usize, usize) {
        let mut leaves = vec![Leaf::default()];
        while HEADER + leaves[0].bytes() + 200 <= NODE {
            let key = Key(1, EXTENT, (leaves[0].len() as u64) << 40);
            let found = leaves[0].find(key);
            assert!(leaves[0].set(found, key, &[0; 179]).is_none());
        }
        let mut bytes = 0;
        for _ in 0..6000 {
            let leaf = leaves.iter_mut().max_by_key(|leaf| leaf.bytes()).unwrap();
            // Between two that are there, so that it is of this leaf.
            let slot = if is_late {
                leaf.len() - 1
            } else {
                leaf.len() / 2
            };
            if leaf.key(slot).2 - leaf.key(slot - 1).2 < 2 {
                *leaf = with_gaps(leaf);
            }
            let (low, high) = (leaf.key(slot - 1).2, leaf.key(slot).2);
            let key = Key(1, EXTENT, low.midpoint(high));
            if let Some(right) = leaf.set(leaf.find(key), key, &vec![0; item - ITEM_HEADER]) {
                *leaf = with_gaps(leaf);
                leaves.push(with_gaps(&right));
            }
            bytes += item;
            let made = leaves.len() - 1;
            assert!(made <= 1 + bytes / SPLIT, "{made} by {bytes} bytes");
        }
        (leaves.len() - 1, bytes)
    }

    /// Items that come in the order of their keys, or nearly so, fill leaves.
    #[test]
    fn items_in_order_fill_leaves() {
        let mut leaves = vec![Leaf::default()];
        for object in 0..2000 {
            for (kind, len) in [(INODE, 74), (PARENT, 27), (INLINE, 300)] {
                let key = Key(object, kind, 0);
                let leaf = leaves.last_mut().unwrap();
                let right = leaf.set(leaf.find(key), key, &vec![0; len]);
                leaves.extend(right);
            }
        }
        leaves.pop();
        for leaf in leaves {
            assert!(leaf.bytes() > NODE * 5 / 6, "{}", leaf.bytes());
        }
    }

    /// A leaf has what a map has after the same changes.
    #[test]
    fn a_leaf_is_a_map() {
        for seed in 1..=60 {
            let mut rng = Rng(seed);
            let mut leaf = Leaf::default();
            let mut map = BTreeMap::new();
            // Keys near each other, far from each other, and past what the
            // short parts of keys can tell apart.
            let any = |rng: &mut Rng| match seed % 4 {
                0 => Key(7, EXTENT, rng.below(300) as u64),
                1 => Key(rng.below(40) as u64, rng.below(8) as u8, 0),
                2 => Key(u64::MAX - rng.below(3) as u64, 1, rng.below(99) as u64),
                _ => Key(rng.below(3) as u64, NAME, (rng.below(200) as u64) << 55),
            };
            for step in 0..2000 {
                let (key, len) = (any(&mut rng), rng.below(150));
                if rng.below(5) == 0 || leaf.bytes() + 200 > NODE {
                    if let Ok(slot) = leaf.find(key) {
                        leaf.remove(slot);
                    }
                    map.remove(&key);
                } else {
                    let value = vec![step as u8; len];
                    assert!(leaf.set(leaf.find(key), key, &value).is_none());
                    map.insert(key, value);
                }
                let (a, b) = (any(&mut rng), any(&mut rng));
                assert_eq!(leaf.find(a).is_ok(), map.contains_key(&a));
                let (low, high) = (a.min(b), a.max(b));
                let within = map.range(low..=high).map(|(&k, v)| (k, v.as_slice()));
                assert!(leaf.within(low, high).eq(within), "{seed} {step}");
                if step % 100 == 0 {
                    let (node, end) = leaf.node();
                    assert!(node[end..].iter().all(|&byte| byte == 0));
                    let bytes: usize = map.values().map(|v| ITEM_HEADER + v.len()).sum();
                    assert_eq!((end - HEADER, leaf.bytes()), (bytes, bytes));
                }
            }
        }
    }
}
