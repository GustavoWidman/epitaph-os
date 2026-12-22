//! B+ tree. The in-memory index maps lower bounds to resident leaves.
//! Checkpoints reuse clean leaves and pack the separator levels bottom up.

use super::*;
pub(super) use leaf::SPLIT;
use leaf::{Leaf, MOST_LEFT};

pub(super) const NODE_BLOCKS: u32 = 4;
pub(super) const MAX_DEPTH: u8 = 8;
pub(super) const NODE: usize = NODE_BLOCKS as usize * BLOCK;
const KEY: usize = 8 + 1 + 8;
pub(super) const ITEM_HEADER: usize = KEY + 4;
pub(super) const MAX_VALUE: usize = BLOCK;
pub(super) const HEADER: usize = 5; // level, length
const POINTER: usize = 16; // block, checksum, generation
const FANOUT: usize = (NODE - HEADER) / (KEY + POINTER);
/// How many nodes a mount reads at once, 1 MiB.
const READ: usize = 64;

/// About how much memory an item with a value of `bytes` bytes comes to in a
/// tree that grows. Splits leave leaves about half full at worst.
pub(super) const fn memory(bytes: usize) -> usize {
    2 * (ITEM_HEADER + bytes) + 8
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) struct Key(pub u64, pub u8, pub u64);

impl Key {
    pub fn encode(self, out: &mut Vec<u8>) {
        out.extend(self.0.to_le_bytes());
        out.push(self.1);
        out.extend(self.2.to_le_bytes());
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self> {
        Ok(Self(u64le(input)?, take(input, 1)?[0], u64le(input)?))
    }
}

#[derive(Clone, Copy)]
pub(super) struct Pointer(pub(super) u32, pub(super) u32, pub(super) u64);

impl Pointer {
    pub fn encode(self, out: &mut Vec<u8>) {
        out.extend(self.0.to_le_bytes());
        out.extend(self.1.to_le_bytes());
        out.extend(self.2.to_le_bytes());
    }

    pub fn validate(self, blocks: u32, generation: u64) -> Result<()> {
        if self.0 < BASE
            || blocks.saturating_sub(self.0) < NODE_BLOCKS
            || self.2 == 0
            || self.2 > generation
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self> {
        Ok(Self(u32le(input)?, u32le(input)?, u64le(input)?))
    }
}

#[derive(Default)]
pub(super) struct Tree {
    leaves: BTreeMap<Key, Leaf>,
    /// About how much memory all leaves take.
    memory: usize,
    obsolete: Vec<u32>,
    /// Leaves that the next checkpoint writes.
    changed: usize,
    #[cfg(test)]
    pub replaced: Vec<Key>,
    /// Checkpoints join no leaves, not even a first one without items.
    #[cfg(test)]
    pub keep_first: bool,
}

impl Tree {
    /// The leaves that have or would have the keys of `range`.
    fn under(&self, (low, high): (Key, Key)) -> impl Iterator<Item = &Leaf> {
        self.leaves
            .range(self.lower(low)..=high)
            .map(|(_, leaf)| leaf)
    }

    pub fn leaves_of(&self, range: (Key, Key)) -> usize {
        self.under(range).count()
    }

    /// How many leaves come at most when items with `bytes` in all go to
    /// `range`. One with room for all of them does not split. See [`SPLIT`].
    pub fn splits(&self, range: (Key, Key), bytes: usize) -> usize {
        let is_short = |leaf: &&Leaf| HEADER + leaf.bytes() + bytes > NODE;
        match self.under(range).filter(is_short).count() {
            0 => 0,
            full => full + bytes / SPLIT,
        }
    }

    /// The nodes above this many leaves.
    fn above(mut leaves: usize) -> usize {
        let mut nodes = 0;
        while leaves > 1 {
            leaves = leaves.div_ceil(FANOUT);
            nodes += leaves;
        }
        nodes
    }

    /// How many nodes a checkpoint writes at most after a change of up to
    /// `touched` leaves that adds up to `added` ones: every leaf that changed
    /// and all levels above.
    pub fn written(&self, touched: usize, added: usize) -> usize {
        let leaves = self.leaves.len();
        (self.changed + touched).min(leaves) + added + Self::above(leaves + added)
    }

    /// How many places have to be free for a checkpoint after a change that
    /// adds up to `added` leaves, and for another one after `spare` leaves
    /// changed or came. The first gives back those of the nodes it replaces,
    /// so a leaf that the change only touches does not count.
    pub fn lasting(&self, added: usize, spare: usize) -> usize {
        let leaves = self.leaves.len() + added;
        let first = self.changed + added + Self::above(leaves);
        let second = spare.min(leaves + 1) + Self::above(leaves + 1);
        (first + second).saturating_sub(self.obsolete.len())
    }

    pub fn memory(&self) -> usize {
        self.memory
    }

    pub fn is_changed(&self) -> bool {
        self.changed != 0
    }

    pub fn range(&self, low: Key, high: Key) -> impl Iterator<Item = (Key, &[u8])> {
        self.under((low, high))
            .flat_map(move |leaf| leaf.within(low, high))
    }

    fn lower(&self, key: Key) -> Key {
        self.leaves
            .range(..=key)
            .next_back()
            .map_or(Key::default(), |(&k, _)| k)
    }

    pub fn floor(&self, key: Key) -> Option<(Key, &[u8])> {
        self.leaves.range(..=key).rev().find_map(|(_, leaf)| {
            let slot = match leaf.find(key) {
                Ok(slot) => slot,
                Err(slot) => slot.checked_sub(1)?,
            };
            Some(leaf.item(slot))
        })
    }

    pub fn get(&self, key: Key) -> Option<&[u8]> {
        let (_, leaf) = self.leaves.range(..=key).next_back()?;
        leaf.find(key).ok().map(|slot| leaf.item(slot).1)
    }

    // A checksum update changes neither the key nor the length of the item.
    pub fn edit(&mut self, key: Key) -> Result<&mut [u8]> {
        let (_, leaf) = self
            .leaves
            .range_mut(..=key)
            .next_back()
            .ok_or(Error::Corrupt)?;
        let slot = leaf.find(key).map_err(|_| Error::Corrupt)?;
        if let Some(ptr) = leaf.saved.take() {
            self.obsolete.push(ptr.0);
            self.changed += 1;
        }
        #[cfg(test)]
        self.replaced.push(key);
        Ok(leaf.value_mut(slot))
    }

    pub fn set(&mut self, key: Key, value: Option<&[u8]>) -> Result<()> {
        if value.is_some_and(|v| v.len() > MAX_VALUE) {
            return Err(Error::Corrupt);
        }
        let low = self.lower(key);
        let changed = &mut self.changed;
        let leaf = self.leaves.entry(low).or_insert_with(|| {
            *changed += 1;
            self.memory += Leaf::default().memory();
            Leaf::default()
        });
        self.memory -= leaf.memory();
        if let Some(ptr) = leaf.saved.take() {
            self.obsolete.push(ptr.0);
            self.changed += 1;
        }
        let found = leaf.find(key);
        #[cfg(test)]
        if found.is_ok() {
            self.replaced.push(key);
        }
        let right = match (value, found) {
            (Some(value), _) => leaf.set(found, key, value),
            (None, Ok(slot)) => {
                leaf.remove(slot);
                None
            }
            (None, Err(_)) => None,
        };
        if leaf.is_empty() && low != Key::default() {
            self.leaves.remove(&low);
            self.changed -= 1;
            return Ok(());
        }
        self.memory += leaf.memory();
        if let Some(right) = right {
            self.memory += right.memory();
            self.leaves.insert(right.key(0), right);
            self.changed += 1;
        }
        Ok(())
    }

    pub(super) fn has_empty_first(&self) -> bool {
        self.leaves
            .first_key_value()
            .is_some_and(|(_, leaf)| leaf.is_empty())
    }

    /// Gives the place of a first leaf without items to the next one. The
    /// first leaf is the only one that stays when its last item goes, as
    /// keys below all others need one.
    fn fill_first(&mut self) {
        let first = Key::default();
        if self.leaves.len() < 2 || !self.has_empty_first() {
            return;
        }
        if let Some(gone) = self.leaves.remove(&first) {
            self.memory -= gone.memory();
            self.obsolete.extend(gone.saved.map(|ptr| ptr.0));
        }
        // Its node can stay, which does not say where its range starts.
        if let Some((_, next)) = self.leaves.pop_first() {
            self.leaves.insert(first, next);
        }
    }

    /// Joins leaves that changed and are less than half full with a
    /// neighbour, if both together are no larger than what a split leaves,
    /// [`MOST_LEFT`]. They are written anyway, so one node takes the place
    /// of two. Two that a split left and that lost half of their bytes since
    /// make one. Two that were filled to the end before they lost half do
    /// not, as they still have about a whole node together.
    fn merge(&mut self) {
        #[cfg(test)]
        if self.keep_first {
            return;
        }
        self.fill_first();
        let few = |leaf: &Leaf| leaf.saved.is_none() && leaf.bytes() < NODE / 2;
        let sparse: Vec<Key> = self
            .leaves
            .iter()
            .filter(|(_, leaf)| few(leaf))
            .map(|(&key, _)| key)
            .collect();
        for key in sparse {
            // One before may have taken it, or it took others.
            let Some(bytes) = self.leaves.get(&key).filter(|l| few(l)).map(Leaf::bytes) else {
                continue;
            };
            let fits = |(&other, leaf): (&Key, &Leaf)| {
                (leaf.bytes() + bytes <= MOST_LEFT).then_some(other)
            };
            let before = self.leaves.range(..key).next_back().and_then(fits);
            let after = || self.leaves.range(key..).nth(1).and_then(fits);
            let (into, from) = match before {
                Some(before) => (before, key),
                None => match after() {
                    Some(after) => (key, after),
                    None => continue,
                },
            };
            let gone = self.leaves.remove(&from).unwrap();
            let leaf = self.leaves.get_mut(&into).unwrap();
            self.memory -= gone.memory() + leaf.memory();
            leaf.append(&gone);
            self.memory += leaf.memory();
            for ptr in [leaf.saved.take(), gone.saved].into_iter().flatten() {
                self.obsolete.push(ptr.0);
            }
        }
    }

    pub fn save(
        &mut self,
        disk: &mut impl Device,
        space: &mut Space,
        generation: u64,
    ) -> Result<Pointer> {
        self.merge();
        for block in self.obsolete.drain(..) {
            space.retire(block, NODE_BLOCKS)?;
        }
        self.changed = 0;
        // The items of `node` end at `size`, and only zeros follow.
        let mut save = |node: &mut [u8], size: usize, level: u8| -> Result<Pointer> {
            node[0] = level;
            node[1..5].copy_from_slice(&(size as u32).to_le_bytes());
            let block = space.place()?;
            disk.write(block, node)?;
            Ok(Pointer(block, crc(node), generation))
        };
        let mut entries = Vec::new();
        for (&key, leaf) in &mut self.leaves {
            if leaf.saved.is_none() {
                let (node, size) = leaf.node();
                leaf.saved = Some(save(node, size, 0)?);
            }
            entries.push((key, leaf.saved.unwrap()));
        }
        let mut level = 0;
        while entries.len() > 1 {
            level += 1;
            let mut parents = Vec::new();
            for children in entries.chunks(FANOUT) {
                let mut node = vec![0; HEADER];
                for (key, ptr) in children {
                    key.encode(&mut node);
                    ptr.encode(&mut node);
                }
                let size = node.len();
                node.resize(NODE, 0);
                let ptr = save(&mut node, size, level)?;
                self.obsolete.push(ptr.0);
                parents.push((children[0].0, ptr));
            }
            entries = parents;
        }
        entries.first().map(|e| e.1).ok_or(Error::Corrupt)
    }

    /// Reads all nodes, [`READ`] of them at once where a level has so many.
    /// Stops with [`Error::Memory`] when the leaves take more than `most`.
    pub fn load(
        &mut self,
        disk: &mut impl Device,
        space: &Space,
        root: Pointer,
        most: usize,
    ) -> Result<()> {
        let mut todo = vec![(root, Key::default(), None, None)];
        let mut seen = alloc::collections::BTreeSet::new();
        let mut bytes = vec![0; READ * NODE];
        while !todo.is_empty() {
            let nodes = todo.split_off(todo.len().saturating_sub(READ));
            for (ptr, ..) in &nodes {
                space.validate_node(ptr.0)?;
                // Nodes start at multiples of their size.
                if !seen.insert(ptr.0) {
                    return Err(Error::Corrupt);
                }
            }
            let places = nodes.iter().map(|(ptr, ..)| ptr.0);
            let mut places: Vec<_> = places.zip(bytes.chunks_mut(NODE)).collect();
            disk.read_each(&mut places)?;
            for ((ptr, low, high, expected), (_, node)) in nodes.into_iter().zip(&places) {
                match parse(node, ptr, low, high, expected, disk.blocks())? {
                    Node::Leaf(leaf) => {
                        self.memory += leaf.memory();
                        if self.memory > most {
                            return Err(Error::Memory);
                        }
                        if self.leaves.insert(low, leaf).is_some() {
                            return Err(Error::Corrupt);
                        }
                    }
                    Node::Branch(level, children) => {
                        self.obsolete.push(ptr.0);
                        let mut upper = high;
                        for (key, child) in children.into_iter().rev() {
                            todo.push((child, key, upper, Some(level - 1)));
                            upper = Some(key);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

pub(super) enum Node {
    Leaf(Leaf),
    Branch(u8, Vec<(Key, Pointer)>),
}

pub(super) fn parse(
    node: &[u8],
    ptr: Pointer,
    low: Key,
    high: Option<Key>,
    expected: Option<u8>,
    blocks: u32,
) -> Result<Node> {
    let mut input = node;
    let level = take(&mut input, 1)?[0];
    let len = u32le(&mut input)? as usize;
    if node.len() != NODE
        || crc(node) != ptr.1
        || level >= MAX_DEPTH
        || expected.is_some_and(|n| n != level)
    {
        return Err(Error::Corrupt);
    }
    let mut items = node.get(HEADER..len).ok_or(Error::Corrupt)?;
    // The first leaf of several may be empty.
    let empty = level == 0 && low == Key::default() && high.is_some();
    if (items.is_empty() && !empty) || node[len..].iter().any(|&b| b != 0) {
        return Err(Error::Corrupt);
    }
    let mut starts = Vec::new();
    let mut children = Vec::new();
    let mut last = None;
    while !items.is_empty() {
        let start = len - items.len();
        let k = Key::decode(&mut items)?;
        if k < low || high.is_some_and(|h| k >= h) || last.is_some_and(|l| k <= l) {
            return Err(Error::Corrupt);
        }
        if level == 0 {
            let size = u32le(&mut items)? as usize;
            if size > MAX_VALUE {
                return Err(Error::Corrupt);
            }
            take(&mut items, size)?;
            starts.push(start as u16);
        } else {
            if last.is_none() && k != low {
                return Err(Error::Corrupt);
            }
            let child = Pointer::decode(&mut items)?;
            child.validate(blocks, ptr.2)?;
            children.push((k, child));
        }
        last = Some(k);
    }
    Ok(if level == 0 {
        Node::Leaf(Leaf::read(node, starts, len, ptr))
    } else {
        Node::Branch(level, children)
    })
}
