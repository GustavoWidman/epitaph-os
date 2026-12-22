//! B+ tree. The in-memory index maps lower bounds to resident leaves.
//! Checkpoints reuse clean leaves and pack the separator levels bottom up.

use super::*;

pub(super) const NODE_BLOCKS: u32 = 4;
pub(super) const MAX_DEPTH: u8 = 8;
pub(super) const NODE: usize = NODE_BLOCKS as usize * BLOCK;
const KEY: usize = 8 + 1 + 8;
pub(super) const ITEM_HEADER: usize = KEY + 4;
// The first split after the midpoint must leave both halves within a node.
pub(super) const MAX_VALUE: usize = BLOCK;
const HEADER: usize = 5; // level, length
const POINTER: usize = 16; // block, checksum, generation
const FANOUT: usize = (NODE - HEADER) / (KEY + POINTER);
/// How many nodes a mount reads at once, 1 MiB.
const READ: usize = 64;
/// The bytes of items that a leaf takes at least between two splits.
///
/// A leaf splits at the first item that starts in its second half. With the
/// largest item, of `LARGEST` bytes, just added to a full leaf, the left part
/// has less than `(NODE - HEADER + LARGEST) / 2 + LARGEST` bytes, and the
/// right part has less than that. This is what is left up to a full leaf. So
/// items with `n` bytes in all that go to one leaf, and to those that come of
/// it, split `1 + n / SPLIT` times at most, the first time for what was there
/// before. One item alone never makes more than one leaf.
pub(super) const SPLIT: usize = (NODE - HEADER - LARGEST) / 2 - LARGEST;
const LARGEST: usize = ITEM_HEADER + MAX_VALUE;

/// The memory that a leaf with `items` items of `bytes` bytes takes, by an
/// allocator that rounds sizes up to the next quarter of a power of two. The
/// rest is what the maps have for each item and leaf at the fill they
/// usually have.
fn memory(items: usize, bytes: usize) -> usize {
    items * ITEM_MEMORY + bytes / 4 * 5 + 1024
}
/// See [`memory`].
pub(super) const ITEM_MEMORY: usize = 152;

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
pub(super) struct Leaf {
    items: BTreeMap<Key, Vec<u8>>,
    bytes: usize,
    saved: Option<Pointer>,
}

impl Leaf {
    fn memory(&self) -> usize {
        memory(self.items.len(), self.bytes)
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
        let is_short = |leaf: &&Leaf| HEADER + leaf.bytes + bytes > NODE;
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

    pub fn range(&self, low: Key, high: Key) -> impl Iterator<Item = (&Key, &Vec<u8>)> {
        let first = self.lower(low);
        self.leaves
            .range(first..=high)
            .flat_map(move |(_, leaf)| leaf.items.range(low..=high))
    }

    fn lower(&self, key: Key) -> Key {
        self.leaves
            .range(..=key)
            .next_back()
            .map_or(Key::default(), |(&k, _)| k)
    }

    pub fn floor(&self, key: Key) -> Option<(Key, &[u8])> {
        self.leaves.range(..=key).rev().find_map(|(_, leaf)| {
            leaf.items
                .range(..=key)
                .next_back()
                .map(|(&k, v)| (k, v.as_slice()))
        })
    }

    pub fn get(&self, key: Key) -> Option<&[u8]> {
        self.leaves
            .range(..=key)
            .next_back()?
            .1
            .items
            .get(&key)
            .map(Vec::as_slice)
    }

    // A checksum update changes neither the key nor the length of the item.
    pub fn edit(&mut self, key: Key) -> Result<&mut [u8]> {
        let (_, leaf) = self
            .leaves
            .range_mut(..=key)
            .next_back()
            .ok_or(Error::Corrupt)?;
        let value = leaf.items.get_mut(&key).ok_or(Error::Corrupt)?;
        if let Some(ptr) = leaf.saved.take() {
            self.obsolete.push(ptr.0);
            self.changed += 1;
        }
        #[cfg(test)]
        self.replaced.push(key);
        Ok(value)
    }

    pub fn set(&mut self, key: Key, value: Option<Vec<u8>>) -> Result<()> {
        if value.as_ref().is_some_and(|v| v.len() > MAX_VALUE) {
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
        if let Some(old) = leaf.items.remove(&key) {
            #[cfg(test)]
            self.replaced.push(key);
            leaf.bytes -= ITEM_HEADER + old.len();
        }
        if let Some(v) = value {
            leaf.bytes += ITEM_HEADER + v.len();
            leaf.items.insert(key, v);
        }
        self.memory += leaf.memory();
        if leaf.items.is_empty() && low != Key::default() {
            self.memory -= leaf.memory();
            self.leaves.remove(&low);
            self.changed -= 1;
        } else if leaf.bytes + HEADER > NODE {
            let mut left = 0;
            let (&split, _) = leaf
                .items
                .iter()
                .find(|(_, v)| {
                    if left >= leaf.bytes / 2 {
                        return true;
                    }
                    left += ITEM_HEADER + v.len();
                    false
                })
                .ok_or(Error::Corrupt)?;
            let right = Leaf {
                items: leaf.items.split_off(&split),
                bytes: leaf.bytes - left,
                saved: None,
            };
            self.memory -= memory(leaf.items.len() + right.items.len(), leaf.bytes);
            leaf.bytes = left;
            self.memory += leaf.memory() + right.memory();
            self.leaves.insert(split, right);
            self.changed += 1;
        }
        Ok(())
    }

    pub(super) fn has_empty_first(&self) -> bool {
        self.leaves
            .first_key_value()
            .is_some_and(|(_, leaf)| leaf.bytes == 0)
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

    /// Joins leaves that lost most of their items with a neighbour. It is
    /// written anyway, so one node takes the place of two.
    fn merge(&mut self) {
        #[cfg(test)]
        if self.keep_first {
            return;
        }
        self.fill_first();
        let few = |leaf: &Leaf| leaf.saved.is_none() && leaf.bytes < NODE / 4;
        let sparse: Vec<Key> = self
            .leaves
            .iter()
            .filter(|(_, leaf)| few(leaf))
            .map(|(&key, _)| key)
            .collect();
        for key in sparse {
            // One before may have taken it, or it took others.
            let Some(bytes) = self.leaves.get(&key).filter(|l| few(l)).map(|l| l.bytes) else {
                continue;
            };
            let fits = |(&other, leaf): (&Key, &Leaf)| {
                (leaf.bytes + bytes <= NODE * 3 / 4).then_some(other)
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
            let mut gone = self.leaves.remove(&from).unwrap();
            let leaf = self.leaves.get_mut(&into).unwrap();
            self.memory -= gone.memory() + leaf.memory();
            leaf.items.append(&mut gone.items);
            leaf.bytes += gone.bytes;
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
        let mut save = |mut node: Vec<u8>, level: u8| -> Result<Pointer> {
            let size = node.len();
            node[0] = level;
            node[1..5].copy_from_slice(&(size as u32).to_le_bytes());
            node.resize(NODE, 0);
            let block = space.place()?;
            disk.write(block, &node)?;
            Ok(Pointer(block, crc(&node), generation))
        };
        let mut entries = Vec::new();
        for (&key, leaf) in &mut self.leaves {
            if leaf.saved.is_none() {
                let mut node = vec![0; HEADER];
                for (&k, v) in &leaf.items {
                    k.encode(&mut node);
                    node.extend((v.len() as u32).to_le_bytes());
                    node.extend(v);
                }
                leaf.saved = Some(save(node, 0)?);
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
                let ptr = save(node, level)?;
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
    let mut leaf = Leaf {
        saved: Some(ptr),
        bytes: items.len(),
        ..Leaf::default()
    };
    let mut children = Vec::new();
    let mut last = None;
    while !items.is_empty() {
        let k = Key::decode(&mut items)?;
        if k < low || high.is_some_and(|h| k >= h) || last.is_some_and(|l| k <= l) {
            return Err(Error::Corrupt);
        }
        if level == 0 {
            let size = u32le(&mut items)? as usize;
            if size > MAX_VALUE {
                return Err(Error::Corrupt);
            }
            leaf.items.insert(k, take(&mut items, size)?.to_vec());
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
        Node::Leaf(leaf)
    } else {
        Node::Branch(level, children)
    })
}
