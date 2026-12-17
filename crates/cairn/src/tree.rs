//! B+ tree. The in-memory index maps lower bounds to resident leaves.
//! Checkpoints reuse clean leaves and pack the separator levels bottom up.

use super::*;

pub(super) const NODE_BLOCKS: u32 = 4;
pub(super) const MAX_DEPTH: u8 = 8;
const NODE: usize = NODE_BLOCKS as usize * BLOCK;
const KEY: usize = 8 + 1 + 8;
const ITEM_HEADER: usize = KEY + 4;
// The first split after the midpoint must leave both halves within a node.
pub(super) const MAX_VALUE: usize = BLOCK;
const HEADER: usize = 5; // level, length
const POINTER: usize = 16; // block, checksum, generation
const FANOUT: usize = (NODE - HEADER) / (KEY + POINTER);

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
pub(super) struct Pointer(u32, u32, u64);

impl Pointer {
    pub fn encode(self, out: &mut Vec<u8>) {
        out.extend(self.0.to_le_bytes());
        out.extend(self.1.to_le_bytes());
        out.extend(self.2.to_le_bytes());
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self> {
        Ok(Self(u32le(input)?, u32le(input)?, u64le(input)?))
    }
}

#[derive(Default)]
struct Leaf {
    items: BTreeMap<Key, Vec<u8>>,
    bytes: usize,
    saved: Option<Pointer>,
}

#[derive(Default)]
pub(super) struct Tree {
    leaves: BTreeMap<Key, Leaf>,
    obsolete: Vec<u32>,
    #[cfg(test)]
    pub replaced: Vec<Key>,
}

impl Tree {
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
        let leaf = self.leaves.entry(low).or_default();
        if let Some(ptr) = leaf.saved.take() {
            self.obsolete.push(ptr.0);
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
        if leaf.items.is_empty() && low != Key::default() {
            self.leaves.remove(&low);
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
            leaf.bytes = left;
            self.leaves.insert(split, right);
        }
        Ok(())
    }

    pub fn save(
        &mut self,
        disk: &mut impl Device,
        space: &mut Space,
        generation: u64,
    ) -> Result<Pointer> {
        for block in self.obsolete.drain(..) {
            space.retire(block, NODE_BLOCKS)?;
        }
        let mut save = |mut node: Vec<u8>, level: u8| -> Result<Pointer> {
            let size = node.len();
            node[0] = level;
            node[1..5].copy_from_slice(&(size as u32).to_le_bytes());
            node.resize(NODE, 0);
            let block = space.allocate(NODE_BLOCKS)?;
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

    pub fn load(
        &mut self,
        disk: &mut impl Device,
        root: Pointer,
        low: Key,
        limit: u8,
    ) -> Result<()> {
        let mut node = vec![0; NODE];
        disk.read(root.0, &mut node)?;
        let level = node[0];
        if crc(&node) != root.1 || level >= limit {
            return Err(Error::Corrupt);
        }
        let mut input = &node[1..];
        let len = u32le(&mut input)? as usize;
        let mut items = node.get(HEADER..len).ok_or(Error::Corrupt)?;
        if level == 0 {
            let mut leaf = Leaf {
                saved: Some(root),
                bytes: items.len(),
                ..Leaf::default()
            };
            while !items.is_empty() {
                let k = Key::decode(&mut items)?;
                let size = u32le(&mut items)? as usize;
                if size > MAX_VALUE || k < low || leaf.items.contains_key(&k) {
                    return Err(Error::Corrupt);
                }
                leaf.items.insert(k, take(&mut items, size)?.to_vec());
            }
            if self.leaves.insert(low, leaf).is_some() {
                return Err(Error::Corrupt);
            }
        } else {
            if items.is_empty() {
                return Err(Error::Corrupt);
            }
            self.obsolete.push(root.0);
            while !items.is_empty() {
                let k = Key::decode(&mut items)?;
                self.load(disk, Pointer::decode(&mut items)?, k, level)?;
            }
        }
        Ok(())
    }
}
