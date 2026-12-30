//! B+ tree. The index in memory has the lower bound of every leaf and where it
//! is. The leaves come when somebody needs them, and those that the disk has
//! too can go again: whoever asks for an item of one that is not there gets
//! [`Error::Absent`]. Checkpoints reuse clean leaves and pack the separator
//! levels bottom up.

use super::*;
use core::{
    ops::Bound::{Excluded, Included, Unbounded},
    sync::atomic::{AtomicBool, Ordering},
};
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
/// How many nodes are read at once at most, 1 MiB.
pub(super) const READ: usize = 64;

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

#[derive(Clone, Copy, PartialEq, Eq)]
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

/// A leaf that somebody needs and that is only on the disk. It can be read
/// and checked while others change the volume.
#[derive(Clone)]
pub struct Wanted {
    low: Key,
    /// The first key of the leaf behind it.
    high: Key,
    ptr: Pointer,
}

impl Wanted {
    /// The bytes that a leaf has on the disk.
    pub const BYTES: usize = NODE;

    /// The first of the blocks that have it.
    pub fn block(&self) -> u32 {
        self.ptr.0
    }

    /// The leaf that `node` is, or [`Error::Corrupt`] if it is another or none.
    pub fn check(&self, node: &[u8]) -> Result<Fetched> {
        // Only a branch has blocks to look at.
        match parse(node, self.ptr, self.low, Some(self.high), Some(0), 0)? {
            Node::Leaf(leaf) => Ok(Fetched {
                wanted: self.clone(),
                leaf,
            }),
            Node::Branch(..) => Err(Error::Corrupt),
        }
    }

    /// Whether this is the leaf behind `other`.
    pub fn is_behind(&self, other: &Self) -> bool {
        self.low == other.high
    }
}

/// A [`Wanted`] leaf that was read and is good.
pub struct Fetched {
    wanted: Wanted,
    leaf: Leaf,
}

/// About how much memory a leaf takes that is in the index and nowhere else.
const SLOT: usize = 96;

/// What the index has of a leaf.
#[derive(Default)]
struct Slot {
    /// Where the disk has it, unless it changed since.
    saved: Option<Pointer>,
    /// The leaf, unless it is only on the disk.
    leaf: Option<Box<Leaf>>,
    /// Whether somebody looked into it since [`Tree::drop_clean`] came by.
    used: AtomicBool,
}

impl Slot {
    fn new(leaf: Leaf) -> Self {
        Self {
            saved: None,
            leaf: Some(Box::new(leaf)),
            used: AtomicBool::new(true),
        }
    }

    /// The leaf for who looks into it. Readers on several CPUs do not write
    /// to the same line for it more than once.
    fn look(&self) -> Option<&Leaf> {
        let leaf = self.leaf.as_deref()?;
        if !self.used.load(Ordering::Relaxed) {
            self.used.store(true, Ordering::Relaxed);
        }
        Some(leaf)
    }

    /// What its leaf takes, if that is in memory.
    fn memory(&self) -> usize {
        self.leaf.as_ref().map_or(0, |leaf| leaf.memory())
    }

    /// What [`Tree::drop_clean`] can have of that.
    fn clean(&self) -> usize {
        self.saved.map_or(0, |_| self.memory())
    }

    fn is_empty(&self) -> bool {
        self.leaf.as_ref().is_some_and(|leaf| leaf.is_empty())
    }

    /// Whether the next checkpoint writes it. One without items goes then,
    /// but for the first.
    fn is_changed(&self, key: Key) -> bool {
        self.saved.is_none() && (key == Key::default() || !self.is_empty())
    }

    /// Whether it changed and has less than half of what fits.
    fn is_sparse(&self) -> bool {
        let leaf = self.leaf.as_ref();
        self.saved.is_none() && leaf.is_some_and(|leaf| leaf.bytes() < NODE / 2)
    }
}

/// The error of who needs the leaves with the keys of `low..=high`.
fn absent(low: Key, high: Key) -> Error {
    Error::Absent(Box::new(Absent {
        low: (low.0, low.1, low.2),
        high: (high.0, high.1, high.2),
    }))
}

#[derive(Default)]
pub(super) struct Tree {
    /// All leaves, by the first key that each may have.
    slots: BTreeMap<Key, Slot>,
    /// About how much memory the leaves take that are there.
    memory: usize,
    /// How much of it those take that the disk has too.
    clean: usize,
    /// Where [`drop_clean`](Self::drop_clean) goes on.
    hand: Key,
    obsolete: Vec<u32>,
    /// Leaves that the next checkpoint writes.
    changed: usize,
    #[cfg(test)]
    pub replaced: Vec<Key>,
    /// Leaves that [`drop_clean`](Self::drop_clean) looked at.
    #[cfg(test)]
    pub visited: usize,
    /// Checkpoints join no leaves, not even a first one without items.
    #[cfg(test)]
    pub keep_first: bool,
}

impl Tree {
    /// The leaves that have or would have the keys of `range`.
    fn under(&self, (low, high): (Key, Key)) -> impl DoubleEndedIterator<Item = (Key, &Slot)> {
        let slots = self.slots.range(self.lower(low)..=high);
        slots.map(|(&key, slot)| (key, slot))
    }

    /// The same from the last to the first, which finds one leaf alone with a
    /// single search.
    fn under_back(&self, (low, high): (Key, Key)) -> impl Iterator<Item = &Slot> {
        let mut is_over = false;
        let slots = self.slots.range(..=high).rev();
        slots
            .take_while(move |(&key, _)| !core::mem::replace(&mut is_over, key <= low))
            .map(|(_, slot)| slot)
    }

    pub fn leaves_of(&self, range: (Key, Key)) -> usize {
        self.under_back(range).count()
    }

    /// Where the last `count` leaves of `range` begin, if there are more.
    /// Those that are known to have no items do not count. Needs none of them
    /// in memory.
    pub fn last_of(&self, range: (Key, Key), count: usize) -> Option<Key> {
        let mut leaves = self.under(range).rev().filter(|(_, slot)| !slot.is_empty());
        let (key, _) = leaves.nth(count - 1)?;
        leaves.next().map(|_| key)
    }

    /// Where the first `count` leaves of `range` end, if there are more. Like
    /// [`last_of`](Self::last_of) otherwise.
    pub fn first_of(&self, range: (Key, Key), count: usize) -> Option<Key> {
        let mut leaves = self.under(range).filter(|(_, slot)| !slot.is_empty());
        leaves.nth(count).map(|(key, _)| key)
    }

    /// Fails with [`Error::Absent`] unless all leaves of `low..=high` are in
    /// memory.
    pub fn need(&self, low: Key, high: Key) -> Result<()> {
        let last = self.slots.range(..=high).next_back();
        if last.is_some_and(|(&key, slot)| key <= low && slot.leaf.is_some()) {
            return Ok(());
        }
        match self
            .under((low, high))
            .find(|(_, slot)| slot.leaf.is_none())
        {
            Some((key, _)) => Err(absent(key, high)),
            None => Ok(()),
        }
    }

    /// Up to [`READ`] leaves that are not in memory, of those that `absent`
    /// asks for. If they are fewer than `ahead`, those behind them make up
    /// for it, until one is in memory.
    pub fn wanted(&self, absent: &Absent, ahead: usize) -> Vec<Wanted> {
        let key = |place: cairn_device::Place| Key(place.0, place.1, place.2);
        let high = key(absent.high);
        let mut wanted = Vec::new();
        for (&low, slot) in self.slots.range(self.lower(key(absent.low))..) {
            let is_asked_for = low <= high;
            let is_enough = !is_asked_for && (wanted.len() >= ahead || slot.leaf.is_some());
            if is_enough || wanted.len() == READ {
                break;
            }
            wanted.extend(self.want(low));
        }
        wanted
    }

    /// The leaf at `low`, if it is only on the disk.
    fn want(&self, low: Key) -> Option<Wanted> {
        let mut slots = self.slots.range(low..);
        let (_, slot) = slots.next().filter(|(&key, _)| key == low)?;
        let last = Key(u64::MAX, u8::MAX, u64::MAX);
        Some(Wanted {
            low,
            high: slots.next().map_or(last, |(&high, _)| high),
            ptr: slot.saved.filter(|_| slot.leaf.is_none())?,
        })
    }

    /// Whether the leaf is still not in memory and where it was then.
    pub fn wants(&self, wanted: &Wanted) -> bool {
        let slot = self.slots.get(&wanted.low);
        slot.is_some_and(|slot| slot.leaf.is_none() && slot.saved == Some(wanted.ptr))
    }

    /// How many leaves come at most when items with `bytes` in all go to
    /// `range`, whose leaves are in memory. One with room for all of them
    /// does not split. See [`SPLIT`].
    pub fn splits(&self, range: (Key, Key), bytes: usize) -> usize {
        if bytes == 0 {
            return 0;
        }
        let is_short = |slot: &&Slot| {
            let leaf = slot.leaf.as_ref();
            leaf.is_none_or(|leaf| HEADER + leaf.bytes() + bytes > NODE)
        };
        match self.under_back(range).filter(is_short).count() {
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
        let leaves = self.slots.len();
        (self.changed + touched).min(leaves) + added + Self::above(leaves + added)
    }

    /// How many places have to be free for a checkpoint after a change that
    /// adds up to `added` leaves, and for another one after `spare` leaves
    /// changed or came. The first gives back those of the nodes it replaces,
    /// so a leaf that the change only touches does not count.
    pub fn lasting(&self, added: usize, spare: usize) -> usize {
        let leaves = self.slots.len() + added;
        let first = self.changed + added + Self::above(leaves);
        let second = spare.min(leaves + 1) + Self::above(leaves + 1);
        (first + second).saturating_sub(self.obsolete.len())
    }

    /// About how much memory the leaves take that are there.
    pub fn memory(&self) -> usize {
        self.memory
    }

    /// How much of it leaves take that the disk has too.
    pub fn clean(&self) -> usize {
        self.clean
    }

    /// About how much memory `leaves` take in the index, whether they are
    /// there or not.
    pub const fn index_of(leaves: usize) -> usize {
        leaves.saturating_mul(SLOT)
    }

    /// The same for all leaves.
    pub fn index(&self) -> usize {
        Self::index_of(self.slots.len())
    }

    /// Lets go of leaves that the disk has too until they gave back `want`
    /// bytes, and returns how many they did. A hand goes over the leaves in
    /// the order of their keys, and one that was used since it last came by
    /// stays, unless there are not enough others. Allocates nothing, and ends
    /// with the last leaf that can go, however long the index is.
    pub fn drop_clean(&mut self, want: usize) -> usize {
        let before = self.memory;
        let from = self.hand;
        // The first turn may only find used ones.
        for _ in 0..2 {
            for part in [(Included(from), Unbounded), (Unbounded, Excluded(from))] {
                for (&key, slot) in self.slots.range_mut(part) {
                    if before - self.memory >= want || self.clean == 0 {
                        self.hand = key;
                        return before - self.memory;
                    }
                    #[cfg(test)]
                    {
                        self.visited += 1;
                    }
                    let bytes = slot.clean();
                    if bytes != 0 && !core::mem::take(slot.used.get_mut()) {
                        self.memory -= bytes;
                        self.clean -= bytes;
                        slot.leaf = None;
                    }
                }
            }
        }
        before - self.memory
    }

    pub fn is_changed(&self) -> bool {
        self.changed != 0
    }

    /// The items with keys of `low..=high`. An error stands for the items of
    /// a leaf that is not in memory.
    pub fn range(&self, low: Key, high: Key) -> impl Iterator<Item = Result<(Key, &[u8])>> {
        self.under((low, high)).flat_map(move |(key, slot)| {
            let leaf = slot.look();
            let missing = leaf.is_none().then(|| Err(absent(key, high)));
            let items = leaf.map(|leaf| leaf.within(low, high));
            items.into_iter().flatten().map(Ok).chain(missing)
        })
    }

    fn lower(&self, key: Key) -> Key {
        self.slots
            .range(..=key)
            .next_back()
            .map_or(Key::default(), |(&k, _)| k)
    }

    /// The last item whose key is `key` or before it.
    pub fn floor(&self, key: Key) -> Result<Option<(Key, &[u8])>> {
        for (&low, slot) in self.slots.range(..=key).rev() {
            let leaf = slot.look().ok_or_else(|| absent(low, key))?;
            let (Ok(end) | Err(end)) = leaf.find(key).map(|slot| slot + 1);
            if let Some(slot) = end.checked_sub(1) {
                return Ok(Some(leaf.item(slot)));
            }
        }
        Ok(None)
    }

    pub fn get(&self, key: Key) -> Result<Option<&[u8]>> {
        let Some((&low, slot)) = self.slots.range(..=key).next_back() else {
            return Ok(None);
        };
        let leaf = slot.look().ok_or_else(|| absent(low, key))?;
        Ok(leaf.find(key).ok().map(|slot| leaf.item(slot).1))
    }

    /// The value to change of the last item whose key is `key` or before it.
    /// It keeps its length.
    pub fn edit(&mut self, key: Key) -> Result<(Key, &mut [u8])> {
        for (&low, slot) in self.slots.range_mut(..=key).rev() {
            let leaf = slot.leaf.as_deref_mut().ok_or_else(|| absent(low, key))?;
            let (Ok(end) | Err(end)) = leaf.find(key).map(|slot| slot + 1);
            let Some(index) = end.checked_sub(1) else {
                continue;
            };
            *slot.used.get_mut() = true;
            if let Some(ptr) = slot.saved.take() {
                self.obsolete.push(ptr.0);
                self.changed += 1;
                self.clean -= leaf.memory();
            }
            let key = leaf.key(index);
            #[cfg(test)]
            self.replaced.push(key);
            return Ok((key, leaf.value_mut(index)));
        }
        Err(Error::Corrupt)
    }

    /// Gives `key` a value, or takes its item away. Its leaf is in memory.
    pub fn set(&mut self, key: Key, value: Option<&[u8]>) -> Result<()> {
        if value.is_some_and(|v| v.len() > MAX_VALUE) {
            return Err(Error::Corrupt);
        }
        let low = self.lower(key);
        let slot = self.slots.entry(low).or_insert_with(|| {
            let slot = Slot::new(Leaf::default());
            self.changed += 1;
            self.memory += slot.memory();
            slot
        });
        let old = (slot.memory(), usize::from(slot.is_changed(low)));
        let leaf = slot.leaf.as_deref_mut().ok_or_else(|| absent(low, key))?;
        *slot.used.get_mut() = true;
        if let Some(ptr) = slot.saved.take() {
            self.obsolete.push(ptr.0);
            self.clean -= old.0;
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
        self.memory = self.memory + slot.memory() - old.0;
        self.changed = self.changed + usize::from(slot.is_changed(low)) - old.1;
        let is_gone = slot.is_empty() && low != Key::default();
        if let Some(right) = right {
            let low = right.key(0);
            let right = Slot::new(right);
            self.memory += right.memory();
            self.changed += 1;
            self.slots.insert(low, right);
        }
        // The leaf before takes over its keys. If that one is not in memory,
        // the change under way may still have items for these.
        let is_known = |(_, slot): (&Key, &Slot)| slot.leaf.is_some();
        if is_gone && self.before(low).is_some_and(is_known) {
            self.forget(low);
        }
        Ok(())
    }

    /// Fails with [`Error::Absent`] unless [`set`](Self::set) and
    /// [`edit`](Self::edit) find the leaves for all of `changes`.
    pub fn need_for<B>(&self, changes: &Changes<B>) -> Result<()> {
        for Change { key, .. } in &changes.0 {
            match key.1 {
                FREE => {}
                // It changes the extent that has the block.
                PAGE => drop(self.floor(Key(key.0, EXTENT, key.2))?),
                NEW | LOGGED => self.need(Key(key.0, EXTENT, key.2), Key(key.0, EXTENT, key.2))?,
                _ => self.need(*key, *key)?,
            }
        }
        Ok(())
    }

    /// Takes a leaf out of the index whose items are gone or elsewhere.
    fn forget(&mut self, key: Key) -> Option<Slot> {
        let gone = self.slots.remove(&key)?;
        self.memory -= gone.memory();
        self.clean -= gone.clean();
        self.obsolete.extend(gone.saved.map(|ptr| ptr.0));
        Some(gone)
    }

    pub(super) fn has_empty_first(&self) -> bool {
        let first = self.slots.first_key_value();
        first.is_some_and(|(_, slot)| slot.is_empty())
    }

    /// The first blocks of nodes that the next checkpoint gives up.
    pub fn obsolete(&self) -> &[u32] {
        &self.obsolete
    }

    /// How many bytes [`save`](Self::save) takes at most, with what comes
    /// before it to join leaves: a node, a list of the lowest branches, and what
    /// there is to know of each leaf that changed.
    pub fn memory_to_save(&self) -> usize {
        const EACH: usize = 4 * size_of::<Wanted>();
        let branches = Self::above(self.slots.len());
        NODE + branches * 2 * size_of::<(Key, Pointer)>() + self.changed * EACH
    }

    /// Takes the leaves without items out of the index. A first one gives its
    /// place to the next, as keys below all others need one.
    pub fn tidy(&mut self) {
        #[cfg(test)]
        if self.keep_first {
            return;
        }
        let first = Key::default();
        let mut last = first;
        loop {
            let mut behind = self.slots.range((Excluded(last), Unbounded));
            let Some((&key, _)) = behind.find(|(_, slot)| slot.is_empty()) else {
                break;
            };
            self.forget(key);
            last = key;
        }
        if self.slots.len() < 2 || !self.has_empty_first() {
            return;
        }
        self.changed -= usize::from(self.slots[&first].is_changed(first));
        self.forget(first);
        // Its node can stay, which does not say where its range starts.
        if let Some((_, next)) = self.slots.pop_first() {
            self.slots.insert(first, next);
        }
    }

    /// Whether the leaf at `other` has room for `bytes` more, as far as is
    /// known: `None` if it is not in memory.
    fn fits(&self, other: Option<(&Key, &Slot)>, bytes: usize) -> Option<Option<Key>> {
        let Some((&key, slot)) = other else {
            return Some(None);
        };
        let leaf = slot.leaf.as_ref()?;
        Some((leaf.bytes() + bytes <= MOST_LEFT).then_some(key))
    }

    fn before(&self, key: Key) -> Option<(&Key, &Slot)> {
        self.slots.range(..key).next_back()
    }

    fn after(&self, key: Key) -> Option<(&Key, &Slot)> {
        self.slots.range(key..).nth(1)
    }

    fn sparse(&self) -> impl Iterator<Item = (Key, usize)> + '_ {
        let sparse = self.slots.iter().filter(|(_, slot)| slot.is_sparse());
        sparse.filter_map(|(&key, slot)| Some((key, slot.leaf.as_ref()?.bytes())))
    }

    /// The leaves not in memory that [`merge`](Self::merge) wants to join
    /// others with. With them there may be more.
    pub fn neighbours(&self) -> Vec<Wanted> {
        let mut wanted = Vec::new();
        for (key, bytes) in self.sparse() {
            let mut sides = [self.before(key), self.after(key)].into_iter();
            // As long as one says that it has no room.
            let absent = sides.find_map(|side| match self.fits(side, bytes) {
                Some(None) => None,
                Some(Some(_)) => Some(None),
                None => Some(side.map(|(&key, _)| key)),
            });
            wanted.extend(absent.flatten());
        }
        wanted.dedup();
        wanted
            .into_iter()
            .filter_map(|key| self.want(key))
            .collect()
    }

    /// Joins leaves that changed and are less than half full with a
    /// neighbour, if both together are no larger than what a split leaves,
    /// [`MOST_LEFT`]. They are written anyway, so one node takes the place
    /// of two. Two that a split left and that lost half of their bytes since
    /// make one. Two that were filled to the end before they lost half do
    /// not, as they still have about a whole node together. One that is not
    /// in memory stays as it is.
    fn merge(&mut self) {
        #[cfg(test)]
        if self.keep_first {
            return;
        }
        let sparse: Vec<Key> = self.sparse().map(|(key, _)| key).collect();
        for key in sparse {
            // One before may have taken it, or it took others.
            let Some(slot) = self.slots.get(&key).filter(|slot| slot.is_sparse()) else {
                continue;
            };
            let bytes = slot.leaf.as_ref().map_or(0, |leaf| leaf.bytes());
            let before = self.fits(self.before(key), bytes).flatten();
            let after = || self.fits(self.after(key), bytes).flatten();
            let (into, from) = match before {
                Some(before) => (before, key),
                None => match after() {
                    Some(after) => (key, after),
                    None => continue,
                },
            };
            let gone = self.forget(from).and_then(|slot| slot.leaf);
            let slot = self.slots.get_mut(&into);
            let (Some(gone), Some(slot)) = (gone, slot) else {
                continue;
            };
            self.memory -= slot.memory();
            self.clean -= slot.clean();
            if let Some(leaf) = &mut slot.leaf {
                leaf.append(&gone);
            }
            self.memory += slot.memory();
            self.obsolete.extend(slot.saved.take().map(|ptr| ptr.0));
        }
    }

    pub fn save(
        &mut self,
        disk: &mut impl Device,
        space: &mut Space,
        generation: u64,
    ) -> Result<Pointer> {
        self.tidy();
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
        for slot in self.slots.values_mut() {
            if slot.saved.is_some() {
                continue;
            }
            let leaf = slot.leaf.as_mut().ok_or(Error::Corrupt)?;
            let (node, size) = leaf.node();
            slot.saved = Some(save(node, size, 0)?);
            self.clean += slot.memory();
        }
        // One node serves for all branches, and no list has all leaves, so
        // that this takes little memory for a large tree.
        let mut node = Vec::with_capacity(NODE);
        let mut branch = |children: &mut dyn Iterator<Item = (Key, Pointer)>, level: u8| {
            node.clear();
            node.resize(HEADER, 0);
            let mut first = None;
            for (key, ptr) in children.take(FANOUT) {
                first.get_or_insert(key);
                key.encode(&mut node);
                ptr.encode(&mut node);
            }
            let Some(first) = first else {
                return Ok(None);
            };
            let size = node.len();
            node.resize(NODE, 0);
            let ptr = save(&mut node, size, level)?;
            self.obsolete.push(ptr.0);
            Ok(Some((first, ptr)))
        };
        let mut leaves = (self.slots.iter()).filter_map(|(&key, slot)| Some((key, slot.saved?)));
        if self.slots.len() < 2 {
            return leaves.next().map(|leaf| leaf.1).ok_or(Error::Corrupt);
        }
        let mut level = 1;
        let mut nodes = Vec::with_capacity(self.slots.len().div_ceil(FANOUT));
        while let Some(node) = branch(&mut leaves, level)? {
            nodes.push(node);
        }
        while nodes.len() > 1 {
            level += 1;
            let mut children = core::mem::take(&mut nodes).into_iter();
            while let Some(node) = branch(&mut children, level)? {
                nodes.push(node);
            }
        }
        nodes.first().map(|node| node.1).ok_or(Error::Corrupt)
    }

    /// Reads the nodes above the leaves and learns from them where the leaves
    /// are. A root that is a leaf comes too. Stops with [`Error::Memory`] when
    /// the index would take more than `most`.
    pub fn load(
        &mut self,
        disk: &mut impl Device,
        space: &Space,
        root: Pointer,
        most: usize,
    ) -> Result<()> {
        let mut seen = alloc::collections::BTreeSet::new();
        read_above(disk, space, root, |found| {
            let ptr = match found {
                Above::Branch(ptr) | Above::Leaf(_, ptr, _) => ptr,
            };
            if !seen.insert(ptr.0) {
                return Err(Error::Corrupt);
            }
            let Above::Leaf(key, _, leaf) = found else {
                self.obsolete.push(ptr.0);
                return Ok(());
            };
            let slot = Slot {
                saved: Some(ptr),
                leaf: leaf.map(Box::new),
                used: AtomicBool::new(true),
            };
            self.memory += slot.memory();
            self.clean += slot.clean();
            match self.slots.insert(key, slot) {
                Some(_) => Err(Error::Corrupt),
                None if Self::index_of(self.slots.len()) > most => Err(Error::Memory),
                None => Ok(()),
            }
        })
    }

    /// Fails unless the disk has good nodes from `root` down to the leaves, and
    /// every leaf where this tree has it, without a change since. The leaves
    /// themselves are not read.
    pub fn check_saved(&self, disk: &mut impl Device, space: &Space, root: Pointer) -> Result<()> {
        let mut left = self.slots.len();
        read_above(disk, space, root, |found| {
            if let Above::Leaf(key, ptr, _) = found {
                let own = self.slots.get(&key).and_then(|slot| slot.saved);
                if own != Some(ptr) {
                    return Err(Error::Corrupt);
                }
                left -= 1;
            }
            Ok(())
        })?;
        match left {
            0 => Ok(()),
            _ => Err(Error::Corrupt),
        }
    }

    /// Reads the leaves that are `wanted`, or the first of them if there is no
    /// memory for all, and says of each how that went.
    pub fn read(&mut self, disk: &mut impl Device, mut wanted: &[Wanted]) -> Vec<Result<()>> {
        let mut bytes = match room(wanted.len(), NODE) {
            Ok(bytes) => bytes,
            Err(err) => return vec![Err(err)],
        };
        wanted = &wanted[..bytes.len() / NODE];
        let nodes = bytes.chunks_mut(NODE);
        let mut places: Vec<_> = wanted.iter().map(Wanted::block).zip(nodes).collect();
        // One that fails is no reason to go without the others.
        let are_all_read = disk.read_each(&mut places).is_ok();
        let results = wanted.iter().zip(places).map(|(wanted, (block, node))| {
            if !are_all_read {
                disk.read(block, node)?;
            }
            self.put(wanted.check(node)?);
            Ok(())
        });
        results.collect()
    }

    /// Has a leaf in memory, if it is still wanted. After a checkpoint its
    /// blocks may have something else.
    pub fn put(&mut self, fetched: Fetched) {
        let Fetched { wanted, leaf } = fetched;
        if !self.wants(&wanted) {
            return;
        }
        if let Some(slot) = self.slots.get_mut(&wanted.low) {
            slot.leaf = Some(Box::new(leaf));
            // It is there for somebody who has yet to look.
            *slot.used.get_mut() = true;
            self.memory += slot.memory();
            self.clean += slot.clean();
        }
    }

    /// Where the disk has the leaf of `key`.
    #[cfg(test)]
    pub fn place_of(&self, key: Key) -> u32 {
        let slot = self.under((key, key)).next();
        slot.and_then(|(_, slot)| slot.saved).map_or(0, |ptr| ptr.0)
    }

    /// Lets a random leaf go that the disk has too, or all of them.
    #[cfg(test)]
    pub fn drop_some(&mut self, random: u64) {
        let is_clean = |slot: &&mut Slot| slot.clean() != 0;
        let count = self.slots.values_mut().filter(is_clean).count() as u64;
        let Some(chosen) = (random >> 8).checked_rem(count) else {
            return;
        };
        let clean = self.slots.values_mut().filter(is_clean).enumerate();
        for (index, slot) in clean {
            if random.is_multiple_of(16) || index as u64 == chosen {
                self.memory -= slot.memory();
                self.clean -= slot.clean();
                slot.leaf = None;
            }
        }
    }

    /// Whether what is counted along is what the leaves have.
    #[cfg(test)]
    pub fn counts(&self) -> bool {
        let memory = self.slots.values().map(Slot::memory).sum::<usize>();
        let clean = self.slots.values().map(Slot::clean).sum::<usize>();
        (self.memory, self.clean) == (memory, clean)
    }
}

/// What [`read_above`] comes to.
enum Above {
    Branch(Pointer),
    /// A leaf with the first key of its range. It is in memory only if it is the
    /// root.
    Leaf(Key, Pointer, Option<Leaf>),
}

/// Reads the nodes above the leaves from `root` on, [`READ`] of them at once
/// where a level has so many and there is memory for that, and gives each of
/// them and every leaf to `each`.
fn read_above(
    disk: &mut impl Device,
    space: &Space,
    root: Pointer,
    mut each: impl FnMut(Above) -> Result<()>,
) -> Result<()> {
    let mut todo = vec![(root, Key::default(), None, None)];
    // Nodes start at multiples of their size.
    space.validate_node(root.0)?;
    let mut bytes = Vec::new();
    while !todo.is_empty() {
        let wanted = todo.len().min(READ);
        if bytes.len() < wanted * NODE {
            match room(wanted, NODE) {
                Ok(more) if more.len() > bytes.len() => bytes = more,
                Err(err) if bytes.is_empty() => return Err(err),
                _ => {}
            }
        }
        let nodes = todo.split_off(todo.len() - wanted.min(bytes.len() / NODE));
        let places = nodes.iter().map(|(ptr, ..)| ptr.0);
        let mut places: Vec<_> = places.zip(bytes.chunks_mut(NODE)).collect();
        disk.read_each(&mut places)?;
        for ((ptr, low, high, expected), (_, node)) in nodes.into_iter().zip(&places) {
            match parse(node, ptr, low, high, expected, space.end())? {
                Node::Leaf(leaf) => each(Above::Leaf(low, ptr, Some(leaf)))?,
                Node::Branch(level, children) => {
                    each(Above::Branch(ptr))?;
                    let mut upper = high;
                    for (key, child) in children.into_iter().rev() {
                        space.validate_node(child.0)?;
                        match level {
                            1 => each(Above::Leaf(key, child, None))?,
                            _ => todo.push((child, key, upper, Some(level - 1))),
                        }
                        upper = Some(key);
                    }
                }
            }
        }
    }
    Ok(())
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
        Node::Leaf(Leaf::read(node, starts, len))
    } else {
        Node::Branch(level, children)
    })
}
