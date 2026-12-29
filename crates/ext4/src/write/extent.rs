//! Changing extent trees.
//!
//! A change works on the file's whole list of extents and writes the tree
//! back from it: leaves packed full from the left, index levels over them,
//! and the root in `i_block`, reusing the tree's blocks and allocating or
//! freeing the difference. Every index key then equals its child's first
//! key, as e2fsck wants. Appending to the last leaf, the common case of a
//! growing file, changes that leaf in place instead.
//!
//! A file mapped by direct and indirect blocks, which ext3 left, is a list
//! of extents too. The first change of its map writes it back as a tree and
//! reuses the indirect blocks; Linux reads either.

use alloc::vec::Vec;
use core::ops::Range;

use crate::crc::crc32c;
use crate::data::{EXTENT_LEN, EXTENT_MAGIC, FILE_BLOCKS_MAX, INIT_MAX_LEN, LOGICAL_LIMIT};
use crate::inode::{Inode, EXTENTS_FL};
use crate::{le16, le32, set16, set32, BlockSource, Error, Filesystem};

/// The longest unwritten extent; an initialized one may be one longer.
const UNWRITTEN_MAX_LEN: u64 = INIT_MAX_LEN as u64 - 1;
pub(super) const ROOT_MAX: usize = 4;
const MAX_DEPTH: u16 = 5;

/// One extent: logical blocks `logical..logical + len` at `physical`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Extent {
    pub logical: u64,
    pub len: u64,
    pub physical: u64,
    pub unwritten: bool,
}

impl Extent {
    pub(crate) fn end(&self) -> u64 {
        self.logical + self.len
    }

    fn max_len(&self) -> u64 {
        if self.unwritten {
            UNWRITTEN_MAX_LEN
        } else {
            INIT_MAX_LEN as u64
        }
    }

    /// Whether `next` continues this extent on disk and in the file.
    fn joins(&self, next: &Extent) -> bool {
        self.end() == next.logical
            && self.physical + self.len == next.physical
            && self.unwritten == next.unwritten
            && self.len + next.len <= self.max_len()
    }
}

/// Checks the header of the tree in `root`, an inode's `i_block`, and returns
/// how many entries it has and the levels below it.
pub(super) fn check_root(root: &[u8]) -> Result<(usize, u16), Error> {
    let (entries, max) = (le16(root, 2) as usize, le16(root, 4) as usize);
    let depth = le16(root, 6);
    if le16(root, 0) != EXTENT_MAGIC || max > ROOT_MAX || entries > max || depth > MAX_DEPTH {
        return Err(Error::Corrupt("extent header"));
    }
    Ok((entries, depth))
}

/// What a walk of an extent tree or a block map has found.
struct Walk {
    extents: Vec<Extent>,
    nodes: Vec<u64>,
    /// The logical block after the last one seen.
    end: u64,
    /// How many more blocks a sound file can name: no more than the
    /// filesystem has. Bounds what a damaged one takes in memory.
    left: u64,
}

impl Walk {
    fn new(blocks: u64) -> Self {
        Self {
            extents: Vec::new(),
            nodes: Vec::new(),
            end: 0,
            left: blocks,
        }
    }

    fn count(&mut self, blocks: u64) -> Result<(), Error> {
        let left = self.left.checked_sub(blocks);
        self.left = left.ok_or(Error::Corrupt("repeated block"))?;
        Ok(())
    }
}

/// Merges the neighbours of `extents` that continue each other.
pub(crate) fn coalesce(extents: &mut Vec<Extent>) {
    let mut out: Vec<Extent> = Vec::with_capacity(extents.len());
    for &extent in extents.iter() {
        match out.last_mut() {
            Some(last) if last.joins(&extent) => last.len += extent.len,
            Some(last)
                if last.end() == extent.logical
                    && last.physical + last.len == extent.physical
                    && last.unwritten == extent.unwritten
                    && last.len < last.max_len() =>
            {
                // Fill the first up to its limit, carry the rest.
                let moved = last.max_len() - last.len;
                last.len += moved;
                out.push(Extent {
                    logical: extent.logical + moved,
                    len: extent.len - moved,
                    physical: extent.physical + moved,
                    unwritten: extent.unwritten,
                });
            }
            _ => out.push(extent),
        }
    }
    *extents = out;
}

/// Splits `extent` into pieces no longer than an extent may be.
pub(crate) fn pieces(extent: Extent) -> impl Iterator<Item = Extent> {
    let max = extent.max_len();
    (0..extent.len.div_ceil(max)).map(move |i| {
        let at = i * max;
        Extent {
            logical: extent.logical + at,
            len: (extent.len - at).min(max),
            physical: extent.physical + at,
            unwritten: extent.unwritten,
        }
    })
}

/// `extents` with those of the logical blocks `ranges`, which are in order,
/// apart and not empty, that a block is mapped to made unwritten or written.
/// `None` if all of them are.
pub(crate) fn marked(
    extents: &[Extent],
    ranges: &[Range<u64>],
    unwritten: bool,
) -> Option<Vec<Extent>> {
    let mut out = Vec::with_capacity(extents.len() + 2 * ranges.len());
    let mut changed = false;
    let mut next = 0;
    for e in extents {
        // The blocks before `at` are in `out`.
        let mut at = e.logical;
        let part = |from: u64, to: u64, unwritten| Extent {
            logical: from,
            len: to - from,
            physical: e.physical + (from - e.logical),
            unwritten,
        };
        while next < ranges.len() && ranges[next].end <= at {
            next += 1;
        }
        let here = ranges[next..].iter().take_while(|r| r.start < e.end());
        for range in here.filter(|_| e.unwritten != unwritten) {
            let (from, to) = (range.start.max(at), range.end.min(e.end()));
            if at < from {
                out.push(part(at, from, e.unwritten));
            }
            // An unwritten extent may not be as long as a written one.
            out.extend(pieces(part(from, to, unwritten)));
            changed = true;
            at = to;
        }
        if at < e.end() {
            out.push(part(at, e.end(), e.unwritten));
        }
    }
    changed.then(|| {
        coalesce(&mut out);
        out
    })
}

pub(super) fn leaf_entry(extent: &Extent) -> [u8; EXTENT_LEN] {
    let mut entry = [0u8; EXTENT_LEN];
    set32(&mut entry, 0, extent.logical as u32);
    let len = if extent.unwritten {
        extent.len as u16 + INIT_MAX_LEN as u16
    } else {
        extent.len as u16
    };
    set16(&mut entry, 4, len);
    set16(&mut entry, 6, (extent.physical >> 32) as u16);
    set32(&mut entry, 8, extent.physical as u32);
    entry
}

fn index_entry(logical: u64, child: u64) -> [u8; EXTENT_LEN] {
    let mut entry = [0u8; EXTENT_LEN];
    set32(&mut entry, 0, logical as u32);
    set32(&mut entry, 4, child as u32);
    set16(&mut entry, 8, (child >> 32) as u16);
    entry
}

fn header(node: &mut [u8], entries: usize, max: usize, depth: u16) {
    set16(node, 0, EXTENT_MAGIC);
    set16(node, 2, entries as u16);
    set16(node, 4, max as u16);
    set16(node, 6, depth);
    set32(node, 8, 0);
}

pub(super) fn parse_leaf(e: &[u8]) -> Extent {
    let raw_len = le16(e, 4) as u64;
    let (len, unwritten) = if raw_len > INIT_MAX_LEN as u64 {
        (raw_len - INIT_MAX_LEN as u64, true)
    } else {
        (raw_len, false)
    };
    Extent {
        logical: le32(e, 0) as u64,
        len,
        physical: (le16(e, 6) as u64) << 32 | le32(e, 8) as u64,
        unwritten,
    }
}

pub(super) fn index_child(e: &[u8]) -> u64 {
    le32(e, 4) as u64 | (le16(e, 8) as u64) << 32
}

impl<S: BlockSource> Filesystem<S> {
    /// Entries a tree block holds.
    pub(super) fn node_max(&self) -> usize {
        (self.sb.block_size as usize - EXTENT_LEN) / EXTENT_LEN
    }

    /// Checks a tree block's header, its checksum and the order of its
    /// entries.
    pub(super) fn check_node(
        &self,
        inode: &Inode,
        bytes: &crate::Bytes<'_, S::Bytes>,
        depth: u16,
    ) -> Result<usize, Error> {
        let node: &[u8] = bytes;
        let entries = le16(node, 2) as usize;
        let max = le16(node, 4) as usize;
        if le16(node, 0) != EXTENT_MAGIC
            || le16(node, 6) != depth
            || max > self.node_max()
            || entries > max
            || entries == 0
        {
            return Err(Error::Corrupt("extent block header"));
        }
        self.check_extents(inode, bytes, entries)?;
        Ok(entries)
    }

    /// Every extent of `inode` in order, and every block of its tree, or of
    /// its block map. An error if `i_block` holds something else, such as
    /// inline data or the target of a symlink.
    pub(crate) fn load_extents(&self, inode: &Inode) -> Result<(Vec<Extent>, Vec<u64>), Error> {
        if !self.has_data_blocks(inode) {
            return Err(Error::Corrupt("inode without a block map"));
        }
        if !inode.has_extents() {
            return self.load_block_map(inode);
        }
        let root = &inode.block;
        let (entries, depth) = check_root(root)?;
        let mut walk = Walk::new(self.sb.blocks_count);
        let all = (0, LOGICAL_LIMIT);
        self.collect(inode, &root[..], entries, depth, all, &mut walk)?;
        Ok((walk.extents, walk.nodes))
    }

    /// Adds the extents below the `entries` entries of `node` to `walk`.
    /// They lie in logical blocks `low..high`, each after the last.
    fn collect(
        &self,
        inode: &Inode,
        node: &[u8],
        entries: usize,
        depth: u16,
        (low, high): (u64, u64),
        walk: &mut Walk,
    ) -> Result<(), Error> {
        let entry = |i: usize| &node[EXTENT_LEN * (i + 1)..EXTENT_LEN * (i + 2)];
        for i in 0..entries {
            if depth == 0 {
                let extent = parse_leaf(entry(i));
                if extent.len == 0 || extent.logical < walk.end.max(low) || extent.end() > high {
                    return Err(Error::Corrupt("extent order"));
                }
                if extent.physical <= self.sb.first_data_block as u64
                    || extent.physical + extent.len > self.sb.blocks_count
                {
                    return Err(Error::Corrupt("block location"));
                }
                walk.count(extent.len)?;
                walk.end = extent.end();
                walk.extents.push(extent);
                continue;
            }
            let first = le32(entry(i), 0) as u64;
            let next = match i + 1 < entries {
                true => le32(entry(i + 1), 0) as u64,
                false => high,
            };
            if first < low || first >= next || next > high {
                return Err(Error::Corrupt("extent index order"));
            }
            let child = index_child(entry(i));
            if child <= self.sb.first_data_block as u64 || child >= self.sb.blocks_count {
                return Err(Error::Corrupt("extent index"));
            }
            walk.count(1)?;
            walk.nodes.push(child);
            let block = self.read_block(child)?;
            let count = self.check_node(inode, &block, depth - 1)?;
            let copy = block.to_vec();
            drop(block);
            self.collect(inode, &copy, count, depth - 1, (first, next), walk)?;
        }
        Ok(())
    }

    /// The runs of blocks that the 12 direct and 3 indirect pointers of
    /// `inode` map, and its indirect blocks.
    fn load_block_map(&self, inode: &Inode) -> Result<(Vec<Extent>, Vec<u64>), Error> {
        let mut walk = Walk::new(self.sb.blocks_count);
        for i in 0..15 {
            let depth = (i as u32).saturating_sub(11);
            self.collect_map(le32(&inode.block, 4 * i), depth, &mut walk)?;
        }
        Ok((walk.extents, walk.nodes))
    }

    /// Adds to `walk` what `pointer`, `depth` indirect blocks above the
    /// data, maps.
    fn collect_map(&self, pointer: u32, depth: u32, walk: &mut Walk) -> Result<(), Error> {
        let pointers = self.sb.block_size / 4;
        if pointer == 0 {
            walk.end += u64::from(pointers).pow(depth);
            return Ok(());
        }
        let physical = u64::from(pointer);
        if physical <= self.sb.first_data_block as u64 || physical >= self.sb.blocks_count {
            return Err(Error::Corrupt("block location"));
        }
        walk.count(1)?;
        if depth > 0 {
            walk.nodes.push(physical);
            let node = self.read_block(physical)?.to_vec();
            return (0..pointers as usize)
                .try_for_each(|i| self.collect_map(le32(&node, 4 * i), depth - 1, walk));
        }
        let extent = Extent {
            logical: walk.end,
            len: 1,
            physical,
            unwritten: false,
        };
        match walk.extents.last_mut() {
            Some(last) if last.joins(&extent) => last.len += 1,
            _ => walk.extents.push(extent),
        }
        walk.end += 1;
        Ok(())
    }

    fn ready_to_free_each(&mut self, blocks: &[u64]) -> Result<(), Error> {
        blocks
            .iter()
            .try_for_each(|&block| self.ready_to_free(block, 1))
    }

    fn free_each(&mut self, blocks: &[u64]) -> Result<(), Error> {
        blocks
            .iter()
            .try_for_each(|&block| self.free_blocks(block, 1))
    }

    /// Writes `extents` as `inode`'s tree, reusing the blocks `old` of the
    /// tree or block map it replaces and allocating or freeing the
    /// difference. Updates `i_block` and `i_blocks`; the caller writes the
    /// inode. The tree stays as it was when there is no room for a larger
    /// one, or on any other failure.
    pub(crate) fn store_extents(
        &mut self,
        inode: &mut Inode,
        extents: &[Extent],
        mut old: Vec<u64>,
    ) -> Result<(), Error> {
        let per = self.node_max();
        // Count the tree's levels below the root.
        let mut levels: Vec<usize> = Vec::new();
        let mut count = extents.len();
        while count > ROOT_MAX {
            count = count.div_ceil(per);
            levels.push(count);
        }
        let needed: usize = levels.iter().sum();
        let depth = levels.len() as u16;
        if depth > MAX_DEPTH {
            return Err(Error::FileTooBig);
        }
        old.sort_unstable();
        // Those that the transaction has already take no more room in it.
        let changed = &self.state()?.txn.blocks;
        let is_new = |block: &&u64| !changed.contains_key(block);
        let new = needed - old.len().min(needed) + old.iter().take(needed).filter(is_new).count();
        if new > 0 && !self.has_place_for_map(new) {
            return Err(Error::NoSpace);
        }
        let goal = old
            .first()
            .copied()
            .or_else(|| extents.first().map(|e| e.physical + e.len))
            .unwrap_or(0);
        let mut blocks: Vec<u64> = Vec::with_capacity(needed);
        while blocks.len() < needed && !old.is_empty() {
            blocks.push(old.remove(0));
        }
        let reused = blocks.len();
        let new_blocks = needed - reused;
        let mut next_goal = blocks.last().map_or(goal, |b| b + 1);
        while blocks.len() < needed {
            match self.alloc_blocks(next_goal, 1) {
                Ok((block, _)) => {
                    blocks.push(block);
                    next_goal = block + 1;
                }
                Err(err) => {
                    self.free_each(&blocks[reused..])?;
                    return Err(err);
                }
            }
        }
        if let Err(err) = self.ready_to_free_each(&old) {
            self.free_each(&blocks[reused..])?;
            return Err(err);
        }
        let spb = self.sectors_per_block();
        let freed = old.len() as u64;
        for block in old {
            self.release_blocks(block, 1)?;
        }
        inode.blocks = inode.blocks + new_blocks as u64 * spb - freed * spb;

        // Entries of the level being written: first key and contents.
        let mut keys: Vec<u64> = extents.iter().map(|e| e.logical).collect();
        let mut entries: Vec<[u8; EXTENT_LEN]> = extents.iter().map(leaf_entry).collect();
        let mut next_block = 0;
        for (level, &nodes) in levels.iter().enumerate() {
            let mut upper_keys = Vec::with_capacity(nodes);
            let mut upper = Vec::with_capacity(nodes);
            for chunk in 0..nodes {
                let range = chunk * per..((chunk + 1) * per).min(entries.len());
                let block = blocks[next_block];
                next_block += 1;
                let seed = inode.csum_seed;
                let csum = self.sb.csum_seed.is_some();
                let node = self.block_new(block)?;
                header(node, range.len(), per, level as u16);
                for (i, entry) in entries[range.clone()].iter().enumerate() {
                    node[EXTENT_LEN * (i + 1)..EXTENT_LEN * (i + 2)].copy_from_slice(entry);
                }
                if csum {
                    let tail = EXTENT_LEN * (per + 1);
                    let sum = crc32c(seed, &node[..tail]);
                    set32(node, tail, sum);
                }
                upper_keys.push(keys[range.start]);
                upper.push(index_entry(keys[range.start], block));
            }
            keys = upper_keys;
            entries = upper;
        }
        let mut root = [0u8; crate::inode::BLOCK_LEN];
        header(&mut root, entries.len(), ROOT_MAX, depth);
        for (i, entry) in entries.iter().enumerate() {
            root[EXTENT_LEN * (i + 1)..EXTENT_LEN * (i + 2)].copy_from_slice(entry);
        }
        inode.flags |= EXTENTS_FL;
        inode.block = root;
        Ok(())
    }

    /// Appends `extent`, which starts past every extent of `inode`, by
    /// merging it into the last extent or adding it to the last leaf, when
    /// that changes one block or the root only. `false` when it does not
    /// fit that way.
    fn append_extent(&mut self, inode: &mut Inode, extent: Extent) -> Result<bool, Error> {
        if !inode.has_extents() {
            return Ok(false);
        }
        let (_, depth) = check_root(&inode.block)?;
        let mut path_block = None;
        let mut node = inode.block.to_vec();
        for level in (0..depth).rev() {
            let entries = le16(&node, 2) as usize;
            if entries == 0 {
                return Ok(false);
            }
            let child = index_child(&node[EXTENT_LEN * entries..EXTENT_LEN * (entries + 1)]);
            if child <= self.sb.first_data_block as u64 || child >= self.sb.blocks_count {
                return Err(Error::Corrupt("extent index"));
            }
            let block = self.read_block(child)?;
            self.check_node(inode, &block, level)?;
            node = block.to_vec();
            path_block = Some(child);
        }
        let entries = le16(&node, 2) as usize;
        let max = le16(&node, 4) as usize;
        let at = EXTENT_LEN * entries;
        if entries > 0 {
            let last = parse_leaf(&node[at..at + EXTENT_LEN]);
            if extent.logical < last.end() {
                return Ok(false);
            }
            if last.joins(&extent) {
                let merged = Extent {
                    len: last.len + extent.len,
                    ..last
                };
                node[at..at + EXTENT_LEN].copy_from_slice(&leaf_entry(&merged));
                return self.put_leaf(inode, path_block, node).map(|()| true);
            }
        }
        if entries == max {
            return Ok(false);
        }
        node[at + EXTENT_LEN..at + 2 * EXTENT_LEN].copy_from_slice(&leaf_entry(&extent));
        set16(&mut node, 2, entries as u16 + 1);
        self.put_leaf(inode, path_block, node).map(|()| true)
    }

    pub(super) fn put_leaf(
        &mut self,
        inode: &mut Inode,
        block: Option<u64>,
        mut node: Vec<u8>,
    ) -> Result<(), Error> {
        match block {
            None => inode
                .block
                .copy_from_slice(&node[..crate::inode::BLOCK_LEN]),
            Some(block) => {
                if self.sb.csum_seed.is_some() {
                    let tail = EXTENT_LEN * (self.node_max() + 1);
                    let sum = crc32c(inode.csum_seed, &node[..tail]);
                    set32(&mut node, tail, sum);
                }
                self.block_mut(block)?.copy_from_slice(&node);
            }
        }
        Ok(())
    }

    /// Maps the hole `extent` covers in `inode`, merging with neighbours.
    /// The caller counts the data blocks in `i_blocks`. Changes nothing when
    /// the tree needs a block and there is none.
    pub(crate) fn insert_extent(&mut self, inode: &mut Inode, extent: Extent) -> Result<(), Error> {
        self.insert_extents(inode, &[extent])
    }

    /// [`Filesystem::insert_extent`] for the holes that `new`, which are in
    /// the order of the file, cover.
    pub(crate) fn insert_extents(
        &mut self,
        inode: &mut Inode,
        new: &[Extent],
    ) -> Result<(), Error> {
        if new.is_empty() {
            return Ok(());
        }
        if let &[extent] = new {
            if extent.len <= extent.max_len() && self.append_extent(inode, extent)? {
                return Ok(());
            }
        }
        let (mut extents, nodes) = self.load_extents(inode)?;
        extents.extend(new.iter().copied().flat_map(pieces));
        extents.sort_by_key(|extent| extent.logical);
        if extents
            .windows(2)
            .any(|pair| pair[0].end() > pair[1].logical)
        {
            return Err(Error::Corrupt("extent overlap"));
        }
        coalesce(&mut extents);
        self.store_extents(inode, &extents, nodes)
    }

    /// Unmaps logical blocks `start..end` of `inode` and frees the blocks
    /// they mapped. Updates `i_blocks`. Changes nothing when it fails.
    pub(crate) fn remove_extents(
        &mut self,
        inode: &mut Inode,
        start: u64,
        end: u64,
    ) -> Result<(), Error> {
        self.cut_extents(inode, start, end, false)
    }

    /// [`Filesystem::remove_extents`] that also moves what follows `end`
    /// back to `start` if it is to `close` the gap.
    pub(crate) fn cut_extents(
        &mut self,
        inode: &mut Inode,
        start: u64,
        end: u64,
        close: bool,
    ) -> Result<(), Error> {
        let map = self.load_extents(inode)?;
        self.cut_loaded(inode, map, start..end, close)
    }

    /// [`Filesystem::cut_extents`] of an inode whose map, as
    /// [`Filesystem::load_extents`] gives it, is at hand.
    pub(super) fn cut_loaded(
        &mut self,
        inode: &mut Inode,
        (extents, nodes): (Vec<Extent>, Vec<u64>),
        Range { start, end }: Range<u64>,
        close: bool,
    ) -> Result<(), Error> {
        // A block map may have indirect blocks that map nothing.
        let bare = extents.is_empty() && !nodes.is_empty();
        let changes = |e: &Extent| e.end() > start && (close || e.logical < end);
        if !bare && !extents.iter().any(changes) {
            return Ok(());
        }
        let mut kept = Vec::with_capacity(extents.len() + 1);
        let mut freed = Vec::new();
        for e in extents {
            if e.end() <= start || e.logical >= end {
                kept.push(e);
                continue;
            }
            if e.logical < start {
                kept.push(Extent {
                    len: start - e.logical,
                    ..e
                });
            }
            let cut_from = start.max(e.logical);
            let cut_to = end.min(e.end());
            freed.push((e.physical + (cut_from - e.logical), cut_to - cut_from));
            if e.end() > end {
                kept.push(Extent {
                    logical: end,
                    len: e.end() - end,
                    physical: e.physical + (end - e.logical),
                    unwritten: e.unwritten,
                });
            }
        }
        if close {
            for e in kept.iter_mut().filter(|e| e.logical >= end) {
                e.logical -= end - start;
            }
            coalesce(&mut kept);
        }
        for &(physical, len) in &freed {
            self.ready_to_free(physical, len)?;
        }
        let spb = self.sectors_per_block();
        if kept.is_empty() {
            // An empty tree goes back to an empty root.
            self.ready_to_free_each(&nodes)?;
            for &node in &nodes {
                self.release_blocks(node, 1)?;
            }
            inode.blocks = inode.blocks.saturating_sub(nodes.len() as u64 * spb);
            inode.flags |= EXTENTS_FL;
            inode.block = super::inode::empty_extent_root();
        } else {
            self.store_extents(inode, &kept, nodes)?;
        }
        for (physical, len) in freed {
            self.release_blocks(physical, len)?;
            inode.blocks = inode.blocks.saturating_sub(len * spb);
        }
        Ok(())
    }

    /// Moves what `inode` maps from logical block `at` on up by `len`
    /// blocks, which leaves a hole. Changes nothing when it fails.
    pub(crate) fn insert_hole(
        &mut self,
        inode: &mut Inode,
        at: u64,
        len: u64,
    ) -> Result<(), Error> {
        let (extents, nodes) = self.load_extents(inode)?;
        let Some(last) = extents.last().filter(|last| last.end() > at) else {
            return Ok(());
        };
        if last.end() + len > FILE_BLOCKS_MAX {
            return Err(Error::Invalid);
        }
        let mut moved = Vec::with_capacity(extents.len() + 1);
        for e in extents {
            let before = at.saturating_sub(e.logical).min(e.len);
            if before > 0 {
                moved.push(Extent { len: before, ..e });
            }
            if before < e.len {
                moved.push(Extent {
                    logical: e.logical + before + len,
                    len: e.len - before,
                    physical: e.physical + before,
                    unwritten: e.unwritten,
                });
            }
        }
        self.store_extents(inode, &moved, nodes)
    }

    /// Marks the logical blocks `ranges` of `inode`, which are in order and
    /// apart, written where unwritten extents map them.
    pub(crate) fn mark_written(
        &mut self,
        inode: &mut Inode,
        ranges: &[Range<u64>],
    ) -> Result<(), Error> {
        let (extents, nodes) = self.load_extents(inode)?;
        match marked(&extents, ranges, false) {
            Some(marked) => self.store_extents(inode, &marked, nodes),
            None => Ok(()),
        }
    }

    /// Makes the blocks of `whole` unwritten in the map of `inode`, which
    /// [`Filesystem::load_extents`] gave, and adds `new`, which cover holes.
    /// The caller counts the data blocks in `i_blocks`. Changes nothing when
    /// it fails.
    pub(crate) fn zero_extents(
        &mut self,
        inode: &mut Inode,
        (extents, nodes): (Vec<Extent>, Vec<u64>),
        whole: Range<u64>,
        new: &[Extent],
    ) -> Result<(), Error> {
        let ranges = (!whole.is_empty()).then_some(whole);
        let zeroed = marked(&extents, ranges.as_slice(), true);
        if zeroed.is_none() && new.is_empty() {
            return Ok(());
        }
        let mut extents = zeroed.unwrap_or(extents);
        extents.extend(new.iter().copied().flat_map(pieces));
        extents.sort_by_key(|extent| extent.logical);
        coalesce(&mut extents);
        self.store_extents(inode, &extents, nodes)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::slice::from_ref;

    use super::*;

    /// The longest written extent is one block too long for an unwritten one.
    #[test]
    fn a_long_extent_becomes_two_unwritten_ones() {
        let written = Extent {
            logical: 10,
            len: INIT_MAX_LEN as u64,
            physical: 500,
            unwritten: false,
        };
        let first = Extent {
            len: UNWRITTEN_MAX_LEN,
            unwritten: true,
            ..written
        };
        let last = Extent {
            logical: written.end() - 1,
            len: 1,
            physical: written.physical + UNWRITTEN_MAX_LEN,
            unwritten: true,
        };
        let all = 0..written.end() + 5;
        let zeroed = marked(&[written], from_ref(&all), true);
        assert_eq!(zeroed, Some(vec![first, last]));
        assert_eq!(marked(&[first, last], from_ref(&all), true), None);
    }

    #[test]
    fn marks_the_middle_of_an_extent() {
        let whole = Extent {
            logical: 0,
            len: 10,
            physical: 100,
            unwritten: false,
        };
        let part = |logical, len, unwritten| Extent {
            logical,
            len,
            physical: 100 + logical,
            unwritten,
        };
        let middle = 3..7;
        let parts = vec![part(0, 3, false), part(3, 4, true), part(7, 3, false)];
        assert_eq!(
            marked(&[whole], from_ref(&middle), true),
            Some(parts.clone())
        );
        assert_eq!(marked(&parts, from_ref(&middle), false), Some(vec![whole]));
    }
}
