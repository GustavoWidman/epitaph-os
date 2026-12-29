//! Changes too large for one transaction.
//!
//! A change that needs the bitmaps of more block groups than the log has room
//! for goes in steps, each whole on the disk by itself, with a commit in
//! between: the caller asks for it again for as long as
//! [`Filesystem::is_unfinished`] says so. As on Linux, a file that is freed
//! or cut is on the orphan list until the last step, so that a mount after a
//! crash goes on with it.
//!
//! The steps of a cut take the blocks off the end of the file's map, in its
//! last leaf, so that a map with more blocks than the log goes too.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::ops::Range;

use super::extent::{check_root, index_child, leaf_entry, parse_leaf, Extent, ROOT_MAX};
use super::inode::empty_extent_root;
use crate::data::{EXTENT_LEN, LOGICAL_LIMIT};
use crate::inode::Inode;
use crate::{le16, le32, set16, set32, BlockSource, Error, Filesystem};

/// What a change writes beside bitmaps, descriptors and the file's map: the
/// inode, its neighbours on the orphan list and the superblock.
const OTHER_BLOCKS: usize = 8;

/// The blocks a transaction may get from one step.
pub(super) struct Step {
    /// Nothing is done yet: a step gets on however full the transaction is.
    is_first: bool,
}

impl Step {
    pub(super) fn new() -> Self {
        Self { is_first: true }
    }

    /// Whether this is asked for the first time.
    fn begins(&mut self) -> bool {
        core::mem::replace(&mut self.is_first, false)
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Whether the last change of file `ino` made only a part of what it was
    /// asked for, for want of room in the transaction, and is to be made
    /// again, with the same arguments, once that has committed.
    pub fn is_unfinished(&self, ino: u32) -> bool {
        let state = self.state.as_ref();
        state.is_some_and(|state| state.unfinished.contains(&ino))
    }

    /// The most blocks a change may bring the transaction to, half of the
    /// journal. The rest is for the changes that others make before it
    /// commits, and for its descriptors.
    fn most_blocks(&self) -> usize {
        2 * self.transaction_limit()
    }

    /// Whether the transaction has room for a change that writes `tree` blocks
    /// of a map and frees or takes the blocks of `runs`, each a first block and
    /// a length.
    pub(super) fn has_place(
        &self,
        tree: usize,
        runs: impl Iterator<Item = (u64, u64)> + Clone,
    ) -> bool {
        let taken = self.pending_blocks() + OTHER_BLOCKS + tree;
        let Some(left) = self.most_blocks().checked_sub(taken) else {
            return false;
        };
        let groups =
            |(start, len): (u64, u64)| self.group_of(start)..=self.group_of(start + len - 1);
        // A bitmap and a descriptor each, if no two are of the same group.
        let most = runs
            .clone()
            .map(|run| 2 * groups(run).count())
            .try_fold(0usize, |sum, blocks| {
                sum.checked_add(blocks).filter(|&sum| sum <= left)
            });
        if most.is_some() {
            return true;
        }
        let mut bitmaps = BTreeSet::new();
        let mut descriptors = BTreeSet::new();
        for group in runs.flat_map(groups) {
            if bitmaps.insert(group) {
                descriptors.insert(self.sb.desc_location(group).map_or(0, |(block, _)| block));
            }
            if bitmaps.len() + descriptors.len() > left {
                return false;
            }
        }
        true
    }

    /// The blocks that the tree of a file with `extents` extents has.
    pub(super) fn tree_blocks(&self, extents: usize) -> usize {
        let mut count = extents;
        let mut blocks = 0;
        while count > ROOT_MAX {
            count = count.div_ceil(self.node_max());
            blocks += count;
        }
        blocks
    }

    /// Unmaps the blocks of `inode` from logical block `start` on and frees
    /// them, or in more than one transaction as many as fit into this one:
    /// then the inode is on the orphan list and among the `cuts`. Returns
    /// whether it is. The caller writes the inode. When it fails, either
    /// nothing has changed, or the inode is written as far as this got.
    pub(super) fn cut_tail(&mut self, inode: &mut Inode, start: u64) -> Result<bool, Error> {
        let ino = inode.ino;
        let state = self.state()?;
        let is_listed = state.orphans.previous.contains_key(&ino);
        if !is_listed || !state.cuts.contains(&ino) {
            let map = self.load_extents(inode)?;
            let (extents, nodes) = &map;
            let kept = extents.partition_point(|e| e.logical < start);
            let gone = extents[extents.partition_point(|e| e.end() <= start)..].iter();
            let runs = gone.map(|e| {
                let kept = start.saturating_sub(e.logical);
                (e.physical + kept, e.len - kept)
            });
            let runs = runs.chain(nodes.iter().map(|&node| (node, 1)));
            if self.has_place(self.tree_blocks(kept), runs) {
                self.cut_loaded(inode, map, start..LOGICAL_LIMIT, false)?;
                return Ok(false);
            }
            self.orphan(ino)?;
            inode.dtime = self.load(ino)?.dtime;
            self.state()?.cuts.insert(ino);
            self.trim_map(inode, start)?;
            // The next step takes it off the list again.
            return Ok(true);
        }
        self.trim_map(inode, start)
    }

    /// Ends the cut of `inode`, if it is one of the `cuts`: with links it
    /// leaves the orphan list. The caller writes the inode.
    pub(super) fn finish_cut(&mut self, inode: &mut Inode) -> Result<(), Error> {
        if self.state()?.cuts.contains(&inode.ino) {
            if inode.links != 0 {
                self.unorphan(inode)?;
                inode.dtime = 0;
            }
            self.state()?.cuts.remove(&inode.ino);
        }
        Ok(())
    }

    /// Frees the blocks of `inode` from its last one back to logical block
    /// `start`, until the transaction is full. Returns whether some are left.
    /// The map names none that is free, and the inode is written if this fails.
    fn trim_map(&mut self, inode: &mut Inode, start: u64) -> Result<bool, Error> {
        let mut root = inode.block;
        let mut step = Step::new();
        let left = if inode.has_extents() {
            let (_, depth) = check_root(&root)?;
            let left = self.trim_node(inode, &mut root, depth, start, &mut step);
            if le16(&root, 2) == 0 {
                root = empty_extent_root();
            }
            left
        } else {
            let pointers = u64::from(self.sb.block_size / 4);
            let firsts = [12, 12 + pointers, 12 + pointers + pointers * pointers];
            let mut left = Ok(false);
            for slot in (0..15usize).rev() {
                let (depth, first) = match slot.checked_sub(12) {
                    Some(above) => (above as u32 + 1, firsts[above]),
                    None => (0, slot as u64),
                };
                let pointer = &mut root[4 * slot..4 * slot + 4];
                left = self.trim_pointers(inode, pointer, (depth, first), start, &mut step);
                if left != Ok(false) {
                    break;
                }
            }
            left
        };
        inode.block = root;
        if left.is_err() {
            self.write_inode(inode)?;
        }
        left
    }

    /// Whether `step` may free more.
    fn goes_on(&self, step: &mut Step) -> bool {
        step.begins() || self.pending_blocks() <= self.transaction_limit()
    }

    /// Whether `step` may take more blocks. The map that names them comes on
    /// top.
    pub(super) fn takes_more(&self, step: &mut Step) -> bool {
        step.begins() || self.pending_blocks() <= self.most_blocks()
    }

    /// Whether the log has room for a transaction with `blocks` more, which
    /// are of the map of one file.
    pub(super) fn has_place_for_map(&self, blocks: usize) -> bool {
        let has_journal = self.running_sequence().is_some();
        !has_journal || self.pending_blocks() + blocks <= 7 * self.transaction_limit() / 2
    }

    /// Records whether the change of file `ino` just made is only a part of
    /// what was asked for.
    pub(super) fn end_step(&mut self, ino: u32, goes_on: bool) -> Result<(), Error> {
        let unfinished = &mut self.state()?.unfinished;
        match goes_on {
            true => unfinished.insert(ino),
            false => unfinished.remove(&ino),
        };
        Ok(())
    }

    /// The first of logical blocks `range` from which on all of them can be
    /// unmapped in this transaction, by a file whose map is `extents` and
    /// `nodes`.
    pub(super) fn first_with_place(
        &self,
        (extents, nodes): &(Vec<Extent>, Vec<u64>),
        range: &Range<u64>,
    ) -> u64 {
        let first = extents.partition_point(|e| e.end() <= range.start);
        let end = extents.partition_point(|e| e.logical < range.end);
        let part = |e: &Extent| {
            let (from, to) = (e.logical.max(range.start), e.end().min(range.end));
            (e.physical + (from - e.logical), to - from)
        };
        let Some(parts) = extents.get(first..end).map(|parts| parts.iter()) else {
            return range.start;
        };
        let tree = self.tree_blocks(extents.len() + 1);
        let runs = parts.clone().map(part);
        if self.has_place(tree, runs.chain(nodes.iter().map(|&node| (node, 1)))) {
            return range.start;
        }
        let taken = self.pending_blocks() + OTHER_BLOCKS + tree;
        let most = self.most_blocks().saturating_sub(taken) / 2;
        let mut groups = BTreeSet::new();
        let mut from = range.end;
        for extent in parts.rev() {
            let (start, len) = part(extent);
            let mut end = start + len;
            while end > start {
                groups.insert(self.group_of(end - 1));
                if groups.len() > most && from != range.end {
                    return from;
                }
                end = self.last_part(start, end);
                from = extent.logical + (end - extent.physical);
            }
        }
        range.start
    }

    /// The part of blocks `start..end` that is in the group of the last one.
    fn last_part(&self, start: u64, end: u64) -> u64 {
        start.max(self.group_first_block(self.group_of(end - 1)))
    }

    /// Frees blocks `start..end` of `inode`, none of them if it fails.
    fn take_from(&mut self, inode: &mut Inode, start: u64, end: u64) -> Result<(), Error> {
        self.free_blocks(start, end - start)?;
        let sectors = (end - start) * self.sectors_per_block();
        inode.blocks = inode.blocks.saturating_sub(sectors);
        Ok(())
    }

    /// A block of `inode`'s map, brought into the transaction, and with
    /// `goes` what freeing it changes too.
    fn map_block(&mut self, block: u64, goes: bool) -> Result<Vec<u8>, Error> {
        if goes {
            self.ready_to_free(block, 1)?;
        }
        self.block_mut(block).map(|bytes| bytes.to_vec())
    }

    /// [`Filesystem::trim_map`] of what `node` of the extent tree, `depth`
    /// levels above the leaves, maps.
    fn trim_node(
        &mut self,
        inode: &mut Inode,
        node: &mut [u8],
        depth: u16,
        start: u64,
        step: &mut Step,
    ) -> Result<bool, Error> {
        loop {
            let entries = usize::from(le16(node, 2));
            if entries == 0 {
                return Ok(false);
            }
            let last = EXTENT_LEN * entries..EXTENT_LEN * (entries + 1);
            let drop_last = |node: &mut [u8]| {
                node[last.clone()].fill(0);
                set16(node, 2, entries as u16 - 1);
            };
            if depth == 0 {
                let extent = parse_leaf(&node[last.clone()]);
                if extent.len == 0 {
                    return Err(Error::Corrupt("extent order"));
                }
                if extent.end() <= start {
                    return Ok(false);
                }
                if !self.goes_on(step) {
                    return Ok(true);
                }
                let end = extent.physical + extent.len;
                let kept = start.saturating_sub(extent.logical);
                let from = self.last_part(extent.physical + kept, end);
                self.take_from(inode, from, end)?;
                match from - extent.physical {
                    0 => drop_last(node),
                    len => node[last].copy_from_slice(&leaf_entry(&Extent { len, ..extent })),
                }
                continue;
            }
            let first = u64::from(le32(&node[last.clone()], 0));
            let child = index_child(&node[last.clone()]);
            if child <= u64::from(self.sb.first_data_block) || child >= self.sb.blocks_count {
                return Err(Error::Corrupt("extent index"));
            }
            self.check_node(inode, &self.read_block(child)?, depth - 1)?;
            let mut below = self.map_block(child, first >= start)?;
            let left = self.trim_node(inode, &mut below, depth - 1, start, step);
            if le16(&below, 2) != 0 {
                self.put_leaf(inode, Some(child), below)?;
                return left;
            }
            drop_last(node);
            self.take_from(inode, child, child + 1)?;
            if left? {
                return Ok(true);
            }
        }
    }

    /// [`Filesystem::trim_map`] of what the pointers in `node`, `depth` blocks
    /// of a block map above the data, map from logical block `first` on.
    fn trim_pointers(
        &mut self,
        inode: &mut Inode,
        node: &mut [u8],
        (depth, first): (u32, u64),
        start: u64,
        step: &mut Step,
    ) -> Result<bool, Error> {
        let span = u64::from(self.sb.block_size / 4).pow(depth);
        let mut slot = node.len() / 4;
        while slot > 0 {
            let logical = first + (slot as u64 - 1) * span;
            if logical + span <= start {
                break;
            }
            let pointer = u64::from(le32(node, 4 * (slot - 1)));
            if pointer == 0 {
                slot -= 1;
                continue;
            }
            if pointer <= u64::from(self.sb.first_data_block) || pointer >= self.sb.blocks_count {
                return Err(Error::Corrupt("block location"));
            }
            if depth == 0 {
                if !self.goes_on(step) {
                    return Ok(true);
                }
                // As many as follow each other on the disk, at once.
                let most = (logical - start.max(first) + 1).min(pointer);
                let lowest = self.last_part(pointer + 1 - most, pointer + 1);
                let mut from = pointer;
                while from > lowest && {
                    let before = slot - 2 - (pointer - from) as usize;
                    u64::from(le32(node, 4 * before)) == from - 1
                } {
                    from -= 1;
                }
                self.take_from(inode, from, pointer + 1)?;
                let count = (pointer + 1 - from) as usize;
                node[4 * (slot - count)..4 * slot].fill(0);
                slot -= count;
                continue;
            }
            let goes = logical >= start;
            let mut below = self.map_block(pointer, goes)?;
            let left = self.trim_pointers(inode, &mut below, (depth - 1, logical), start, step);
            if goes && left == Ok(false) {
                set32(node, 4 * (slot - 1), 0);
                self.take_from(inode, pointer, pointer + 1)?;
            } else {
                self.block_mut(pointer)?.copy_from_slice(&below);
            }
            if left? {
                return Ok(true);
            }
            slot -= 1;
        }
        Ok(false)
    }
}
