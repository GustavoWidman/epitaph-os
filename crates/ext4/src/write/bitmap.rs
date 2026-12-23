//! Block and inode allocation: the bitmaps, the group descriptors' counts
//! and flags, and the filesystem's free totals.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Range;
use core::sync::atomic::Ordering;

use super::group::Held;
use crate::crc::crc32c;
use crate::superblock::{desc_checksum, Group, BG_BLOCK_UNINIT, BG_INODE_UNINIT, DESC_CHECKSUM_AT};
use crate::{le16, set16, BlockSource, Error, Filesystem, Lock};

/// The bit `index` of `bitmap`.
fn bit(bitmap: &[u8], index: usize) -> bool {
    bitmap[index / 8] & (1 << (index % 8)) != 0
}

fn set_bit(bitmap: &mut [u8], index: usize, value: bool) {
    if value {
        bitmap[index / 8] |= 1 << (index % 8);
    } else {
        bitmap[index / 8] &= !(1 << (index % 8));
    }
}

/// Calls `f` with each byte of `bitmap` that holds bits of `range`, and a
/// mask of those it holds.
fn each_byte(range: Range<usize>, mut f: impl FnMut(usize, u8)) {
    let mut at = range.start;
    while at < range.end {
        let end = range.end.min(at / 8 * 8 + 8);
        let mask = (0xFFu8 << (at % 8)) & (0xFF >> (7 - (end - 1) % 8));
        f(at / 8, mask);
        at = end;
    }
}

pub(super) fn set_bits(bitmap: &mut [u8], range: Range<usize>, value: bool) {
    each_byte(range, |byte, mask| match value {
        true => bitmap[byte] |= mask,
        false => bitmap[byte] &= !mask,
    });
}

fn all_set(bitmap: &[u8], range: Range<usize>) -> bool {
    let mut all = true;
    each_byte(range, |byte, mask| all &= bitmap[byte] & mask == mask);
    all
}

/// Sets every bit from `from` to the end of `bitmap`, the padding past a
/// group's last block or inode.
fn set_padding(bitmap: &mut [u8], from: usize) {
    let end = bitmap.len() * 8;
    set_bits(bitmap, from..end, true);
}

/// Runs of freed blocks, start to length, merged where they touch, and how
/// many blocks they hold.
#[derive(Default)]
pub(crate) struct Runs {
    runs: BTreeMap<u64, u64>,
    blocks: u64,
}

impl Runs {
    pub(super) fn insert(&mut self, start: u64, len: u64) {
        self.blocks += len;
        let mut new_start = start;
        let mut new_end = start + len;
        if let Some((&before, &before_len)) = self.runs.range(..start).next_back() {
            if before + before_len == start {
                new_start = before;
                self.runs.remove(&before);
            }
        }
        if let Some(after_len) = self.runs.remove(&new_end) {
            new_end += after_len;
        }
        self.runs.insert(new_start, new_end - new_start);
    }

    /// Where the run `block` is in ends, if it is in one.
    fn until(&self, block: u64) -> Option<u64> {
        let (&start, &len) = self.runs.range(..=block).next_back()?;
        (block < start + len).then_some(start + len)
    }

    /// The first block of the first run at or after `block`, if any.
    fn next(&self, block: u64) -> Option<u64> {
        self.runs.range(block..).next().map(|(&start, _)| start)
    }

    /// The parts of the runs that lie in `blocks`.
    pub(super) fn within(&self, blocks: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let before = self.runs.range(..blocks.start).next_back();
        let runs = before.into_iter().chain(self.runs.range(blocks.clone()));
        runs.map(move |(&start, &len)| start.max(blocks.start)..blocks.end.min(start + len))
            .filter(|run| !run.is_empty())
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.runs.iter().map(|(&start, &len)| (start, len))
    }
}

/// Allocations that fail on demand, for tests.
#[cfg(feature = "craft")]
impl<S: BlockSource> Filesystem<S> {
    /// Lets `after` more allocations of blocks or an inode through, then
    /// fails one with `NoSpace`. `None` calls that off. Returns whether the
    /// failure asked for before is yet to come.
    pub fn fail_allocation(&mut self, after: Option<u32>) -> bool {
        let state = self.state.as_ref().expect("a mounted filesystem");
        let left = &state.allocations_left;
        left.with(|left| core::mem::replace(left, after)).is_some()
    }

    pub(super) fn may_allocate(&self) -> Result<(), Error> {
        self.running()?.allocations_left.with(|left| {
            match left.take() {
                Some(0) => return Err(Error::NoSpace),
                Some(more) => *left = Some(more - 1),
                None => {}
            }
            Ok(())
        })
    }
}

#[cfg(not(feature = "craft"))]
impl<S: BlockSource> Filesystem<S> {
    pub(super) fn may_allocate(&self) -> Result<(), Error> {
        Ok(())
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Brings the descriptor of `held` into the transaction and checks the
    /// counts of `g`, so that [`Filesystem::put_group`] with it cannot fail
    /// once the group's bitmaps have changed.
    fn ready_group(&self, held: &Held<'_>, g: &Group) -> Result<(), Error> {
        g.check_counts(&self.sb)?;
        let (block, _) = self.sb.desc_location(held.group)?;
        self.ready(block)
    }

    /// Writes `g`'s counts, flags and unused count into the descriptor of
    /// `held`, with its checksum, and marks the group's bitmaps for their
    /// checksums at commit.
    fn put_group(&self, held: &Held<'_>, g: &Group) -> Result<(), Error> {
        let group = held.group;
        // Only counts and flags change. The table locations were checked
        // when the descriptor first came from disk.
        g.check_counts(&self.sb)?;
        let (block, at) = self.sb.desc_location(group)?;
        let size = self.sb.desc_size as usize;
        let wide = size >= 64;
        self.edit(block, |bytes| {
            let d = &mut bytes[at..at + size];
            set16(d, 0x0C, g.free_blocks as u16);
            set16(d, 0x0E, g.free_inodes as u16);
            set16(d, 0x10, g.used_dirs as u16);
            set16(d, 0x12, g.flags);
            set16(d, 0x1C, g.itable_unused as u16);
            if wide {
                set16(d, 0x2C, (g.free_blocks >> 16) as u16);
                set16(d, 0x2E, (g.free_inodes >> 16) as u16);
                set16(d, 0x30, (g.used_dirs >> 16) as u16);
                set16(d, 0x32, (g.itable_unused >> 16) as u16);
            }
            self.seal_group(group, d);
        })?;
        // The slot of an inode that this adds is empty by then: who has its
        // number from before may look there from here on.
        let used = g.inodes_used(&self.sb);
        self.inode_tables[group as usize]
            .used
            .store(used, Ordering::Release);
        self.running()?.groups.put(group, g.clone());
        Ok(())
    }

    /// Recomputes the checksum of `d`, group `group`'s descriptor.
    fn seal_group(&self, group: u32, d: &mut [u8]) {
        if let Some(sum) = desc_checksum(&self.sb, group, d) {
            set16(d, DESC_CHECKSUM_AT, sum);
        }
    }

    /// Recomputes the checksums that group `group`'s descriptor holds of
    /// the bitmaps the running transaction has, then its own. The checksum
    /// of any other bitmap still holds, so nothing is read from the disk.
    pub(crate) fn update_bitmap_checksums(&self, group: u32) -> Result<(), Error> {
        let Some(seed) = self.sb.csum_seed else {
            return Ok(());
        };
        let g = self.group(group)?;
        let txn = &self.running()?.txn;
        let has_blocks = txn.contains(g.block_bitmap);
        let has_inodes = txn.contains(g.inode_bitmap);
        let block_sum = if has_blocks && g.flags & BG_BLOCK_UNINIT == 0 {
            let bitmap = self.read_block(g.block_bitmap)?;
            Some(crc32c(
                seed,
                &bitmap[..self.sb.blocks_per_group as usize / 8],
            ))
        } else {
            None
        };
        let inode_sum = if has_inodes && g.flags & BG_INODE_UNINIT == 0 {
            let bitmap = self.read_block(g.inode_bitmap)?;
            Some(crc32c(
                seed,
                &bitmap[..self.sb.inodes_per_group as usize / 8],
            ))
        } else {
            None
        };
        let (block, at) = self.sb.desc_location(group)?;
        let size = self.sb.desc_size as usize;
        self.edit(block, |bytes| {
            let d = &mut bytes[at..at + size];
            if let Some(sum) = block_sum {
                set16(d, 0x18, sum as u16);
                if size >= 64 {
                    set16(d, 0x38, (sum >> 16) as u16);
                }
            }
            if let Some(sum) = inode_sum {
                set16(d, 0x1A, sum as u16);
                if size >= 64 {
                    set16(d, 0x3A, (sum >> 16) as u16);
                }
            }
            self.seal_group(group, d);
        })
    }

    pub(super) fn group_first_block(&self, group: u32) -> u64 {
        self.sb.first_data_block as u64 + group as u64 * self.sb.blocks_per_group as u64
    }

    /// The blocks group `group` has: all but the last have
    /// `blocks_per_group`.
    pub(super) fn group_blocks(&self, group: u32) -> u32 {
        let first = self.group_first_block(group);
        (self.sb.blocks_count - first).min(self.sb.blocks_per_group as u64) as u32
    }

    /// The group block `block` is in.
    pub(crate) fn group_of(&self, block: u64) -> u32 {
        ((block - self.sb.first_data_block as u64) / self.sb.blocks_per_group as u64) as u32
    }

    /// The blocks a group with a superblock backup starts with: the
    /// superblock, the descriptor table and the blocks reserved for it to
    /// grow.
    fn base_metadata(&self, group: u32) -> u32 {
        if !self.sb.has_super(group as u64) {
            return 0;
        }
        let per_block = self.sb.block_size / self.sb.desc_size;
        1 + self.sb.groups.div_ceil(per_block) + self.sb.reserved_gdt_blocks
    }

    /// The block bitmap of a group whose descriptor says `BLOCK_UNINIT`,
    /// as Linux builds it: the group's own superblock backup and descriptor
    /// table, its bitmaps and inode table where they lie inside it, and the
    /// padding past its last block.
    pub(super) fn initial_block_bitmap(&self, group: u32, g: &Group) -> Vec<u8> {
        let mut bitmap = alloc::vec![0u8; self.sb.block_size as usize];
        for index in 0..self.base_metadata(group) as usize {
            set_bit(&mut bitmap, index, true);
        }
        let first = self.group_first_block(group);
        let end = first + self.group_blocks(group) as u64;
        let mut mark = |block: u64, len: u64| {
            for b in block..block + len {
                if (first..end).contains(&b) {
                    set_bit(&mut bitmap, (b - first) as usize, true);
                }
            }
        };
        mark(g.block_bitmap, 1);
        mark(g.inode_bitmap, 1);
        mark(g.inode_table, self.sb.inode_table_blocks());
        set_padding(&mut bitmap, self.group_blocks(group) as usize);
        bitmap
    }

    /// `g`, the descriptor of `held`, with its block bitmap initialized in the
    /// transaction if it was not.
    fn ready_block_bitmap(&self, held: &Held<'_>, mut g: Group) -> Result<Group, Error> {
        if g.flags & BG_BLOCK_UNINIT != 0 {
            let bitmap = self.initial_block_bitmap(held.group, &g);
            self.put(g.block_bitmap, bitmap)?;
            g.flags &= !BG_BLOCK_UNINIT;
            self.put_group(held, &g)?;
        }
        Ok(g)
    }

    /// `g`, the descriptor of `held`, with its inode bitmap initialized in the
    /// transaction if it was not.
    fn ready_inode_bitmap(&self, held: &Held<'_>, mut g: Group) -> Result<Group, Error> {
        if g.flags & BG_INODE_UNINIT != 0 {
            let mut bitmap = alloc::vec![0u8; self.sb.block_size as usize];
            set_padding(&mut bitmap, self.sb.inodes_per_group as usize);
            self.put(g.inode_bitmap, bitmap)?;
            g.flags &= !BG_INODE_UNINIT;
            g.itable_unused = self.sb.inodes_per_group;
            self.put_group(held, &g)?;
        }
        Ok(g)
    }

    /// The blocks freed by transactions that have not committed, and those
    /// that a trim holds.
    pub(crate) fn uncommitted_blocks(&self) -> u64 {
        let state = self.state.as_ref();
        let in_flight = state.and_then(|state| state.held_in_flight());
        state.map_or(0, |state| state.groups.freed()) + in_flight.map_or(0, |runs| runs.blocks)
    }

    /// The runs of free blocks that nobody may take yet: those of `freed`,
    /// which the running transaction freed, and those that the one being
    /// committed freed or a trim holds, if one is out.
    pub(super) fn uncommitted_frees<'a>(
        &'a self,
        freed: &'a Runs,
    ) -> impl Iterator<Item = &'a Runs> + Clone {
        let state = self.state.as_ref();
        let in_flight = state.and_then(|state| state.held_in_flight());
        [Some(freed), in_flight].into_iter().flatten()
    }

    /// The first run of up to `want` free blocks in the bits `range` of
    /// `bitmap`, whose first bit is block `first`, that are not among
    /// `freed`, those the running transaction freed, nor kept back by a
    /// commit or a trim.
    pub(super) fn free_run(
        &self,
        freed: &Runs,
        bitmap: &[u8],
        first: u64,
        range: Range<usize>,
        want: u64,
    ) -> Option<(u64, u64)> {
        let held_back = self.uncommitted_frees(freed);
        let mut index = range.start;
        while index < range.end {
            if index.is_multiple_of(8) && bitmap[index / 8] == 0xFF {
                index += 8;
                continue;
            }
            if bit(bitmap, index) {
                index += 1;
                continue;
            }
            let block = first + index as u64;
            if let Some(end) = held_back.clone().find_map(|runs| runs.until(block)) {
                index = (end - first) as usize;
                continue;
            }
            let next = held_back.clone().filter_map(|runs| runs.next(block)).min();
            let end = first + range.end as u64;
            let limit = next.unwrap_or(u64::MAX).min(end);
            let mut len = 1;
            while len < want && block + len < limit && !bit(bitmap, index + len as usize) {
                len += 1;
            }
            return Some((block, len));
        }
        None
    }

    /// The block bitmap of group `group`, checked against its checksum and
    /// the blocks of the group's own tables, for a caller that destroys what
    /// it says is free.
    pub(super) fn checked_block_bitmap(&self, group: u32, g: &Group) -> Result<Vec<u8>, Error> {
        let initial = self.initial_block_bitmap(group, g);
        if g.flags & BG_BLOCK_UNINIT != 0 {
            return Ok(initial);
        }
        let bitmap = self.read_block(g.block_bitmap)?;
        if let Some(seed) = self.sb.csum_seed {
            let (block, at) = self.sb.desc_location(group)?;
            let desc = self.read_block(block)?;
            let wide = self.sb.desc_size >= 64;
            let low = u32::from(le16(&desc, at + 0x18));
            let high = u32::from(if wide { le16(&desc, at + 0x38) } else { 0 });
            let bytes = self.sb.blocks_per_group as usize / 8;
            self.verify(&bitmap, "block bitmap", |bitmap| {
                let sum = crc32c(seed, &bitmap[..bytes]);
                sum & if wide { !0 } else { 0xFFFF } == low | high << 16
            })?;
        }
        let taken = initial.iter().zip(bitmap.iter());
        if taken.into_iter().any(|(own, set)| own & !set != 0) {
            return Err(Error::Corrupt("block bitmap"));
        }
        Ok(bitmap.to_vec())
    }

    /// Takes the first free run in group `group` at or after index `from`,
    /// up to `want` blocks, skipping blocks freed by transactions that have
    /// not committed.
    fn take_run(&self, group: u32, from: u32, want: u64) -> Result<Option<(u64, u64)>, Error> {
        self.in_group(group, |held| {
            let g = self.ready_block_bitmap(held, self.group(group)?)?;
            let first = self.group_first_block(group);
            let blocks = self.group_blocks(group) as usize;
            let found = {
                let bitmap = self.read_block(g.block_bitmap)?;
                self.free_run(held.freed, &bitmap, first, from as usize..blocks, want)
            };
            let Some((start, len)) = found else {
                return Ok(None);
            };
            self.take_blocks(held, g, start, len).map(Some)
        })
    }

    /// Takes the free blocks `start..start + len` of group `group`.
    pub(super) fn take_found(&self, group: u32, start: u64, len: u64) -> Result<(u64, u64), Error> {
        self.in_group(group, |held| {
            let g = self.ready_block_bitmap(held, self.group(group)?)?;
            self.take_blocks(held, g, start, len)
        })
    }

    /// Takes the free blocks `start..start + len` of `held`, whose descriptor
    /// is `g` and whose block bitmap is initialized.
    fn take_blocks(
        &self,
        held: &Held<'_>,
        mut g: Group,
        start: u64,
        len: u64,
    ) -> Result<(u64, u64), Error> {
        g.free_blocks = g
            .free_blocks
            .checked_sub(len as u32)
            .ok_or(Error::Corrupt("group free block count"))?;
        self.ready_group(held, &g)?;
        let from = (start - self.group_first_block(held.group)) as usize;
        self.edit(g.block_bitmap, |bitmap| {
            set_bits(bitmap, from..from + len as usize, true)
        })?;
        self.put_group(held, &g)?;
        Ok((start, len))
    }

    /// Counts up to `want` blocks, at least one, off the free ones, has `take`
    /// take no more than these, and counts back those that it did not.
    /// `NoSpace` when there is none to be had.
    pub(super) fn counted(
        &self,
        want: u64,
        take: impl FnOnce(u64) -> Result<(u64, u64), Error>,
    ) -> Result<(u64, u64), Error> {
        let most = |free: u64| want.max(1).min(free.saturating_sub(self.kept_blocks));
        let before = self
            .free_blocks
            .try_update(Ordering::AcqRel, Ordering::Acquire, |free| {
                (most(free) != 0).then(|| free - most(free))
            })
            .map_err(|_| Error::NoSpace)?;
        let taken = take(most(before));
        let used = taken.as_ref().map_or(0, |&(_, len)| len);
        self.free_blocks
            .fetch_add(most(before) - used, Ordering::AcqRel);
        taken
    }

    /// Has the calls from here on fail with `NoSpace` rather than leave
    /// fewer than `blocks` blocks free.
    pub fn keep_blocks(&mut self, blocks: u64) {
        self.kept_blocks = blocks;
    }

    /// The free blocks that a call may take.
    pub(super) fn spare_blocks(&self) -> u64 {
        let free = self.free_blocks.load(Ordering::Acquire);
        free.saturating_sub(self.kept_blocks)
    }

    /// `goal`, or the closest block that the filesystem has.
    pub(super) fn clamp_goal(&self, goal: u64) -> u64 {
        goal.clamp(self.sb.first_data_block as u64, self.sb.blocks_count - 1)
    }

    /// Allocates a run of up to `want` blocks, at least one: the first
    /// free one at or after `goal` in its group, else the first free one of
    /// the next groups with any. `NoSpace` when there is none.
    pub(crate) fn alloc_blocks(&self, goal: u64, want: u64) -> Result<(u64, u64), Error> {
        self.may_allocate()?;
        self.first_run(goal, want)
    }

    pub(super) fn first_run(&self, goal: u64, want: u64) -> Result<(u64, u64), Error> {
        self.counted(want, |want| self.find_first(goal, want))
    }

    fn find_first(&self, goal: u64, want: u64) -> Result<(u64, u64), Error> {
        let goal = self.clamp_goal(goal);
        let goal_group = self.group_of(goal);
        let groups = self.sb.groups;
        let offset = (goal - self.group_first_block(goal_group)) as u32;
        if let Some(run) = self.take_run(goal_group, offset, want)? {
            return Ok(run);
        }
        for step in 1..=groups {
            let group = (goal_group + step) % groups;
            if self.group(group)?.free_blocks == 0 {
                continue;
            }
            if let Some(run) = self.take_run(group, 0, want)? {
                return Ok(run);
            }
        }
        Err(Error::NoSpace)
    }

    /// The parts of blocks `start..start + len` in each group they lie in:
    /// the group and the bits of its bitmap.
    pub(super) fn by_group(
        &self,
        start: u64,
        len: u64,
    ) -> impl Iterator<Item = (u32, Range<usize>)> {
        let end = start + len;
        let per_group = self.sb.blocks_per_group as u64;
        let base = self.sb.first_data_block as u64;
        let mut at = start;
        core::iter::from_fn(move || {
            (at < end).then(|| {
                let group = (at - base) / per_group;
                let first = base + group * per_group;
                let stop = end.min(first + per_group);
                let bits = (at - first) as usize..(stop - first) as usize;
                at = stop;
                (group as u32, bits)
            })
        })
    }

    /// Checks that blocks `start..start + len` are in use, and brings what
    /// freeing them changes into the transaction, so that
    /// [`Filesystem::release_blocks`] cannot fail after other changes.
    pub(crate) fn ready_to_free(&self, start: u64, len: u64) -> Result<(), Error> {
        let end = start.checked_add(len);
        if start <= self.sb.first_data_block as u64
            || end.is_none_or(|end| end > self.sb.blocks_count)
        {
            return Err(Error::Corrupt("block range"));
        }
        for (group, bits) in self.by_group(start, len) {
            self.in_group(group, |held| {
                let mut g = self.ready_block_bitmap(held, self.group(group)?)?;
                if !self.edit(g.block_bitmap, |bitmap| all_set(bitmap, bits.clone()))? {
                    return Err(Error::Corrupt("freeing a free block"));
                }
                g.free_blocks += bits.len() as u32;
                self.ready_group(held, &g)
            })?;
        }
        Ok(())
    }

    /// Frees blocks `start..start + len`, which must be in use. They stay
    /// out of reach of the allocator until the transaction has committed,
    /// and any copy of them in the transaction is dropped. Changes nothing
    /// when it fails.
    pub(crate) fn free_blocks(&self, start: u64, len: u64) -> Result<(), Error> {
        self.ready_to_free(start, len)?;
        self.release_blocks(start, len)
    }

    /// [`Filesystem::free_blocks`] of blocks that
    /// [`Filesystem::ready_to_free`] found in use.
    pub(crate) fn release_blocks(&self, start: u64, len: u64) -> Result<(), Error> {
        for (group, bits) in self.by_group(start, len) {
            let (first, count) = (
                self.group_first_block(group) + bits.start as u64,
                bits.len() as u64,
            );
            self.in_group(group, |held| {
                let mut g = self.group(group)?;
                g.free_blocks += count as u32;
                let was_set = self.edit(g.block_bitmap, |bitmap| {
                    let was_set = all_set(bitmap, bits.clone());
                    if was_set {
                        set_bits(bitmap, bits, false);
                    }
                    was_set
                })?;
                // A damaged file may name a block twice.
                if !was_set {
                    return Err(Error::Corrupt("freeing a free block"));
                }
                self.put_group(held, &g)?;
                self.verified.forget(first, count);
                self.running()?.txn.drop_blocks(first..first + count);
                self.hold_back(held, first, count)
            })?;
        }
        Ok(())
    }

    /// Picks the group for a new inode: a directory goes to the next group,
    /// from a rotating start, with at least the average share of free
    /// inodes and some free blocks, so trees spread; anything else goes to
    /// its parent's group, or the next one with a free inode.
    fn inode_group(&self, parent: u32, dir: bool) -> Result<u32, Error> {
        let groups = self.sb.groups;
        let parent_group = (parent.max(1) - 1) / self.sb.inodes_per_group;
        if dir {
            let average = self.free_inodes.load(Ordering::Acquire) / groups;
            let rotor = &self.running()?.dir_rotor;
            let from = rotor.load(Ordering::Relaxed);
            for step in 0..groups {
                let group = (from + step) % groups;
                let g = self.group(group)?;
                if g.free_inodes > 0 && g.free_inodes >= average && g.free_blocks > 0 {
                    rotor.store((group + 1) % groups, Ordering::Relaxed);
                    return Ok(group);
                }
            }
        }
        for step in 0..groups {
            let group = (parent_group + step) % groups;
            if self.group(group)?.free_inodes > 0 {
                return Ok(group);
            }
        }
        Err(Error::NoSpace)
    }

    /// Allocates an inode for a child of `parent`, a directory if `dir`.
    pub(crate) fn alloc_inode(&self, parent: u32, dir: bool) -> Result<u32, Error> {
        self.may_allocate()?;
        let start = self.inode_group(parent, dir)?;
        self.free_inodes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |free| {
                free.checked_sub(1)
            })
            .map_err(|_| Error::NoSpace)?;
        let taken = self.take_inode(start, dir);
        if taken.is_err() {
            self.free_inodes.fetch_add(1, Ordering::AcqRel);
        }
        taken
    }

    /// Takes the first free inode of group `start`, which had one just now, or
    /// of the next with one.
    fn take_inode(&self, start: u32, dir: bool) -> Result<u32, Error> {
        for step in 0..self.sb.groups {
            let group = (start + step) % self.sb.groups;
            if step != 0 && self.group(group)?.free_inodes == 0 {
                continue;
            }
            if let Some(ino) = self.in_group(group, |held| self.take_inode_in(held, dir))? {
                return Ok(ino);
            }
        }
        Err(Error::NoSpace)
    }

    /// Takes the first free inode of `held`, if it has one.
    fn take_inode_in(&self, held: &Held<'_>, dir: bool) -> Result<Option<u32>, Error> {
        let ipg = self.sb.inodes_per_group;
        let g = self.ready_inode_bitmap(held, self.group(held.group)?)?;
        let index = {
            let bitmap = self.read_block(g.inode_bitmap)?;
            first_clear(&bitmap[..(ipg as usize).div_ceil(8)]).filter(|&i| i < ipg as usize)
        };
        let Some(index) = index else {
            return Ok(None);
        };
        let ino = held.group * ipg + index as u32 + 1;
        if ino < self.sb.first_ino {
            return Err(Error::Corrupt("reserved inode free"));
        }
        // An inode in a group makes its blocks worth tracking too.
        let mut g = self.ready_block_bitmap(held, g)?;
        let left = g.free_inodes.checked_sub(1);
        g.free_inodes = left.ok_or(Error::Corrupt("group free inode count"))?;
        if dir {
            g.used_dirs += 1;
        }
        let unused_from = ipg - g.itable_unused;
        if index as u32 >= unused_from {
            // Until now nobody looks at what is in the slot.
            self.clear_slot(ino)?;
            g.itable_unused = ipg - index as u32 - 1;
        }
        self.ready_group(held, &g)?;
        self.edit(g.inode_bitmap, |bitmap| set_bit(bitmap, index, true))?;
        self.put_group(held, &g)?;
        Ok(Some(ino))
    }

    /// Frees inode `ino`, a directory if `dir`.
    pub(crate) fn free_inode(&self, ino: u32, dir: bool) -> Result<(), Error> {
        let (group, index) = self.inode_bit(ino);
        if dir {
            self.running()?.above.with(|above| above.forget(ino));
        }
        self.in_group(group, |held| {
            let g = self.ready_inode_bitmap(held, self.group(group)?)?;
            let was_used = self.edit(g.inode_bitmap, |bitmap| {
                let was_used = bit(bitmap, index);
                set_bit(bitmap, index, false);
                was_used
            })?;
            match was_used {
                true => self.put_group(held, &without_inode(g, dir)),
                false => Err(Error::Corrupt("freeing a free inode")),
            }
        })?;
        self.free_inodes.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// Checks that inode `ino` is in use and brings what freeing it changes
    /// into the transaction, so that [`Filesystem::free_inode`] cannot fail
    /// after other changes.
    pub(crate) fn ready_to_free_inode(&self, ino: u32, dir: bool) -> Result<(), Error> {
        let (group, index) = self.inode_bit(ino);
        self.in_group(group, |held| {
            let g = self.ready_inode_bitmap(held, self.group(group)?)?;
            match self.edit(g.inode_bitmap, |bitmap| bit(bitmap, index))? {
                true => self.ready_group(held, &without_inode(g, dir)),
                false => Err(Error::Corrupt("freeing a free inode")),
            }
        })
    }

    /// The group of inode `ino` and its bit there.
    fn inode_bit(&self, ino: u32) -> (u32, usize) {
        let ipg = self.sb.inodes_per_group;
        ((ino - 1) / ipg, ((ino - 1) % ipg) as usize)
    }
}

/// `g` with an inode more that is free, which was a directory if `dir`.
fn without_inode(mut g: Group, dir: bool) -> Group {
    g.free_inodes += 1;
    if dir {
        g.used_dirs = g.used_dirs.saturating_sub(1);
    }
    g
}

/// The index of the first clear bit of `bitmap`, if it has one.
fn first_clear(bitmap: &[u8]) -> Option<usize> {
    let (words, rest) = bitmap.as_chunks();
    let mut base = 0;
    for &word in words {
        let word = u64::from_le_bytes(word);
        if word != u64::MAX {
            return Some(base + (!word).trailing_zeros() as usize);
        }
        base += 64;
    }
    rest.iter()
        .enumerate()
        .find(|(_, &byte)| byte != 0xFF)
        .map(|(at, &byte)| base + at * 8 + (!byte).trailing_zeros() as usize)
}

#[cfg(test)]
mod tests {
    use super::{all_set, bit, set_bits};

    #[test]
    fn ranges_of_bits() {
        for from in 0..24 {
            for to in from..=24 {
                let mut bitmap = [0u8; 3];
                set_bits(&mut bitmap, from..to, true);
                for index in 0..24 {
                    assert_eq!(bit(&bitmap, index), (from..to).contains(&index));
                }
                assert!(all_set(&bitmap, from..to));
                assert!(to == 24 || !all_set(&bitmap, from..to + 1));
                assert!(from == 0 || !all_set(&bitmap, from - 1..to));
                set_bits(&mut bitmap, from..to, false);
                assert_eq!(bitmap, [0; 3]);
            }
        }
    }
}
