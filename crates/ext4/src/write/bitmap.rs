//! Block and inode allocation: the bitmaps, the group descriptors' counts
//! and flags, and the filesystem's free totals.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::ops::Range;

use crate::crc::crc32c;
use crate::superblock::{desc_checksum, Group, BG_BLOCK_UNINIT, BG_INODE_UNINIT, DESC_CHECKSUM_AT};
use crate::{le16, set16, BlockSource, Bytes, Error, Filesystem};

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

/// The groups whose block or inode bitmap is not what was written there, or
/// that the disk failed to read. What such a bitmap calls free may be in use,
/// so nothing is taken from the group, and what is freed in it stays in use
/// until `e2fsck` has been there. As on Linux, that holds until the next mount
/// even if a later read works.
#[derive(Default)]
pub(super) struct Damaged {
    blocks: BTreeSet<u32>,
    inodes: BTreeSet<u32>,
    /// What nobody was told yet.
    news: Option<(u32, Error)>,
}

/// Allocations that fail on demand, for tests.
#[cfg(feature = "craft")]
impl<S: BlockSource> Filesystem<S> {
    /// Lets `after` more allocations of blocks or an inode through, then
    /// fails one with `NoSpace`. `None` calls that off. Returns whether the
    /// failure asked for before is yet to come.
    pub fn fail_allocation(&mut self, after: Option<u32>) -> bool {
        let state = self.state.as_mut().expect("a mounted filesystem");
        core::mem::replace(&mut state.allocations_left, after).is_some()
    }

    pub(super) fn may_allocate(&mut self) -> Result<(), Error> {
        let left = &mut self.state()?.allocations_left;
        match left.take() {
            Some(0) => return Err(Error::NoSpace),
            Some(more) => *left = Some(more - 1),
            None => {}
        }
        Ok(())
    }
}

#[cfg(not(feature = "craft"))]
impl<S: BlockSource> Filesystem<S> {
    pub(super) fn may_allocate(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Brings group `group`'s descriptor into the transaction and checks the
    /// counts of `g`, so that [`Filesystem::put_group`] with it cannot fail
    /// once the group's bitmaps have changed.
    fn ready_group(&mut self, group: u32, g: &Group) -> Result<(), Error> {
        g.check_counts(&self.sb)?;
        let (block, _) = self.sb.desc_location(group)?;
        self.block_mut(block).map(drop)
    }

    /// Writes `g`'s counts, flags and unused count into group `group`'s
    /// descriptor and its checksum, and marks the group's bitmaps for their
    /// checksums at commit.
    fn put_group(&mut self, group: u32, g: &Group) -> Result<(), Error> {
        // Only counts and flags change. The table locations were checked
        // when the descriptor first came from disk.
        g.check_counts(&self.sb)?;
        let (block, at) = self.sb.desc_location(group)?;
        let size = self.sb.desc_size as usize;
        let wide = size >= 64;
        let d = &mut self.block_mut(block)?[at..at + size];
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
        self.seal_group(group)?;
        self.inode_tables[group as usize].used = g.inodes_used(&self.sb);
        self.state()?.dirty_groups.insert(group, g.clone());
        Ok(())
    }

    /// Recomputes group `group`'s descriptor checksum.
    fn seal_group(&mut self, group: u32) -> Result<(), Error> {
        let (block, at) = self.sb.desc_location(group)?;
        let size = self.sb.desc_size as usize;
        let sum = {
            let bytes = self.read_block(block)?;
            desc_checksum(&self.sb, group, &bytes[at..at + size])
        };
        if let Some(sum) = sum {
            set16(self.block_mut(block)?, at + DESC_CHECKSUM_AT, sum);
        }
        Ok(())
    }

    /// Recomputes the checksums that group `group`'s descriptor holds of
    /// the bitmaps the running transaction has, then its own. The checksum
    /// of any other bitmap still holds, so nothing is read from the disk.
    pub(crate) fn update_bitmap_checksums(&mut self, group: u32) -> Result<(), Error> {
        let Some(seed) = self.sb.csum_seed else {
            return Ok(());
        };
        let g = self.group(group)?;
        let blocks = &self.state()?.txn.blocks;
        let has_blocks = blocks.contains_key(&g.block_bitmap);
        let has_inodes = blocks.contains_key(&g.inode_bitmap);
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
        let d = &mut self.block_mut(block)?[at..at + size];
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
        self.seal_group(group)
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
        for bits in self.own_tables(group, g) {
            set_bits(&mut bitmap, bits, true);
        }
        set_padding(&mut bitmap, self.group_blocks(group) as usize);
        bitmap
    }

    /// The bits of group `group`'s bitmaps and inode table in its block bitmap,
    /// where they lie inside it.
    fn own_tables(&self, group: u32, g: &Group) -> impl Iterator<Item = Range<usize>> {
        let first = self.group_first_block(group);
        let end = first + self.group_blocks(group) as u64;
        let table = g.inode_table..g.inode_table + self.sb.inode_table_blocks();
        let one = |block: u64| block..block + 1;
        [one(g.block_bitmap), one(g.inode_bitmap), table]
            .into_iter()
            .map(move |blocks| blocks.start.max(first)..blocks.end.min(end))
            .filter(|blocks| !blocks.is_empty())
            .map(move |blocks| (blocks.start - first) as usize..(blocks.end - first) as usize)
    }

    /// Whether `bits` have the checksum that group `group`'s descriptor holds
    /// at `at`, its upper half 32 bytes on. The running transaction does not
    /// have the bitmap.
    fn sum_holds(&self, group: u32, bits: &[u8], at: usize) -> Result<bool, Error> {
        let Some(seed) = self.sb.csum_seed else {
            return Ok(true);
        };
        let (block, desc) = self.sb.desc_location(group)?;
        let bytes = self.read_block(block)?;
        let sum = crc32c(seed, bits);
        let low = le16(&bytes, desc + at) == sum as u16;
        let wide = self.sb.desc_size >= 64;
        Ok(low && (!wide || le16(&bytes, desc + at + 0x20) == (sum >> 16) as u16))
    }

    /// Checks `bitmap`, the block bitmap of group `group`, against its checksum
    /// and the group's own tables, once for each time it comes from the disk.
    fn check_block_bitmap(
        &self,
        group: u32,
        g: &Group,
        bitmap: &Bytes<'_, S::Bytes>,
    ) -> Result<(), Error> {
        self.check_once(bitmap, |bitmap| {
            let bytes = self.sb.blocks_per_group as usize / 8;
            if !self.sum_holds(group, &bitmap[..bytes], 0x18)? {
                return Err(Error::Checksum("block bitmap"));
            }
            match self.own_tables(group, g).all(|bits| all_set(bitmap, bits)) {
                true => Ok(()),
                false => Err(Error::Corrupt("block bitmap")),
            }
        })
    }

    /// Checks `bitmap`, the inode bitmap of group `group`, as
    /// [`Filesystem::check_block_bitmap`] does a block bitmap.
    fn check_inode_bitmap(&self, group: u32, bitmap: &Bytes<'_, S::Bytes>) -> Result<(), Error> {
        self.check_once(bitmap, |bitmap| {
            let bytes = self.sb.inodes_per_group as usize / 8;
            if !self.sum_holds(group, &bitmap[..bytes], 0x1A)? {
                return Err(Error::Checksum("inode bitmap"));
            }
            let reserved = match group {
                0 => self
                    .sb
                    .first_ino
                    .saturating_sub(1)
                    .min(self.sb.inodes_per_group),
                _ => 0,
            };
            match all_set(bitmap, 0..reserved as usize) {
                true => Ok(()),
                false => Err(Error::Corrupt("inode bitmap")),
            }
        })
    }

    /// Whether the block bitmap of group `group`, whose descriptor is `g`, says
    /// which blocks are free. From the first time that it does not, they count
    /// as taken.
    pub(super) fn trusts_blocks(&mut self, group: u32, g: &Group) -> Result<bool, Error> {
        if self.state()?.damaged.blocks.contains(&group) {
            return Ok(false);
        }
        if g.flags & BG_BLOCK_UNINIT != 0 {
            return Ok(true);
        }
        let checked = self
            .read_block(g.block_bitmap)
            .and_then(|bitmap| self.check_block_bitmap(group, g, &bitmap));
        if !self.note_damage(group, checked)? {
            return Ok(true);
        }
        self.free_blocks = self.free_blocks.saturating_sub(g.free_blocks.into());
        self.state()?.damaged.blocks.insert(group);
        Ok(false)
    }

    /// [`Filesystem::trusts_blocks`] for the inodes of a group.
    fn trusts_inodes(&mut self, group: u32, g: &Group) -> Result<bool, Error> {
        if self.state()?.damaged.inodes.contains(&group) {
            return Ok(false);
        }
        if g.flags & BG_INODE_UNINIT != 0 {
            return Ok(true);
        }
        let checked = self
            .read_block(g.inode_bitmap)
            .and_then(|bitmap| self.check_inode_bitmap(group, &bitmap));
        if !self.note_damage(group, checked)? {
            return Ok(true);
        }
        self.free_inodes = self.free_inodes.saturating_sub(g.free_inodes);
        self.state()?.damaged.inodes.insert(group);
        Ok(false)
    }

    /// Whether `checked` found a bitmap of group `group` damaged or could not
    /// read it, which the superblock then says for `e2fsck`.
    fn note_damage(&mut self, group: u32, checked: Result<(), Error>) -> Result<bool, Error> {
        match checked {
            Err(err @ (Error::Io | Error::Checksum(_) | Error::Corrupt(_))) => {
                self.tell_fault(err, 0)?;
                self.state()?.damaged.news.get_or_insert((group, err));
                Ok(true)
            }
            checked => checked.map(|()| false),
        }
    }

    /// Whether [`Filesystem::take_damage`] has something.
    pub fn has_damage(&self) -> bool {
        let state = self.state.as_ref();
        state.is_some_and(|state| state.damaged.news.is_some())
    }

    /// A group with a damaged bitmap that was found since the last call, for
    /// the caller to tell somebody.
    pub fn take_damage(&mut self) -> Option<(u32, Error)> {
        self.state.as_mut()?.damaged.news.take()
    }

    /// Group `group`'s descriptor with its block bitmap initialized in the
    /// transaction if it was not. `None` if the bitmap is damaged.
    pub(super) fn ready_block_bitmap(&mut self, group: u32) -> Result<Option<Group>, Error> {
        let mut g = self.group(group)?;
        if !self.trusts_blocks(group, &g)? {
            return Ok(None);
        }
        if g.flags & BG_BLOCK_UNINIT != 0 {
            let bitmap = self.initial_block_bitmap(group, &g);
            self.block_new(g.block_bitmap)?.copy_from_slice(&bitmap);
            g.flags &= !BG_BLOCK_UNINIT;
            self.put_group(group, &g)?;
        }
        Ok(Some(g))
    }

    /// Group `group`'s descriptor with its inode bitmap initialized in the
    /// transaction if it was not. `None` if the bitmap is damaged.
    fn ready_inode_bitmap(&mut self, group: u32) -> Result<Option<Group>, Error> {
        let mut g = self.group(group)?;
        if !self.trusts_inodes(group, &g)? {
            return Ok(None);
        }
        if g.flags & BG_INODE_UNINIT != 0 {
            let mut bitmap = alloc::vec![0u8; self.sb.block_size as usize];
            set_padding(&mut bitmap, self.sb.inodes_per_group as usize);
            self.block_new(g.inode_bitmap)?.copy_from_slice(&bitmap);
            g.flags &= !BG_INODE_UNINIT;
            g.itable_unused = self.sb.inodes_per_group;
            self.put_group(group, &g)?;
        }
        Ok(Some(g))
    }

    /// The blocks freed by transactions that have not committed, and those
    /// that a trim holds.
    pub(crate) fn uncommitted_blocks(&self) -> u64 {
        self.uncommitted_frees().map(|runs| runs.blocks).sum()
    }

    /// The runs of free blocks that nobody may take yet: those freed by the
    /// running transaction, and by the one being committed or held by a
    /// trim, if one is out.
    pub(super) fn uncommitted_frees(&self) -> impl Iterator<Item = &Runs> {
        let state = self.state.as_ref();
        let running = state.map(|state| &state.freed);
        let in_flight = state.and_then(|state| state.held_in_flight());
        running.into_iter().chain(in_flight)
    }

    /// Whether `block` was freed by a transaction that has not committed,
    /// and where the freed run it is in ends.
    fn freed_until(&self, block: u64) -> Option<u64> {
        self.uncommitted_frees().find_map(|runs| runs.until(block))
    }

    /// The first block at or after `block` freed by a transaction that has
    /// not committed, if any.
    fn next_freed(&self, block: u64) -> u64 {
        self.uncommitted_frees()
            .filter_map(|runs| runs.next(block))
            .min()
            .unwrap_or(u64::MAX)
    }

    /// The first run of up to `want` free blocks in the bits `range` of
    /// `bitmap`, whose first bit is block `first`, that no transaction which
    /// has not committed freed and no trim holds.
    pub(super) fn free_run(
        &self,
        bitmap: &[u8],
        first: u64,
        range: Range<usize>,
        want: u64,
    ) -> Option<(u64, u64)> {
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
            if let Some(end) = self.freed_until(block) {
                index = (end - first) as usize;
                continue;
            }
            let limit = self.next_freed(block).min(first + range.end as u64);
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
        self.check_block_bitmap(group, g, &bitmap)?;
        let taken = initial.iter().zip(bitmap.iter());
        if taken.into_iter().any(|(own, set)| own & !set != 0) {
            return Err(Error::Corrupt("block bitmap"));
        }
        Ok(bitmap.to_vec())
    }

    /// Takes the first free run in group `group` at or after index `from`,
    /// up to `want` blocks, skipping blocks freed by transactions that have
    /// not committed.
    fn take_run(&mut self, group: u32, from: u32, want: u64) -> Result<Option<(u64, u64)>, Error> {
        let Some(g) = self.ready_block_bitmap(group)? else {
            return Ok(None);
        };
        let first = self.group_first_block(group);
        let blocks = self.group_blocks(group) as usize;
        let found = {
            let bitmap = self.read_block(g.block_bitmap)?;
            self.free_run(&bitmap, first, from as usize..blocks, want)
        };
        let Some((start, len)) = found else {
            return Ok(None);
        };
        self.take_blocks(group, g, start, len).map(Some)
    }

    /// Takes the free blocks `start..start + len` of group `group`, whose
    /// descriptor is `g` and whose block bitmap is initialized.
    pub(super) fn take_blocks(
        &mut self,
        group: u32,
        mut g: Group,
        start: u64,
        len: u64,
    ) -> Result<(u64, u64), Error> {
        g.free_blocks = g
            .free_blocks
            .checked_sub(len as u32)
            .ok_or(Error::Corrupt("group free block count"))?;
        self.ready_group(group, &g)?;
        let from = (start - self.group_first_block(group)) as usize;
        let bitmap = self.block_mut(g.block_bitmap)?;
        set_bits(bitmap, from..from + len as usize, true);
        self.put_group(group, &g)?;
        self.free_blocks -= len;
        Ok((start, len))
    }

    /// Has the calls from here on fail with `NoSpace` rather than leave
    /// fewer than `blocks` blocks free.
    pub fn keep_blocks(&mut self, blocks: u64) {
        self.kept_blocks = blocks;
    }

    /// The free blocks that a call may take.
    pub(super) fn spare_blocks(&self) -> u64 {
        self.free_blocks.saturating_sub(self.kept_blocks)
    }

    /// `goal`, or the closest block that the filesystem has.
    pub(super) fn clamp_goal(&self, goal: u64) -> u64 {
        goal.clamp(self.sb.first_data_block as u64, self.sb.blocks_count - 1)
    }

    /// Allocates a run of up to `want` blocks, at least one: the first
    /// free one at or after `goal` in its group, else the first free one of
    /// the next groups with any. `NoSpace` when there is none.
    pub(crate) fn alloc_blocks(&mut self, goal: u64, want: u64) -> Result<(u64, u64), Error> {
        self.may_allocate()?;
        self.first_run(goal, want)
    }

    pub(super) fn first_run(&mut self, goal: u64, want: u64) -> Result<(u64, u64), Error> {
        let spare = self.spare_blocks();
        if spare == 0 {
            return Err(Error::NoSpace);
        }
        let want = want.clamp(1, spare);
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
    pub(crate) fn ready_to_free(&mut self, start: u64, len: u64) -> Result<(), Error> {
        let end = start.checked_add(len);
        if start <= self.sb.first_data_block as u64
            || end.is_none_or(|end| end > self.sb.blocks_count)
        {
            return Err(Error::Corrupt("block range"));
        }
        for (group, bits) in self.by_group(start, len) {
            let Some(mut g) = self.ready_block_bitmap(group)? else {
                continue;
            };
            if !all_set(self.block_mut(g.block_bitmap)?, bits.clone()) {
                return Err(Error::Corrupt("freeing a free block"));
            }
            g.free_blocks += bits.len() as u32;
            self.ready_group(group, &g)?;
        }
        Ok(())
    }

    /// Frees blocks `start..start + len`, which must be in use. They stay
    /// out of reach of the allocator until the transaction has committed,
    /// and any copy of them in the transaction is dropped. Those of a group
    /// with a damaged block bitmap stay in use. Changes nothing when it fails.
    pub(crate) fn free_blocks(&mut self, start: u64, len: u64) -> Result<(), Error> {
        self.ready_to_free(start, len)?;
        self.release_blocks(start, len)
    }

    /// [`Filesystem::free_blocks`] of blocks that
    /// [`Filesystem::ready_to_free`] found in use.
    pub(crate) fn release_blocks(&mut self, start: u64, len: u64) -> Result<(), Error> {
        for (group, bits) in self.by_group(start, len) {
            if self.state()?.damaged.blocks.contains(&group) {
                continue;
            }
            let mut g = self.group(group)?;
            let (first, count) = (
                self.group_first_block(group) + bits.start as u64,
                bits.len() as u64,
            );
            let bitmap = self.block_mut(g.block_bitmap)?;
            // A damaged file may name a block twice.
            if !all_set(bitmap, bits.clone()) {
                return Err(Error::Corrupt("freeing a free block"));
            }
            g.free_blocks += count as u32;
            set_bits(bitmap, bits, false);
            self.put_group(group, &g)?;
            self.free_blocks += count;
            self.state()?.freed.insert(first, count);
        }
        self.verified.forget(start, len);
        let state = self.state()?;
        let stale: Vec<u64> = state
            .txn
            .blocks
            .range(start..start + len)
            .map(|(&b, _)| b)
            .collect();
        for block in stale {
            state.txn.blocks.remove(&block);
            state.txn.leaves.remove(&block);
        }
        Ok(())
    }

    /// Picks the group for a new inode: a directory goes to the next group,
    /// from a rotating start, with at least the average share of free
    /// inodes and some free blocks, so trees spread; anything else goes to
    /// its parent's group, or the next one with a free inode.
    fn inode_group(&mut self, parent: u32, dir: bool) -> Result<u32, Error> {
        let groups = self.sb.groups;
        let parent_group = (parent.max(1) - 1) / self.sb.inodes_per_group;
        if dir {
            let average = self.free_inodes / groups;
            let rotor = self.state()?.dir_rotor;
            for step in 0..groups {
                let group = (rotor + step) % groups;
                let g = self.group(group)?;
                if g.free_inodes > 0 && g.free_inodes >= average && g.free_blocks > 0 {
                    self.state()?.dir_rotor = (group + 1) % groups;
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
    pub(crate) fn alloc_inode(&mut self, parent: u32, dir: bool) -> Result<u32, Error> {
        self.may_allocate()?;
        if self.free_inodes == 0 {
            return Err(Error::NoSpace);
        }
        let ipg = self.sb.inodes_per_group;
        let start = self.inode_group(parent, dir)?;
        for step in 0..self.sb.groups {
            let group = (start + step) % self.sb.groups;
            if self.group(group)?.free_inodes == 0 {
                continue;
            }
            let Some(g) = self.ready_inode_bitmap(group)? else {
                continue;
            };
            let index = {
                let bitmap = self.read_block(g.inode_bitmap)?;
                first_clear(&bitmap[..(ipg as usize).div_ceil(8)]).filter(|&i| i < ipg as usize)
            };
            let Some(index) = index else {
                continue;
            };
            let ino = group * ipg + index as u32 + 1;
            // An inode in a group makes its blocks worth tracking too.
            let mut g = self.ready_block_bitmap(group)?.unwrap_or(g);
            g.free_inodes -= 1;
            if dir {
                g.used_dirs += 1;
            }
            let unused_from = ipg - g.itable_unused;
            if index as u32 >= unused_from {
                g.itable_unused = ipg - index as u32 - 1;
            }
            self.ready_group(group, &g)?;
            set_bit(self.block_mut(g.inode_bitmap)?, index, true);
            self.put_group(group, &g)?;
            self.free_inodes -= 1;
            return Ok(ino);
        }
        Err(Error::NoSpace)
    }

    /// Frees inode `ino`, a directory if `dir`. One of a group with a damaged
    /// inode bitmap stays in use.
    pub(crate) fn free_inode(&mut self, ino: u32, dir: bool) -> Result<(), Error> {
        let ready = self.ready_to_free_inode(ino, dir)?;
        self.state()?.above.forget(ino);
        let Some((group, index, g)) = ready else {
            return Ok(());
        };
        set_bit(self.block_mut(g.inode_bitmap)?, index, false);
        self.put_group(group, &g)?;
        self.free_inodes += 1;
        Ok(())
    }

    /// Checks that inode `ino` is in use and brings what freeing it changes
    /// into the transaction, so that [`Filesystem::free_inode`] cannot fail
    /// after other changes. Returns its group, its bit there and the group
    /// as it will be, or `None` if the group's inode bitmap is damaged.
    pub(crate) fn ready_to_free_inode(
        &mut self,
        ino: u32,
        dir: bool,
    ) -> Result<Option<(u32, usize, Group)>, Error> {
        let ipg = self.sb.inodes_per_group;
        let group = (ino - 1) / ipg;
        let index = ((ino - 1) % ipg) as usize;
        let Some(mut g) = self.ready_inode_bitmap(group)? else {
            return Ok(None);
        };
        if !bit(self.block_mut(g.inode_bitmap)?, index) {
            return Err(Error::Corrupt("freeing a free inode"));
        }
        g.free_inodes += 1;
        if dir {
            g.used_dirs = g.used_dirs.saturating_sub(1);
        }
        self.ready_group(group, &g)?;
        Ok(Some((group, index, g)))
    }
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
