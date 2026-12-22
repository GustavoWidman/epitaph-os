//! Block and inode allocation: the bitmaps, the group descriptors' counts
//! and flags, and the filesystem's free totals.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::crc::crc32c;
use crate::superblock::{desc_checksum, Group, BG_BLOCK_UNINIT, BG_INODE_UNINIT, DESC_CHECKSUM_AT};
use crate::{set16, BlockSource, Error, Filesystem};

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

/// Sets every bit from `from` to the end of `bitmap`, the padding past a
/// group's last block or inode.
fn set_padding(bitmap: &mut [u8], from: usize) {
    for index in from..bitmap.len() * 8 {
        set_bit(bitmap, index, true);
    }
}

/// Runs of freed blocks, start to length, merged where they touch, and how
/// many blocks they hold.
#[derive(Default)]
pub(crate) struct Runs {
    runs: BTreeMap<u64, u64>,
    blocks: u64,
}

impl Runs {
    fn insert(&mut self, start: u64, len: u64) {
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
        let state = self.state.as_mut().expect("a mounted filesystem");
        core::mem::replace(&mut state.allocations_left, after).is_some()
    }

    fn may_allocate(&mut self) -> Result<(), Error> {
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
    fn may_allocate(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

impl<S: BlockSource> Filesystem<S> {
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

    /// Recomputes the bitmap checksums group `group`'s descriptor holds,
    /// then its own checksum.
    pub(crate) fn update_bitmap_checksums(&mut self, group: u32) -> Result<(), Error> {
        let Some(seed) = self.sb.csum_seed else {
            return Ok(());
        };
        let g = self.group(group)?;
        let block_sum = if g.flags & BG_BLOCK_UNINIT == 0 {
            let bitmap = self.read_block(g.block_bitmap)?;
            Some(crc32c(
                seed,
                &bitmap[..self.sb.blocks_per_group as usize / 8],
            ))
        } else {
            None
        };
        let inode_sum = if g.flags & BG_INODE_UNINIT == 0 {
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

    fn group_first_block(&self, group: u32) -> u64 {
        self.sb.first_data_block as u64 + group as u64 * self.sb.blocks_per_group as u64
    }

    /// The blocks group `group` has: all but the last have
    /// `blocks_per_group`.
    fn group_blocks(&self, group: u32) -> u32 {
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
    fn initial_block_bitmap(&self, group: u32, g: &Group) -> Vec<u8> {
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

    /// Group `group`'s descriptor with its block bitmap initialized in the
    /// transaction if it was not.
    fn ready_block_bitmap(&mut self, group: u32) -> Result<Group, Error> {
        let mut g = self.group(group)?;
        if g.flags & BG_BLOCK_UNINIT != 0 {
            let bitmap = self.initial_block_bitmap(group, &g);
            self.block_new(g.block_bitmap)?.copy_from_slice(&bitmap);
            g.flags &= !BG_BLOCK_UNINIT;
            self.put_group(group, &g)?;
        }
        Ok(g)
    }

    /// Group `group`'s descriptor with its inode bitmap initialized in the
    /// transaction if it was not.
    fn ready_inode_bitmap(&mut self, group: u32) -> Result<Group, Error> {
        let mut g = self.group(group)?;
        if g.flags & BG_INODE_UNINIT != 0 {
            let mut bitmap = alloc::vec![0u8; self.sb.block_size as usize];
            set_padding(&mut bitmap, self.sb.inodes_per_group as usize);
            self.block_new(g.inode_bitmap)?.copy_from_slice(&bitmap);
            g.flags &= !BG_INODE_UNINIT;
            g.itable_unused = self.sb.inodes_per_group;
            self.put_group(group, &g)?;
        }
        Ok(g)
    }

    /// The blocks freed by transactions that have not committed.
    pub(crate) fn uncommitted_blocks(&self) -> u64 {
        self.uncommitted_frees().map(|runs| runs.blocks).sum()
    }

    /// The runs of blocks freed by transactions that have not committed:
    /// the running one, and the one being committed, if any.
    fn uncommitted_frees(&self) -> impl Iterator<Item = &Runs> {
        let state = self.state.as_ref();
        let running = state.map(|state| &state.freed);
        let committing = state.and_then(|state| state.committing_freed());
        running.into_iter().chain(committing)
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

    /// Takes the first free run in group `group` at or after index `from`,
    /// up to `want` blocks, skipping blocks freed by transactions that have
    /// not committed.
    fn take_run(&mut self, group: u32, from: u32, want: u64) -> Result<Option<(u64, u64)>, Error> {
        let g = self.ready_block_bitmap(group)?;
        let first = self.group_first_block(group);
        let blocks = self.group_blocks(group) as usize;
        let found = {
            let bitmap = self.read_block(g.block_bitmap)?;
            let mut index = from as usize;
            let mut found = None;
            while index < blocks {
                if index.is_multiple_of(8) && bitmap[index / 8] == 0xFF {
                    index += 8;
                    continue;
                }
                if bit(&bitmap, index) {
                    index += 1;
                    continue;
                }
                let block = first + index as u64;
                if let Some(end) = self.freed_until(block) {
                    index = (end - first) as usize;
                    continue;
                }
                let limit = self.next_freed(block).min(first + blocks as u64);
                let mut len = 1;
                while len < want && block + len < limit && !bit(&bitmap, index + len as usize) {
                    len += 1;
                }
                found = Some((block, len));
                break;
            }
            found
        };
        let Some((start, len)) = found else {
            return Ok(None);
        };
        let bitmap = self.block_mut(g.block_bitmap)?;
        for b in start..start + len {
            set_bit(bitmap, (b - first) as usize, true);
        }
        let mut g = self.group(group)?;
        g.free_blocks = g
            .free_blocks
            .checked_sub(len as u32)
            .ok_or(Error::Corrupt("group free block count"))?;
        self.put_group(group, &g)?;
        self.free_blocks -= len;
        Ok(Some((start, len)))
    }

    /// Allocates a run of up to `want` blocks, at least one: the first
    /// free one at or after `goal` in its group, else the first free one of
    /// the next groups with any. `NoSpace` when there is none.
    pub(crate) fn alloc_blocks(&mut self, goal: u64, want: u64) -> Result<(u64, u64), Error> {
        self.may_allocate()?;
        let want = want.max(1);
        let goal = goal.clamp(self.sb.first_data_block as u64, self.sb.blocks_count - 1);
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

    /// Frees blocks `start..start + len`, which must be in use. They stay
    /// out of reach of the allocator until the transaction has committed,
    /// and any copy of them in the transaction is dropped.
    pub(crate) fn free_blocks(&mut self, start: u64, len: u64) -> Result<(), Error> {
        if len == 0 {
            return Ok(());
        }
        let end = start
            .checked_add(len)
            .ok_or(Error::Corrupt("block range"))?;
        if start <= self.sb.first_data_block as u64 || end > self.sb.blocks_count {
            return Err(Error::Corrupt("block range"));
        }
        let mut at = start;
        while at < end {
            let group = self.group_of(at);
            let first = self.group_first_block(group);
            let stop = end.min(first + self.group_blocks(group) as u64);
            let g = self.ready_block_bitmap(group)?;
            let bitmap = self.block_mut(g.block_bitmap)?;
            for b in at..stop {
                let index = (b - first) as usize;
                if !bit(bitmap, index) {
                    return Err(Error::Corrupt("freeing a free block"));
                }
                set_bit(bitmap, index, false);
            }
            let mut g = self.group(group)?;
            g.free_blocks += (stop - at) as u32;
            self.put_group(group, &g)?;
            at = stop;
        }
        self.free_blocks += len;
        self.verified.forget(start, len);
        let state = self.state()?;
        let stale: Vec<u64> = state
            .txn
            .blocks
            .range(start..end)
            .map(|(&b, _)| b)
            .collect();
        for block in stale {
            state.txn.blocks.remove(&block);
            state.txn.leaves.remove(&block);
        }
        state.freed.insert(start, len);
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
            let g = self.ready_inode_bitmap(group)?;
            let index = {
                let bitmap = self.read_block(g.inode_bitmap)?;
                first_clear(&bitmap[..(ipg as usize).div_ceil(8)]).filter(|&i| i < ipg as usize)
            };
            let Some(index) = index else {
                continue;
            };
            let ino = group * ipg + index as u32 + 1;
            if ino < self.sb.first_ino {
                return Err(Error::Corrupt("reserved inode free"));
            }
            set_bit(self.block_mut(g.inode_bitmap)?, index, true);
            // An inode in a group makes its blocks worth tracking too.
            self.ready_block_bitmap(group)?;
            let mut g = self.group(group)?;
            g.free_inodes -= 1;
            if dir {
                g.used_dirs += 1;
            }
            let unused_from = ipg - g.itable_unused;
            if index as u32 >= unused_from {
                g.itable_unused = ipg - index as u32 - 1;
            }
            self.put_group(group, &g)?;
            self.free_inodes -= 1;
            return Ok(ino);
        }
        Err(Error::NoSpace)
    }

    /// Frees inode `ino`, a directory if `dir`.
    pub(crate) fn free_inode(&mut self, ino: u32, dir: bool) -> Result<(), Error> {
        let ipg = self.sb.inodes_per_group;
        let group = (ino - 1) / ipg;
        let index = ((ino - 1) % ipg) as usize;
        let g = self.ready_inode_bitmap(group)?;
        let bitmap = self.block_mut(g.inode_bitmap)?;
        if !bit(bitmap, index) {
            return Err(Error::Corrupt("freeing a free inode"));
        }
        set_bit(bitmap, index, false);
        let mut g = self.group(group)?;
        g.free_inodes += 1;
        if dir {
            g.used_dirs = g.used_dirs.saturating_sub(1);
        }
        self.put_group(group, &g)?;
        self.free_inodes += 1;
        Ok(())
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
