//! Growing a mounted filesystem.
//!
//! It grows in steps: first the last group to its full size, then a few groups
//! at a time, those that one descriptor block and one flex group have. The
//! blocks of new groups lie past the end of the filesystem, so what they have
//! to hold is written there before anybody can look ([`Growth::write`]). One
//! transaction then adds their descriptors and makes the superblock count them
//! ([`Filesystem::grow`]): after a power cut the filesystem has the size of
//! before the step or of after it, and is whole at both. The backups of the
//! superblock and of the descriptors follow at the end
//! ([`Filesystem::update_backups`]).
//!
//! New descriptors go behind the others. When their block is full the next one
//! is the first of those that the resize inode keeps for this in each group
//! with a backup, or with `meta_bg` a block of the new groups.

use alloc::vec::Vec;
use core::ops::Range;

use super::bitmap::set_bits;
use super::{ERROR_FS, STATE_AT};
use crate::crc::crc32c;
use crate::inode::Inode;
use crate::superblock::{
    self, desc_checksum, Group, GroupCsum, Superblock, BG_BLOCK_UNINIT, BG_INODE_UNINIT,
    COMPAT_RESIZE_INODE, DESC_CHECKSUM_AT,
};
use crate::{le16, le32, set16, set32, BlockDevice, BlockSource, Error, Filesystem, InodeTable};

/// The inode that has the blocks kept for descriptors.
const RESIZE_INODE: u32 = 7;
/// Where in its block map the only block is that it uses: the one of the
/// blocks that each hold where the copies of one descriptor block go.
const DOUBLE_INDIRECT_AT: usize = 13 * 4;
/// The blocks that a step changes beside those that the resize inode keeps: the
/// superblock, a block of descriptors, a bitmap, and that inode with its map.
const OTHER_BLOCKS: usize = 8;
/// How many blocks of backups [`Filesystem::update_backups`] writes at least
/// before it lets others go on.
const BACKUPS_AT_ONCE: usize = 64;

/// A step on the way to a larger filesystem, from [`Filesystem::next_growth`].
pub struct Growth {
    /// The blocks that the filesystem has before.
    from: u64,
    /// Its superblock after. Only the numbers that grow are taken from it.
    next: Superblock,
    /// The new groups, from the first on, and their descriptors as they are on
    /// the disk. Without any the last group gets longer.
    groups: Vec<Group>,
    descriptors: Vec<u8>,
    /// What to write past the old end, by block.
    writes: Vec<(u64, Vec<u8>)>,
    /// The blocks there that have to be zeros.
    zeros: Vec<Range<u64>>,
}

impl Growth {
    /// The blocks that the filesystem has after the step.
    pub fn size(&self) -> u64 {
        self.next.blocks_count
    }

    /// How many blocks the transaction of the step changes at most.
    pub fn blocks(&self) -> usize {
        let has_super = |group: u32| self.next.has_super(group.into());
        match self.groups_of().any(has_super) {
            true => self.next.reserved_gdt_blocks as usize + OTHER_BLOCKS,
            false => OTHER_BLOCKS,
        }
    }

    /// Writes to `device` what the new groups have to hold, and returns once
    /// that is durable. Nobody has to keep others from the filesystem
    /// meanwhile, as none of it is part of it yet.
    pub fn write(&self, device: &impl BlockDevice) -> Result<(), Error> {
        if self.groups.is_empty() {
            return Ok(());
        }
        let shift = self.next.block_shift;
        let runs: Vec<_> = self
            .zeros
            .iter()
            .filter(|run| !run.is_empty())
            .map(|run| (run.start << shift, (run.end - run.start) << shift))
            .collect();
        device.zero(&runs)?;
        let writes = self.writes.iter();
        let writes: Vec<_> = writes
            .map(|(block, bytes)| (block << shift, &bytes[..]))
            .collect();
        device.write(&writes)?;
        device.flush()
    }
}

/// The backups that [`Filesystem::update_backups`] still has to write.
#[derive(Clone, Debug)]
pub struct Backups {
    /// The next group to look at.
    group: u32,
    /// The descriptor blocks that changed.
    changed: Range<u32>,
}

/// Hands out the free blocks of new groups one run after the other. A run goes
/// on from one group into the next if that begins with none of its own blocks.
struct Free<'a> {
    sb: &'a Superblock,
    next: u64,
    end: u64,
}

impl Free<'_> {
    fn take(&mut self, len: u64) -> Option<u64> {
        let sb = self.sb;
        while self.next < self.end {
            let group = sb.group_of(self.next);
            let behind_head = sb.first_block_of(group) + sb.head_blocks(group);
            self.next = self.next.max(behind_head);
            let run_end = (group + 1..sb.groups)
                .find(|&group| sb.head_blocks(group) != 0)
                .map_or(self.end, |group| sb.first_block_of(group).min(self.end));
            if self.next + len <= run_end {
                let start = self.next;
                self.next += len;
                return Some(start);
            }
            self.next = run_end.max(self.next);
        }
        None
    }
}

/// Where new groups have their block bitmap, inode bitmap and inode table.
type Tables = [u64; 3];

/// The tables of `groups`, the last ones of `sb`: those of one kind together,
/// from the first free block on, as `mke2fs` places them in a flex group.
fn tables_together(sb: &Superblock, groups: Range<u32>) -> Option<Vec<Tables>> {
    let mut free = Free {
        sb,
        next: sb.first_block_of(groups.start),
        end: sb.blocks_count,
    };
    let mut tables = alloc::vec![[0; 3]; groups.len()];
    for (kind, len) in [1, 1, sb.inode_table_blocks()].into_iter().enumerate() {
        for of_group in &mut tables {
            of_group[kind] = free.take(len)?;
        }
    }
    Some(tables)
}

/// The tables of `groups`, each in the group itself.
fn tables_apart(sb: &Superblock, groups: Range<u32>) -> Vec<Tables> {
    let tables = groups.map(|group| {
        let start = sb.first_block_of(group) + sb.head_blocks(group);
        [start, start + 1, start + 2]
    });
    tables.collect()
}

/// `blocks` as they are counted within the group that has the blocks `group`,
/// as far as they lie in it.
fn within(blocks: Range<u64>, group: &Range<u64>) -> Range<usize> {
    let start = blocks.start.clamp(group.start, group.end);
    let end = blocks.end.clamp(start, group.end);
    (start - group.start) as usize..(end - group.start) as usize
}

/// Group `group` of `sb` as it is on the disk, whose bitmaps have the checksums
/// `sums`.
fn descriptor(sb: &Superblock, group: u32, g: &Group, sums: [u32; 2]) -> Vec<u8> {
    let mut d = alloc::vec![0; sb.desc_size as usize];
    let places = [g.block_bitmap, g.inode_bitmap, g.inode_table];
    for (at, place) in places.into_iter().enumerate() {
        set32(&mut d, 4 * at, place as u32);
        if sb.desc_size >= 64 {
            set32(&mut d, 0x20 + 4 * at, (place >> 32) as u32);
        }
    }
    let [block_sum, inode_sum] = sums;
    let halves = [
        (0x0C, 0x2C, g.free_blocks),
        (0x0E, 0x2E, g.free_inodes),
        (0x18, 0x38, block_sum),
        (0x1A, 0x3A, inode_sum),
        (0x1C, 0x32, g.itable_unused),
    ];
    for (low, high, value) in halves {
        set16(&mut d, low, value as u16);
        if sb.desc_size >= 64 {
            set16(&mut d, high, (value >> 16) as u16);
        }
    }
    set16(&mut d, 0x12, g.flags);
    if let Some(sum) = desc_checksum(sb, group, &d) {
        set16(&mut d, DESC_CHECKSUM_AT, sum);
    }
    d
}

impl Superblock {
    pub(crate) fn first_block_of(&self, group: u32) -> u64 {
        u64::from(self.first_data_block) + u64::from(group) * u64::from(self.blocks_per_group)
    }

    fn group_of(&self, block: u64) -> u32 {
        ((block - u64::from(self.first_data_block)) / u64::from(self.blocks_per_group)) as u32
    }

    fn per_descriptor_block(&self) -> u32 {
        self.block_size / self.desc_size
    }

    /// The blocks that `group` has.
    fn blocks_of(&self, group: u32) -> Range<u64> {
        let start = self.first_block_of(group);
        start
            ..self
                .blocks_count
                .min(start + u64::from(self.blocks_per_group))
    }

    /// How many groups after the first have a copy of the superblock, of those
    /// before `groups`.
    fn backups_before(&self, groups: u32) -> usize {
        let backups = (1..groups).filter(|&group| self.has_super(group.into()));
        backups.count()
    }

    /// The superblock once it has `blocks` blocks, which add groups or make the
    /// last one longer.
    fn grown_to(&self, blocks: u64) -> Self {
        let mut next = self.clone();
        let added = blocks - self.blocks_count;
        next.blocks_count = blocks;
        next.groups = self.group_of(blocks - 1) + 1;
        next.inodes_count = next.groups * self.inodes_per_group;
        // As large a part of the new blocks as of the others.
        let reserved = u128::from(self.reserved_blocks) * u128::from(added);
        next.reserved_blocks += reserved.div_ceil(self.blocks_count.into()) as u64;
        if self.first_meta_bg.is_none() {
            let descriptors = |sb: &Self| sb.groups.div_ceil(self.per_descriptor_block());
            next.reserved_gdt_blocks -= descriptors(&next) - descriptors(self);
        }
        next
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Whether the superblock says that the filesystem has errors.
    pub fn has_errors(&self) -> Result<bool, Error> {
        let (block, at) = self.superblock_place();
        Ok(le16(&self.read_block(block)?, at + STATE_AT) & ERROR_FS != 0)
    }

    /// The size that the filesystem gets if it is to have `blocks` blocks: a
    /// last group too short for its own tables is left out. `Invalid` for one
    /// smaller than it is or larger than its numbers can be, and `Unsupported`
    /// if it cannot grow, or not as far.
    fn size_to_grow_to(&self, blocks: u64) -> Result<u64, Error> {
        let sb = &self.sb;
        if sb.backup_bgs.is_some() {
            return Err(Error::Unsupported("sparse_super2 in a resize"));
        }
        let has_reserve = sb.compat & COMPAT_RESIZE_INODE != 0;
        if has_reserve && sb.first_meta_bg.is_some() || !has_reserve && sb.reserved_gdt_blocks != 0
        {
            return Err(Error::Corrupt("blocks reserved for group descriptors"));
        }
        let most = if sb.is_64bit {
            1 << 48
        } else {
            u32::MAX.into()
        };
        if blocks < sb.blocks_count || blocks > most {
            return Err(Error::Invalid);
        }
        let per_group = u64::from(sb.blocks_per_group);
        let last = (blocks - 1 - u64::from(sb.first_data_block)) / per_group;
        if (last + 1) * u64::from(sb.inodes_per_group) > u32::MAX.into() {
            return Err(Error::Invalid);
        }
        let last = last as u32;
        let is_too_short = || {
            let least = sb.head_blocks(last) + 2 + sb.inode_table_blocks() + 1;
            sb.first_block_of(last) + least >= blocks
        };
        let (blocks, groups) = match last >= sb.groups && is_too_short() {
            true => (sb.first_block_of(last), last),
            false => (blocks, last + 1),
        };
        if sb.first_meta_bg.is_none() {
            let descriptors = |groups: u32| groups.div_ceil(sb.per_descriptor_block());
            if descriptors(groups) > descriptors(sb.groups) + sb.reserved_gdt_blocks {
                return Err(Error::Unsupported("more group descriptors than have room"));
            }
        }
        let is_journaled = self.running_sequence().is_some();
        let most = 2 * self.transaction_limit();
        if is_journaled && sb.reserved_gdt_blocks as usize + OTHER_BLOCKS > most {
            return Err(Error::Unsupported("a resize with so short a journal"));
        }
        // One block of the resize inode names the copies of another.
        if has_reserve && sb.backups_before(groups) > sb.block_size as usize / 4 {
            return Err(Error::Unsupported("resize_inode with as many backups"));
        }
        Ok(blocks)
    }

    /// The next step for the filesystem to get `blocks` blocks, or `None` if it
    /// has them. A last group that would be too short for its own tables is left
    /// out. Fails with `Invalid` for a size that is smaller, and with
    /// `Unsupported` if the filesystem cannot grow so far, before the first
    /// step.
    ///
    /// Only one caller at a time may grow the filesystem.
    pub fn next_growth(&self, blocks: u64) -> Result<Option<Growth>, Error> {
        let sb = &self.sb;
        let blocks = self.size_to_grow_to(blocks)?;
        if blocks == sb.blocks_count {
            return Ok(None);
        }
        let full = sb.first_block_of(sb.groups);
        if sb.blocks_count < full {
            return Ok(Some(Growth {
                from: sb.blocks_count,
                next: sb.grown_to(blocks.min(full)),
                groups: Vec::new(),
                descriptors: Vec::new(),
                writes: Vec::new(),
                zeros: Vec::new(),
            }));
        }
        let boundary = |of: u32| (sb.groups / of + 1).saturating_mul(of);
        let end = match sb.groups_per_flex {
            1 => boundary(sb.per_descriptor_block()),
            flex => boundary(flex).min(boundary(sb.per_descriptor_block())),
        };
        let next = sb.grown_to(blocks.min(sb.first_block_of(end)));
        self.with_groups(next).map(Some)
    }

    /// The step that adds the groups that `next` has more.
    fn with_groups(&self, next: Superblock) -> Result<Growth, Error> {
        let sb = &self.sb;
        let new = sb.groups..next.groups;
        let together = (sb.groups_per_flex > 1).then(|| tables_together(&next, new.clone()));
        let together = together.flatten();
        let tables = together.unwrap_or_else(|| tables_apart(&next, new.clone()));
        let is_summed = sb.group_csum != GroupCsum::None;
        let table_blocks = sb.inode_table_blocks();
        let mut step = Growth {
            from: sb.blocks_count,
            next,
            groups: Vec::new(),
            descriptors: Vec::new(),
            writes: Vec::new(),
            zeros: Vec::new(),
        };
        let next = &step.next;
        for (group, &[block_bitmap, inode_bitmap, inode_table]) in new.clone().zip(&tables) {
            let blocks = next.blocks_of(group);
            let head = next.head_blocks(group) as usize;
            let mut bitmap = alloc::vec![0; next.block_size as usize];
            let mut free = blocks.end - blocks.start - head as u64;
            set_bits(&mut bitmap, 0..head, true);
            // Whether nothing but what its own descriptor names is taken.
            let mut is_plain = true;
            for (of, places) in new.clone().zip(&tables) {
                let lens = [1, 1, table_blocks];
                for (&start, len) in places.iter().zip(lens) {
                    let taken = within(start..start + len, &blocks);
                    free -= taken.len() as u64;
                    is_plain &= taken.is_empty() || of == group;
                    set_bits(&mut bitmap, taken, true);
                }
            }
            let len = (blocks.end - blocks.start) as usize;
            set_bits(&mut bitmap, len..next.block_size as usize * 8, true);
            let mut sums = [0; 2];
            let mut flags = 0;
            if is_summed {
                flags |= BG_INODE_UNINIT;
            } else {
                let mut inodes = alloc::vec![0; next.block_size as usize];
                let end = inodes.len() * 8;
                set_bits(&mut inodes, next.inodes_per_group as usize..end, true);
                step.writes.push((inode_bitmap, inodes));
                step.zeros.push(inode_table..inode_table + table_blocks);
            }
            // The last group of a filesystem has a bitmap in any case.
            if is_summed && is_plain && group + 1 != new.end {
                flags |= BG_BLOCK_UNINIT;
            } else {
                if let Some(seed) = next.csum_seed {
                    sums[0] = crc32c(seed, &bitmap[..next.blocks_per_group as usize / 8]);
                }
                step.writes.push((block_bitmap, bitmap));
            }
            let g = Group {
                block_bitmap,
                inode_bitmap,
                inode_table,
                flags,
                free_blocks: free as u32,
                free_inodes: next.inodes_per_group,
                used_dirs: 0,
                itable_unused: if is_summed { next.inodes_per_group } else { 0 },
            };
            step.descriptors.extend(descriptor(next, group, &g, sums));
            step.groups.push(g);
        }
        self.fill_heads(new, &mut step)?;
        Ok(step)
    }

    /// Adds to `step` what the groups `new` begin with: superblocks as the
    /// others are, and descriptors.
    fn fill_heads(&self, new: Range<u32>, step: &mut Growth) -> Result<(), Error> {
        let next = &step.next;
        let per_block = next.per_descriptor_block();
        let changed = new.start / per_block;
        let mut last = match new.start.is_multiple_of(per_block) {
            true => alloc::vec![0; next.block_size as usize],
            false => self.read_block(self.sb.gdt_block(changed))?.to_vec(),
        };
        let at = (new.start % per_block * next.desc_size) as usize;
        last[at..at + step.descriptors.len()].copy_from_slice(&step.descriptors);
        for group in new {
            let mut at = next.first_block_of(group);
            let has_super = next.has_super(group.into());
            if has_super {
                step.writes.push((at, self.superblock_for(group)?));
                at += 1;
            }
            for index in next.descriptors_in(group) {
                let bytes = match index == changed {
                    true => last.clone(),
                    false => self.read_block(next.gdt_block(index))?.to_vec(),
                };
                step.writes.push((at, bytes));
                at += 1;
            }
            if has_super {
                let reserved = u64::from(next.reserved_gdt_blocks);
                step.zeros.push(at..at + reserved);
            }
        }
        Ok(())
    }

    /// The block with the copy of the superblock that `group` begins with.
    fn superblock_for(&self, group: u32) -> Result<Vec<u8>, Error> {
        let (block, at) = self.superblock_place();
        let mut copy = alloc::vec![0; self.sb.block_size as usize];
        let sb = &mut copy[..superblock::LEN];
        sb.copy_from_slice(&self.read_block(block)?[at..at + superblock::LEN]);
        set16(sb, 0x5A, group as u16);
        if self.sb.csum_seed.is_some() {
            let sum = crc32c(!0, &sb[..superblock::CHECKSUM_AT]);
            set32(sb, superblock::CHECKSUM_AT, sum);
        }
        Ok(copy)
    }

    /// Takes `step`, whose [`Growth::write`] has returned, into the running
    /// transaction. The filesystem has the new blocks and inodes from here on.
    /// If it fails nothing has changed. `Invalid` if the filesystem has another
    /// size than when the step was made, and `NoSpace` if the journal has no
    /// room for it before the next commit.
    pub fn grow(&mut self, step: &Growth) -> Result<(), Error> {
        if self.sb.blocks_count != step.from {
            return Err(Error::Invalid);
        }
        self.state()?;
        if !self.has_place_for(step.blocks()) {
            return Err(Error::NoSpace);
        }
        self.own_block(self.superblock_place().0)?;
        match step.groups.is_empty() {
            true => self.lengthen_last_group(step.size())?,
            false => self.add_groups(step)?,
        }
        let (sb, next) = (&mut self.sb, &step.next);
        sb.blocks_count = next.blocks_count;
        sb.groups = next.groups;
        sb.inodes_count = next.inodes_count;
        sb.reserved_blocks = next.reserved_blocks;
        sb.reserved_gdt_blocks = next.reserved_gdt_blocks;
        let own: u64 = step.groups_of().map(|group| next.own_blocks(group)).sum();
        self.own_blocks += own;
        let is_64bit = next.is_64bit;
        self.state()?.grown = true;
        let sb = self.sb_mut()?;
        set32(sb, 0x00, next.inodes_count);
        let wide = [
            (0x04, 0x150, next.blocks_count),
            (0x08, 0x154, next.reserved_blocks),
        ];
        for (low, high, value) in wide {
            set32(sb, low, value as u32);
            if is_64bit {
                set32(sb, high, (value >> 32) as u32);
            }
        }
        set16(sb, 0xCE, next.reserved_gdt_blocks as u16);
        // `s_overhead_clusters`, or 0 if nobody has counted them.
        let overhead = le32(sb, 0x248);
        if overhead != 0 {
            set32(sb, 0x248, overhead.saturating_add(own as u32));
        }
        Ok(())
    }

    /// Makes the last group so long that the filesystem has `blocks` blocks,
    /// but for the superblock.
    fn lengthen_last_group(&mut self, blocks: u64) -> Result<(), Error> {
        let group = self.sb.groups - 1;
        let g = self.ready_block_bitmap(group)?;
        let mut g = g.ok_or(Error::Corrupt("block bitmap"))?;
        let first = self.sb.first_block_of(group);
        let new = (self.sb.blocks_count - first) as usize..(blocks - first) as usize;
        g.free_blocks += new.len() as u32;
        self.ready_group(group, &g)?;
        self.own_block(g.block_bitmap)?;
        self.free_blocks += new.len() as u64;
        set_bits(self.block_mut(g.block_bitmap)?, new, false);
        self.put_group(group, &g)?;
        self.has_more_free(group);
        Ok(())
    }

    /// Adds the groups of `step`, but for the superblock.
    fn add_groups(&mut self, step: &Growth) -> Result<(), Error> {
        let next = &step.next;
        let start = self.sb.groups;
        let per_block = next.per_descriptor_block();
        let block = next.gdt_block(start / per_block);
        // One of the new groups has it, which `step` has written.
        let is_written = block >= step.from;
        if !is_written {
            self.own_block(block)?;
        }
        let room = self.inode_tables.try_reserve(step.groups.len());
        room.map_err(|_| Error::NoMemory)?;
        self.state()?.longest.make_room(step.groups.len())?;
        if next.reserved_gdt_blocks != 0 || self.sb.reserved_gdt_blocks != 0 {
            self.change_reserve(step)?;
        }
        if !is_written {
            let at = (start % per_block * next.desc_size) as usize;
            let descriptors = &mut self.block_mut(block)?[at..];
            descriptors[..step.descriptors.len()].copy_from_slice(&step.descriptors);
        }
        for g in &step.groups {
            self.inode_tables.push(InodeTable {
                start: g.inode_table << next.block_shift,
                used: g.inodes_used(next),
            });
            self.free_blocks += u64::from(g.free_blocks);
            self.free_inodes += g.free_inodes;
        }
        self.state()?.longest.grow(next.groups);
        Ok(())
    }

    /// Has the resize inode give up the block that `step` needs for
    /// descriptors, if it does, with its copies, and take the blocks that the
    /// new groups keep. Changes nothing if it fails.
    fn change_reserve(&mut self, step: &Growth) -> Result<(), Error> {
        const WRONG: Error = Error::Corrupt("resize inode");
        let next = &step.next;
        let start = self.sb.groups;
        let first_block = u64::from(next.first_data_block) + 1;
        let per_block = next.per_descriptor_block();
        let reserve = |sb: &Superblock| {
            let used = sb.groups.div_ceil(per_block);
            used..used + sb.reserved_gdt_blocks
        };
        let (old, kept) = (reserve(&self.sb), reserve(next));
        let backups: Vec<u32> = (step.groups_of())
            .filter(|&group| next.has_super(group.into()))
            .collect();
        if backups.is_empty() && old == kept {
            return Ok(());
        }
        let mut inode: Inode = self.read_inode(RESIZE_INODE, true)?;
        let map = u64::from(le32(&inode.block, DOUBLE_INDIRECT_AT));
        if map == 0 || map >= step.from {
            return Err(WRONG);
        }
        // All that can go wrong comes first.
        self.own_block(map)?;
        self.ready_inode(RESIZE_INODE)?;
        let listed: Vec<u32> = (1..start)
            .filter(|&group| next.has_super(group.into()))
            .collect();
        let changed = if backups.is_empty() {
            old.start..kept.start
        } else {
            old.clone()
        };
        let per_map = next.block_size / 4;
        for index in changed.clone() {
            let block = first_block + u64::from(index);
            let named = le32(self.block_mut(map)?, (index % per_map) as usize * 4);
            self.own_block(block)?;
            let copies = self.block_mut(block)?;
            let is_listed = |(at, &group): (usize, &u32)| {
                let copy = next.first_block_of(group) + 1 + u64::from(index);
                u64::from(le32(copies, at * 4)) == copy
            };
            if u64::from(named) != block || !listed.iter().enumerate().all(is_listed) {
                return Err(WRONG);
            }
        }
        let given = (kept.start - old.start) as usize * (listed.len() + 1);
        let taken = kept.len() * backups.len();
        let per_block = self.sectors_per_block();
        inode.blocks = inode
            .blocks
            .checked_sub(given as u64 * per_block)
            .ok_or(WRONG)?;
        inode.blocks += taken as u64 * per_block;
        self.write_inode(&inode)?;
        for index in old.start..kept.start {
            set32(self.block_mut(map)?, (index % per_map) as usize * 4, 0);
            self.block_mut(first_block + u64::from(index))?.fill(0);
        }
        for index in kept.filter(|_| !backups.is_empty()) {
            let copies = self.block_mut(first_block + u64::from(index))?;
            for (at, &group) in backups.iter().enumerate() {
                let copy = next.first_block_of(group) + 1 + u64::from(index);
                set32(copies, (listed.len() + at) * 4, copy as u32);
            }
        }
        Ok(())
    }

    /// The backups that a filesystem that had `blocks` blocks lacks, once it
    /// has grown.
    pub fn backups_since(&self, blocks: u64) -> Backups {
        let per_block = self.sb.per_descriptor_block();
        let last = self.sb.group_of(blocks - 1);
        Backups {
            group: 1,
            changed: last / per_block..self.sb.groups.div_ceil(per_block),
        }
    }

    /// Brings some of the backups of the superblock and the descriptors up to
    /// date in the running transaction. Returns whether there are more.
    pub fn update_backups(&mut self, backups: &mut Backups) -> Result<bool, Error> {
        let mut written = 0;
        while backups.group < self.sb.groups && written < BACKUPS_AT_ONCE {
            let group = backups.group;
            let mut at = self.sb.first_block_of(group);
            if self.sb.has_super(group.into()) {
                let copy = self.superblock_for(group)?;
                self.block_new(at)?.copy_from_slice(&copy);
                at += 1;
                written += 1;
            }
            let has = self.sb.descriptors_in(group);
            for index in has.clone().filter(|index| backups.changed.contains(index)) {
                let (from, to) = (self.sb.gdt_block(index), at + u64::from(index - has.start));
                if from != to {
                    let copy = self.read_block(from)?.to_vec();
                    self.block_new(to)?.copy_from_slice(&copy);
                    written += 1;
                }
            }
            backups.group += 1;
        }
        Ok(backups.group < self.sb.groups)
    }
}

impl Growth {
    /// The numbers of the groups that the step adds.
    fn groups_of(&self) -> Range<u32> {
        self.next.groups - self.groups.len() as u32..self.next.groups
    }
}
