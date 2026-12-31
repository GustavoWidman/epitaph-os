//! The superblock and the group descriptors.

use core::ops::Range;

use crate::crc::{crc16, crc32c};
use crate::{le16, le32, BlockSource, Error, Filesystem, Options};

/// The blocks of an inode table that are read together, a power of two, from
/// a multiple of it on.
const INODE_BLOCKS: u64 = 32;
/// Byte offset and length of the primary superblock.
pub(crate) const OFFSET: u64 = 1024;
pub(crate) const LEN: usize = 1024;
pub(crate) const MAGIC: u16 = 0xEF53;
/// Offset of `s_checksum`, the last field.
pub(crate) const CHECKSUM_AT: usize = 0x3FC;

pub(crate) const COMPAT_HAS_JOURNAL: u32 = 0x4;
pub(crate) const COMPAT_DIR_INDEX: u32 = 0x20;
pub(crate) const COMPAT_RESIZE_INODE: u32 = 0x10;
pub(crate) const COMPAT_SPARSE_SUPER2: u32 = 0x200;
pub(crate) const COMPAT_STABLE_INODES: u32 = 0x800;

pub(crate) const INCOMPAT_FILETYPE: u32 = 0x2;
pub(crate) const INCOMPAT_RECOVER: u32 = 0x4;
pub(crate) const INCOMPAT_META_BG: u32 = 0x10;
pub(crate) const INCOMPAT_EXTENTS: u32 = 0x40;
pub(crate) const INCOMPAT_64BIT: u32 = 0x80;
pub(crate) const INCOMPAT_MMP: u32 = 0x100;
pub(crate) const INCOMPAT_FLEX_BG: u32 = 0x200;
pub(crate) const INCOMPAT_CSUM_SEED: u32 = 0x2000;
pub(crate) const INCOMPAT_LARGEDIR: u32 = 0x4000;
pub(crate) const INCOMPAT_INLINE_DATA: u32 = 0x8000;

pub(crate) const RO_COMPAT_SPARSE_SUPER: u32 = 0x1;
pub(crate) const RO_COMPAT_HUGE_FILE: u32 = 0x8;
pub(crate) const RO_COMPAT_GDT_CSUM: u32 = 0x10;
pub(crate) const RO_COMPAT_BIGALLOC: u32 = 0x200;
pub(crate) const RO_COMPAT_METADATA_CSUM: u32 = 0x400;

/// Incompat features the reader handles.
const INCOMPAT_KNOWN: u32 = INCOMPAT_FILETYPE
    | INCOMPAT_RECOVER
    | INCOMPAT_META_BG
    | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT
    | INCOMPAT_MMP
    | INCOMPAT_FLEX_BG
    | INCOMPAT_CSUM_SEED
    | INCOMPAT_LARGEDIR
    | INCOMPAT_INLINE_DATA;

/// Incompat features the reader refuses, by their e2fsprogs names.
const INCOMPAT_REFUSED: [(u32, &str); 6] = [
    (0x1, "compression"),
    (0x8, "journal_dev"),
    (0x400, "ea_inode"),
    (0x1000, "dirdata"),
    (0x10000, "encrypt"),
    (0x20000, "casefold"),
];

/// Ro_compat features a writable open accepts: sparse_super, large_file,
/// btree_dir, huge_file, gdt_csum, dir_nlink, extra_isize, quota,
/// metadata_csum, project and orphan_present.
const RO_COMPAT_KNOWN: u32 =
    0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x100 | 0x400 | 0x2000 | 0x10000;

/// Ro_compat features a writable open refuses by name. A `verity` file
/// keeps its Merkle tree past its end, which no write here may touch.
const RO_COMPAT_REFUSED: [(u32, &str); 5] = [
    (0x80, "snapshot_bitmap"),
    (0x800, "replica"),
    (0x1000, "read-only"),
    (0x4000, "shared_blocks"),
    (0x8000, "verity"),
];

/// How group descriptors are checksummed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GroupCsum {
    None,
    /// `gdt_csum`: CRC-16 over the UUID, the group number and the descriptor.
    Crc16,
    /// `metadata_csum`: the low half of a CRC-32C.
    Crc32c,
}

/// Which way file data takes to the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataMode {
    /// Through the journal, like metadata.
    Journal,
    /// To its place before the metadata that leads to it is committed.
    Ordered,
    /// To its place at any time.
    Writeback,
}

/// What is to come of a filesystem in which damage was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnError {
    /// It goes on.
    Continue,
    /// It takes no changes any more.
    RemountRo,
    /// The machine panics.
    Panic,
}

/// What the superblock asks of whoever mounts the filesystem without saying
/// otherwise, as `tune2fs -o` and `tune2fs -E mount_opts` set it.
#[derive(Clone, Copy, Debug)]
pub struct Defaults {
    pub data: Option<DataMode>,
    /// New files get the group of their directory.
    pub grpid: bool,
    pub discard: bool,
    pub on_error: OnError,
    /// Mount options in text, NUL-padded.
    options: [u8; 64],
}

impl Defaults {
    fn parse(b: &[u8]) -> Self {
        const BSDGROUPS: u32 = 0x2;
        const DISCARD: u32 = 0x400;
        let flags = le32(b, 0x100);
        Self {
            data: match flags & 0x60 {
                0x20 => Some(DataMode::Journal),
                0x40 => Some(DataMode::Ordered),
                0x60 => Some(DataMode::Writeback),
                _ => None,
            },
            grpid: flags & BSDGROUPS != 0,
            discard: flags & DISCARD != 0,
            // As on Linux, whatever is none of them stops the changes.
            on_error: match le16(b, 0x3C) {
                1 => OnError::Continue,
                3 => OnError::Panic,
                _ => OnError::RemountRo,
            },
            options: b[0x200..0x240].try_into().expect("64 bytes"),
        }
    }

    /// The options in text.
    pub fn options(&self) -> &[u8] {
        let end = self.options.iter().position(|&byte| byte == 0);
        &self.options[..end.unwrap_or(self.options.len())]
    }
}

/// The superblock fields the reader uses, checked against each other.
#[derive(Clone, Debug)]
pub(crate) struct Superblock {
    pub block_size: u32,
    /// `block_size == 1 << block_shift`.
    pub block_shift: u32,
    pub blocks_count: u64,
    pub reserved_blocks: u64,
    /// The user and the group that may allocate them, beside root.
    pub reserved_for: (u32, u32),
    pub defaults: Defaults,
    pub first_data_block: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub inodes_count: u32,
    pub inode_size: u32,
    pub desc_size: u32,
    pub groups: u32,
    /// With `meta_bg`, the first descriptor block found in its meta group.
    pub first_meta_bg: Option<u32>,
    /// With `sparse_super2`, the only two groups with backups.
    pub backup_bgs: Option<[u32; 2]>,
    pub sparse_super: bool,
    pub flex_bg: bool,
    /// The groups whose tables lie together, 1 if none do.
    pub groups_per_flex: u32,
    pub is_64bit: bool,
    pub huge_file: bool,
    pub filetype: bool,
    pub dir_index: bool,
    pub inline_data: bool,
    pub largedir: bool,
    pub group_csum: GroupCsum,
    /// With `metadata_csum`, the seed every metadata checksum starts from.
    pub csum_seed: Option<u32>,
    pub uuid: [u8; 16],
    pub label: [u8; 16],
    pub hash_seed: [u32; 4],
    pub unsigned_hash: bool,
    pub needs_recovery: bool,
    pub compat: u32,
    pub incompat: u32,
    pub ro_compat: u32,
    /// The first inode number a file may have; those below are reserved.
    pub first_ino: u32,
    pub reserved_gdt_blocks: u32,
    pub journal_inum: u32,
    pub last_orphan: u32,
    pub def_hash_version: u8,
    pub want_extra_isize: u16,
}

impl Superblock {
    /// Parses the 1024 superblock bytes.
    pub(crate) fn parse(b: &[u8], options: Options) -> Result<Self, Error> {
        if le16(b, 0x38) != MAGIC {
            return Err(Error::Corrupt("superblock magic"));
        }
        let ro_compat = le32(b, 0x64);
        let metadata_csum = ro_compat & RO_COMPAT_METADATA_CSUM != 0;
        if metadata_csum {
            if b[0x175] != 1 {
                return Err(Error::Corrupt("superblock checksum type"));
            }
            if crc32c(!0, &b[..CHECKSUM_AT]) != le32(b, CHECKSUM_AT) {
                return Err(Error::Checksum("superblock"));
            }
        }
        let revision = le32(b, 0x4C);
        if revision > 1 {
            return Err(Error::Unsupported("revision"));
        }
        let dynamic = revision == 1;
        let (compat, incompat, ro_compat) = if dynamic {
            (le32(b, 0x5C), le32(b, 0x60), ro_compat)
        } else {
            (0, 0, 0)
        };
        check_features(incompat, ro_compat, options)?;

        let log_block_size = le32(b, 0x18);
        if log_block_size > 6 {
            return Err(Error::Corrupt("block size"));
        }
        if log_block_size > 2 {
            return Err(Error::Unsupported("block size"));
        }
        let block_shift = 10 + log_block_size;
        let block_size = 1u32 << block_shift;
        if le32(b, 0x1C) != log_block_size {
            return Err(Error::Corrupt("cluster size"));
        }

        let inode_size = if dynamic { le16(b, 0x58) as u32 } else { 128 };
        if inode_size < 128 || !inode_size.is_power_of_two() || inode_size > block_size {
            return Err(Error::Corrupt("inode size"));
        }

        let blocks_per_group = le32(b, 0x20);
        if blocks_per_group == 0
            || blocks_per_group > 8 * block_size
            || le32(b, 0x24) != blocks_per_group
        {
            return Err(Error::Corrupt("blocks per group"));
        }
        let inodes_per_group = le32(b, 0x28);
        let inodes_per_block = block_size / inode_size;
        if inodes_per_group == 0
            || inodes_per_group > 8 * block_size
            || !inodes_per_group.is_multiple_of(inodes_per_block)
        {
            return Err(Error::Corrupt("inodes per group"));
        }

        let is_64bit = incompat & INCOMPAT_64BIT != 0;
        let high = |at: usize| {
            if is_64bit {
                (le32(b, at) as u64) << 32
            } else {
                0
            }
        };
        let blocks_count = le32(b, 0x04) as u64 | high(0x150);
        let reserved_blocks = le32(b, 0x08) as u64 | high(0x154);
        let first_data_block = le32(b, 0x14);
        if first_data_block != (block_size == 1024) as u32
            || blocks_count <= first_data_block as u64
        {
            return Err(Error::Corrupt("first data block"));
        }
        if blocks_count.checked_mul(block_size as u64).is_none() {
            return Err(Error::Corrupt("block count"));
        }
        if reserved_blocks > blocks_count {
            return Err(Error::Corrupt("reserved block count"));
        }
        let groups = (blocks_count - first_data_block as u64).div_ceil(blocks_per_group as u64);
        let inodes_count = le32(b, 0x00);
        if groups.checked_mul(inodes_per_group as u64) != Some(inodes_count as u64) {
            return Err(Error::Corrupt("inode count"));
        }
        // inodes_count is a u32 and every group holds at least one inode.
        let groups = groups as u32;

        let desc_size = if is_64bit { le16(b, 0xFE) as u32 } else { 32 };
        if !desc_size.is_power_of_two()
            || desc_size < 32
            || (is_64bit && desc_size < 64)
            || desc_size > 1024
        {
            return Err(Error::Corrupt("group descriptor size"));
        }
        let gdt_blocks = groups.div_ceil(block_size / desc_size);
        let first_meta_bg = (incompat & INCOMPAT_META_BG != 0).then(|| le32(b, 0x104));
        let plain_gdt_blocks = first_meta_bg.unwrap_or(gdt_blocks);
        if plain_gdt_blocks > gdt_blocks
            || first_data_block as u64 + 1 + plain_gdt_blocks as u64 > blocks_count
        {
            return Err(Error::Corrupt("group descriptor table"));
        }

        let needs_recovery = incompat & INCOMPAT_RECOVER != 0;
        if needs_recovery && compat & COMPAT_HAS_JOURNAL == 0 {
            return Err(Error::Corrupt("needs_recovery without a journal"));
        }

        let group_csum = if metadata_csum {
            GroupCsum::Crc32c
        } else if ro_compat & RO_COMPAT_GDT_CSUM != 0 {
            GroupCsum::Crc16
        } else {
            GroupCsum::None
        };
        let uuid: [u8; 16] = b[0x68..0x78].try_into().unwrap();
        let csum_seed = metadata_csum.then(|| {
            if incompat & INCOMPAT_CSUM_SEED != 0 {
                le32(b, 0x270)
            } else {
                crc32c(!0, &uuid)
            }
        });

        Ok(Self {
            block_size,
            block_shift,
            blocks_count,
            reserved_blocks,
            reserved_for: (le16(b, 0x50).into(), le16(b, 0x52).into()),
            defaults: Defaults::parse(b),
            first_data_block,
            blocks_per_group,
            inodes_per_group,
            inodes_count,
            inode_size,
            desc_size,
            groups,
            first_meta_bg,
            backup_bgs: (compat & COMPAT_SPARSE_SUPER2 != 0)
                .then(|| [le32(b, 0x24C), le32(b, 0x250)]),
            sparse_super: ro_compat & RO_COMPAT_SPARSE_SUPER != 0,
            flex_bg: incompat & INCOMPAT_FLEX_BG != 0,
            groups_per_flex: match incompat & INCOMPAT_FLEX_BG {
                0 => 1,
                _ => 1u32.checked_shl(b[0x174].into()).unwrap_or(1),
            },
            is_64bit,
            huge_file: ro_compat & RO_COMPAT_HUGE_FILE != 0,
            filetype: incompat & INCOMPAT_FILETYPE != 0,
            dir_index: compat & COMPAT_DIR_INDEX != 0,
            inline_data: incompat & INCOMPAT_INLINE_DATA != 0,
            largedir: incompat & INCOMPAT_LARGEDIR != 0,
            group_csum,
            csum_seed,
            uuid,
            label: b[0x78..0x88].try_into().unwrap(),
            hash_seed: core::array::from_fn(|i| le32(b, 0xEC + 4 * i)),
            unsigned_hash: le32(b, 0x160) & 2 != 0,
            needs_recovery,
            compat,
            incompat,
            ro_compat,
            first_ino: if dynamic { le32(b, 0x54) } else { 11 },
            reserved_gdt_blocks: le16(b, 0xCE) as u32,
            journal_inum: le32(b, 0xE0),
            last_orphan: le32(b, 0xE8),
            def_hash_version: b[0xFC],
            want_extra_isize: le16(b, 0x15E),
        })
    }

    /// The block holding descriptor block `index` of the table.
    pub(crate) fn gdt_block(&self, index: u32) -> u64 {
        let first = self.first_data_block as u64;
        match self.first_meta_bg {
            Some(first_meta_bg) if index >= first_meta_bg => {
                // Each meta group keeps its descriptor block in its first
                // group, after that group's superblock backup.
                let group = index as u64 * (self.block_size / self.desc_size) as u64;
                first + group * self.blocks_per_group as u64 + self.has_super(group) as u64
            }
            _ => first + 1 + index as u64,
        }
    }

    /// Whether `group` holds a superblock backup (group 0 holds the primary).
    pub(crate) fn has_super(&self, group: u64) -> bool {
        if group == 0 {
            return true;
        }
        if let Some(backups) = self.backup_bgs {
            return u32::try_from(group).is_ok_and(|group| backups.contains(&group));
        }
        !self.sparse_super || sparse_has_super(group)
    }

    /// The descriptor blocks that `group` holds, itself or as a backup, one
    /// after the other behind its superblock if it has one.
    pub(crate) fn descriptors_in(&self, group: u32) -> Range<u32> {
        let per_block = self.block_size / self.desc_size;
        let index = group / per_block;
        match self.first_meta_bg {
            Some(first) if index >= first => {
                // The first two groups and the last of those that a block
                // describes.
                let within = group % per_block;
                let has_one = within < 2 || within == per_block - 1;
                index..index + u32::from(has_one)
            }
            first if self.has_super(u64::from(group)) => {
                0..first.unwrap_or(self.groups.div_ceil(per_block))
            }
            _ => 0..0,
        }
    }

    /// The blocks that `group` begins with: its superblock, its descriptors and
    /// what is kept for them to grow.
    pub(crate) fn head_blocks(&self, group: u32) -> u64 {
        let has_super = self.has_super(u64::from(group));
        let reserved = match has_super {
            true => self.reserved_gdt_blocks,
            false => 0,
        };
        let descriptors = self.descriptors_in(group).len() as u64;
        u64::from(has_super) + descriptors + u64::from(reserved)
    }

    /// The blocks of `group` that hold no data in any file: those it begins
    /// with, its bitmaps and its inode table.
    pub(crate) fn own_blocks(&self, group: u32) -> u64 {
        self.head_blocks(group) + 2 + self.inode_table_blocks()
    }

    /// Blocks of one group's inode table.
    pub(crate) fn inode_table_blocks(&self) -> u64 {
        self.inodes_per_group as u64 * self.inode_size as u64 / self.block_size as u64
    }
}

/// Whether `group` holds a superblock with `sparse_super`: groups 0 and 1
/// and the powers of 3, 5 and 7.
pub(crate) fn sparse_has_super(group: u64) -> bool {
    let is_power_of = |base: u64| {
        let mut n = group;
        while n.is_multiple_of(base) {
            n /= base;
        }
        n == 1
    };
    group <= 1 || (group % 2 == 1 && [3, 5, 7].into_iter().any(is_power_of))
}

pub(crate) fn check_features(incompat: u32, ro_compat: u32, options: Options) -> Result<(), Error> {
    for (bit, name) in INCOMPAT_REFUSED {
        if incompat & bit != 0 {
            return Err(Error::Unsupported(name));
        }
    }
    if incompat & !INCOMPAT_KNOWN != 0 {
        return Err(Error::Unsupported("unknown incompat feature"));
    }
    if ro_compat & RO_COMPAT_BIGALLOC != 0 {
        return Err(Error::Unsupported("bigalloc"));
    }
    if !options.read_only {
        for (bit, name) in RO_COMPAT_REFUSED {
            if ro_compat & bit != 0 {
                return Err(Error::Unsupported(name));
            }
        }
        if ro_compat & !RO_COMPAT_KNOWN != 0 {
            return Err(Error::Unsupported("unknown ro_compat feature"));
        }
        if incompat & INCOMPAT_MMP != 0 {
            return Err(Error::Unsupported("mmp"));
        }
        if incompat & INCOMPAT_RECOVER != 0 {
            return Err(Error::Unsupported("needs_recovery"));
        }
    }
    Ok(())
}

pub(crate) const BG_INODE_UNINIT: u16 = 0x1;
/// Offset of `bg_checksum` in a group descriptor.
pub(crate) const DESC_CHECKSUM_AT: usize = 0x1E;

pub(crate) const BG_BLOCK_UNINIT: u16 = 0x2;

/// The descriptor fields the reader and the writer use.
#[derive(Clone, Debug)]
pub(crate) struct Group {
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub flags: u16,
    pub free_blocks: u32,
    pub free_inodes: u32,
    pub used_dirs: u32,
    pub itable_unused: u32,
}

impl Group {
    pub(crate) fn check_counts(&self, sb: &Superblock) -> Result<(), Error> {
        if self.free_blocks > sb.blocks_per_group
            || self.free_inodes > sb.inodes_per_group
            || self.itable_unused > sb.inodes_per_group
        {
            return Err(Error::Corrupt("group descriptor counts"));
        }
        Ok(())
    }

    /// How many of the group's inodes, from the first, may be in use. Only
    /// checksummed descriptors' `INODE_UNINIT` flag and unused count are
    /// trusted.
    pub(crate) fn inodes_used(&self, sb: &Superblock) -> u32 {
        if sb.group_csum == GroupCsum::None {
            sb.inodes_per_group
        } else if self.flags & BG_INODE_UNINIT != 0 {
            0
        } else {
            sb.inodes_per_group - self.itable_unused
        }
    }
}

/// The blocks of `table` that are read with `block`, one of them.
pub(crate) fn read_with(block: u64, table: Range<u64>) -> Range<u64> {
    let start = block & !(INODE_BLOCKS - 1);
    start.max(table.start)..table.end.min(start + INODE_BLOCKS)
}

/// The checksum of descriptor `desc` of group `group`, as stored in
/// `bg_checksum`, or `None` when descriptors carry none.
pub(crate) fn desc_checksum(sb: &Superblock, group: u32, desc: &[u8]) -> Option<u16> {
    let group = group.to_le_bytes();
    let rest = &desc[DESC_CHECKSUM_AT + 2..];
    match (sb.group_csum, sb.csum_seed) {
        (GroupCsum::Crc32c, Some(seed)) => {
            let crc = crc32c(crc32c(seed, &group), &desc[..DESC_CHECKSUM_AT]);
            Some(crc32c(crc32c(crc, &[0, 0]), rest) as u16)
        }
        (GroupCsum::Crc16, _) => {
            let crc = crc16(
                crc16(crc16(!0, &sb.uuid), &group),
                &desc[..DESC_CHECKSUM_AT],
            );
            Some(if sb.is_64bit { crc16(crc, rest) } else { crc })
        }
        _ => None,
    }
}

impl Superblock {
    /// The block that holds group `group`'s descriptor and the descriptor's
    /// byte offset in it.
    pub(crate) fn desc_location(&self, group: u32) -> Result<(u64, usize), Error> {
        let per_block = self.block_size / self.desc_size;
        let block = self.gdt_block(group / per_block);
        if block >= self.blocks_count {
            return Err(Error::Corrupt("group descriptor location"));
        }
        Ok((block, ((group % per_block) * self.desc_size) as usize))
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Group descriptor `group`, its checksum and table locations checked.
    pub(crate) fn group(&self, group: u32) -> Result<Group, Error> {
        if let Some(state) = &self.state {
            if let Some(g) = state.dirty_groups.get(&group) {
                return Ok(g.clone());
            }
        }
        let sb = &self.sb;
        let (block, within) = sb.desc_location(group)?;
        let offset = (block << sb.block_shift) + within as u64;
        let base = offset & !1023;
        let bytes = self.read_bytes(base, 1024)?;
        let start = (offset - base) as usize;
        let d = &bytes[start..start + sb.desc_size as usize];

        if let Some(expected) = desc_checksum(sb, group, d) {
            if le16(d, DESC_CHECKSUM_AT) != expected {
                return Err(Error::Checksum("group descriptor"));
            }
        }
        let wide = sb.desc_size >= 64;
        let high32 = |at: usize| if wide { (le32(d, at) as u64) << 32 } else { 0 };
        let high16 = |at: usize| if wide { (le16(d, at) as u32) << 16 } else { 0 };
        let block_bitmap = le32(d, 0x00) as u64 | high32(0x20);
        let inode_bitmap = le32(d, 0x04) as u64 | high32(0x24);
        let inode_table = le32(d, 0x08) as u64 | high32(0x28);
        let free_blocks = le16(d, 0x0C) as u32 | high16(0x2C);
        let free_inodes = le16(d, 0x0E) as u32 | high16(0x2E);
        let used_dirs = le16(d, 0x10) as u32 | high16(0x30);
        let itable_unused = le16(d, 0x1C) as u32 | high16(0x32);

        // Without flex_bg a group's tables live inside the group.
        let (first, last) = if sb.flex_bg || group == sb.groups - 1 {
            let first = if sb.flex_bg {
                sb.first_data_block as u64
            } else {
                sb.first_data_block as u64 + group as u64 * sb.blocks_per_group as u64
            };
            (first, sb.blocks_count - 1)
        } else {
            let first = sb.first_data_block as u64 + group as u64 * sb.blocks_per_group as u64;
            (first, first + sb.blocks_per_group as u64 - 1)
        };
        let inside = |block: u64, len: u64| {
            block >= first && block.checked_add(len - 1).is_some_and(|end| end <= last)
        };
        if !inside(block_bitmap, 1)
            || !inside(inode_bitmap, 1)
            || !inside(inode_table, sb.inode_table_blocks())
        {
            return Err(Error::Corrupt("group descriptor tables"));
        }
        let descriptor = Group {
            block_bitmap,
            inode_bitmap,
            inode_table,
            flags: le16(d, 0x12),
            free_blocks,
            free_inodes,
            used_dirs,
            itable_unused,
        };
        descriptor.check_counts(sb)?;
        Ok(descriptor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_of_inodes_is_read_with_those_beside_it_in_the_table() {
        let table = 40..200;
        assert_eq!(read_with(40, table.clone()), 40..64);
        assert_eq!(read_with(63, table.clone()), 40..64);
        assert_eq!(read_with(64, table.clone()), 64..96);
        assert_eq!(read_with(199, table), 192..200);
        assert_eq!(read_with(41, 40..42), 40..42);
    }
}
