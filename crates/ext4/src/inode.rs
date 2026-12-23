//! Inodes.

use alloc::vec::Vec;
use core::ops::Deref;

use crate::crc::crc32c;
use crate::superblock::Superblock;
use crate::{le16, le32, xattr, Error, FileType};

pub(crate) const ROOT: u32 = 2;
/// What is said of an inode that is not in use.
pub(crate) const UNUSED: &str = "unused inode";
/// The fixed part of every inode; larger inodes add `i_extra_isize` bytes of
/// fields and keep extended attributes after them.
pub(crate) const GOOD_OLD_SIZE: usize = 128;
/// Bytes of `i_block`, which holds the extent root, the block map, a fast
/// symlink's target or the start of inline data.
pub(crate) const BLOCK_LEN: usize = 60;
pub(crate) const BLOCK_AT: usize = 0x28;
pub(crate) const CHECKSUM_LO_AT: usize = 0x7C;
pub(crate) const CHECKSUM_HI_AT: usize = 0x82;
/// Where the last field that [`Inode`] carries ends.
const FIELDS_LEN: usize = 0x98;

const SECRM_FL: u32 = 0x1;
const UNRM_FL: u32 = 0x2;
const COMPR_FL: u32 = 0x4;
const SYNC_FL: u32 = 0x8;
const IMMUTABLE_FL: u32 = 0x10;
const APPEND_FL: u32 = 0x20;
const NODUMP_FL: u32 = 0x40;
const NOATIME_FL: u32 = 0x80;
const NOCOMPR_FL: u32 = 0x400;
pub(crate) const ENCRYPT_FL: u32 = 0x800;
pub(crate) const INDEX_FL: u32 = 0x1000;
const JOURNAL_DATA_FL: u32 = 0x4000;
const NOTAIL_FL: u32 = 0x8000;
const DIRSYNC_FL: u32 = 0x1_0000;
pub(crate) const HUGE_FILE_FL: u32 = 0x40000;
pub(crate) const EXTENTS_FL: u32 = 0x80000;
const DAX_FL: u32 = 0x200_0000;
pub(crate) const INLINE_DATA_FL: u32 = 0x1000_0000;
const PROJINHERIT_FL: u32 = 0x2000_0000;
pub(crate) const CASEFOLD_FL: u32 = 0x4000_0000;

/// The flags that programs may see: all but those ext4 marks its own inodes
/// and sizes with.
pub const VISIBLE_FLAGS: u32 = 0x725b_dfff;
/// Those of them that [`Filesystem::set_flags`](crate::Filesystem::set_flags)
/// changes.
pub const CHANGEABLE_FLAGS: u32 = COMPR_FL | IMMUTABLE_FL | APPEND_FL | NODUMP_FL | NOATIME_FL;

/// The flags that a new inode of `file_type` gets from its directory, which
/// has `flags`.
pub(crate) fn inherited_flags(file_type: FileType, flags: u32) -> u32 {
    const OF_ANY: u32 = NODUMP_FL | NOATIME_FL;
    const OF_FILES: u32 = OF_ANY
        | SECRM_FL
        | UNRM_FL
        | COMPR_FL
        | SYNC_FL
        | NOCOMPR_FL
        | JOURNAL_DATA_FL
        | NOTAIL_FL
        | DAX_FL;
    flags
        & match file_type {
            FileType::Directory => OF_FILES | DIRSYNC_FL | PROJINHERIT_FL,
            FileType::Regular => OF_FILES,
            _ => OF_ANY,
        }
}

/// A timestamp: seconds since the epoch and nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    pub sec: i64,
    pub nsec: u32,
}

/// A parsed inode. Plain data: the kernel keeps it in its inode cache, and
/// the reader trusts what it parsed when it is handed back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    pub ino: u32,
    /// Type and permission bits as on disk.
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub links: u16,
    /// Allocated space in 512-byte units.
    pub blocks: u64,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
    /// Creation time, when the inode has room for it.
    pub crtime: Option<Time>,
    pub flags: u32,
    pub generation: u32,
    /// Major and minor number of a device node, zero for anything else.
    pub rdev: (u32, u32),
    pub(crate) file_type: FileType,
    pub(crate) block: [u8; BLOCK_LEN],
    /// The extended attribute block, 0 for none.
    pub(crate) file_acl: u64,
    /// The in-inode extended attribute area, starting with its magic, or
    /// empty when the inode has none.
    pub(crate) ibody: Vec<u8>,
    /// The seed of this inode's metadata checksums; 0 without
    /// `metadata_csum`.
    pub(crate) csum_seed: u32,
    /// `i_dtime`: when it was deleted, or the next inode of the orphan
    /// list while it is on it.
    pub(crate) dtime: u32,
    /// `i_extra_isize`: bytes of fields past the first 128.
    pub(crate) extra_isize: u16,
    /// Where it is on the disk, in bytes.
    pub(crate) place: u64,
    pub(crate) as_of: AsOf,
}

/// How many edits its part of the transaction had when a copy of an inode was
/// made. Of two copies of one inode, that with more is the newer. Two that say
/// the same of the inode are equal, whatever they have here.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AsOf(pub(crate) u64);

impl PartialEq for AsOf {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for AsOf {}

impl Inode {
    pub fn file_type(&self) -> FileType {
        self.file_type
    }

    /// Whether the inode may have extended attributes; one that has none
    /// says so without a look at the disk.
    pub fn may_have_xattrs(&self) -> bool {
        self.file_acl != 0 || !self.ibody.is_empty()
    }

    /// Permission bits with setuid, setgid and sticky: `mode & 0o7777`.
    pub fn perm(&self) -> u32 {
        (self.mode & 0o7777) as u32
    }

    /// The data lives in the inode itself (`inline_data`).
    pub fn is_inline(&self) -> bool {
        self.flags & INLINE_DATA_FL != 0
    }

    /// Extents map the data, not the direct and indirect blocks of ext3.
    pub fn has_extents(&self) -> bool {
        self.flags & EXTENTS_FL != 0
    }

    /// Takes over where the blocks of the directory `other` are, or what an
    /// inline one holds.
    pub(crate) fn take_layout(&mut self, other: &Self) {
        self.size = other.size;
        self.blocks = other.blocks;
        self.flags = other.flags;
        self.block = other.block;
        self.ibody.clone_from(&other.ibody);
    }

    pub(crate) fn is_indexed(&self) -> bool {
        self.flags & INDEX_FL != 0
    }
}

/// The newest copy of an inode that somebody was given. Calls that change an
/// inode at the same time each return a copy, and those who get them may come
/// in another order than the changes.
#[derive(Clone, Debug)]
pub struct Newest(Inode);

impl Newest {
    pub fn new(inode: Inode) -> Self {
        Self(inode)
    }

    /// Takes `copy` in place of the one before if it is newer.
    pub fn offer(&mut self, copy: Inode) {
        if copy.as_of.0 > self.0.as_of.0 {
            self.0 = copy;
        }
    }
}

impl Deref for Newest {
    type Target = Inode;

    fn deref(&self) -> &Inode {
        &self.0
    }
}

/// The seed of inode `ino`'s checksums.
pub(crate) fn csum_seed(fs_seed: u32, ino: u32, generation: u32) -> u32 {
    crc32c(
        crc32c(fs_seed, &ino.to_le_bytes()),
        &generation.to_le_bytes(),
    )
}

/// The CRC-32C of inode bytes `raw` with both checksum halves taken as zero.
/// The high half exists only when `i_extra_isize` covers it; without it the
/// stored checksum is the low 16 bits.
pub(crate) fn checksum(seed: u32, raw: &[u8], extra_isize: usize) -> u32 {
    // The eight bytes around each half go through a copy, so that all of it is
    // whole words.
    const LO: usize = CHECKSUM_LO_AT & !7;
    const HI: usize = CHECKSUM_HI_AT & !7;
    let mut around: [u8; 8] = raw[LO..LO + 8].try_into().unwrap();
    around[CHECKSUM_LO_AT - LO..][..2].fill(0);
    let crc = crc32c(crc32c(seed, &raw[..LO]), &around);
    if raw.len() == GOOD_OLD_SIZE {
        return crc;
    }
    let mut around: [u8; 8] = raw[HI..HI + 8].try_into().unwrap();
    if has_checksum_hi(extra_isize) {
        around[CHECKSUM_HI_AT - HI..][..2].fill(0);
    }
    crc32c(crc32c(crc, &around), &raw[HI + 8..])
}

pub(crate) fn has_checksum_hi(extra_isize: usize) -> bool {
    GOOD_OLD_SIZE + extra_isize >= CHECKSUM_HI_AT + 2
}

/// Parses an inode from its `inode_size` bytes. `known` is its number, its
/// place and how many edits its part of the transaction had. An inode
/// without links is `Corrupt("unused inode")` unless `unlinked` allows
/// it, as the writer does for an inode on the orphan list.
pub(crate) fn parse(
    sb: &Superblock,
    known: (u32, u64, AsOf),
    raw: &[u8],
    unlinked: bool,
) -> Result<Inode, Error> {
    let (ino, place, as_of) = known;
    let extra_isize = if raw.len() > GOOD_OLD_SIZE {
        le16(raw, 0x80) as usize
    } else {
        0
    };
    if GOOD_OLD_SIZE + extra_isize > raw.len() || extra_isize % 4 != 0 {
        return Err(Error::Corrupt("inode extra size"));
    }
    if raw.iter().all(|&byte| byte == 0) {
        return Err(Error::Corrupt(UNUSED));
    }
    let generation = le32(raw, 0x64);
    let csum_seed = match sb.csum_seed {
        Some(fs_seed) => {
            let seed = csum_seed(fs_seed, ino, generation);
            let computed = checksum(seed, raw, extra_isize);
            let low = le16(raw, CHECKSUM_LO_AT) as u32;
            let matches = if raw.len() > GOOD_OLD_SIZE && has_checksum_hi(extra_isize) {
                computed == low | (le16(raw, CHECKSUM_HI_AT) as u32) << 16
            } else {
                computed & 0xFFFF == low
            };
            if !matches {
                return Err(Error::Checksum("inode"));
            }
            seed
        }
        None => 0,
    };
    if le16(raw, 0x1A) == 0 && !unlinked {
        return Err(Error::Corrupt(UNUSED));
    }
    let inode = decode(sb, (ino, place, csum_seed), raw, extra_isize)?;
    Ok(Inode { as_of, ..inode })
}

/// [`parse`] for bytes whose checksum was found right. `extra_isize` is what
/// they say, and `known` is the number, the place and the checksum seed. The
/// caller says of which edit the copy is.
pub(crate) fn decode(
    sb: &Superblock,
    known: (u32, u64, u32),
    raw: &[u8],
    extra_isize: usize,
) -> Result<Inode, Error> {
    let (ino, place, csum_seed) = known;
    let area = &raw[GOOD_OLD_SIZE + extra_isize..];
    // All fields, in a copy of a known length, which needs no look at the
    // bounds of each.
    let mut fields = [0; FIELDS_LEN];
    let len = raw.len().min(FIELDS_LEN);
    fields[..len].copy_from_slice(&raw[..len]);
    let raw = &fields;
    let mode = le16(raw, 0x00);
    let links = le16(raw, 0x1A);
    let file_type = FileType::from_mode(mode).ok_or(Error::Corrupt("inode mode"))?;
    let flags = le32(raw, 0x20);
    if flags & ENCRYPT_FL != 0 {
        return Err(Error::Unsupported("encrypt"));
    }
    if flags & CASEFOLD_FL != 0 {
        return Err(Error::Unsupported("casefold"));
    }
    if flags & INLINE_DATA_FL != 0 && (!sb.inline_data || flags & EXTENTS_FL != 0) {
        return Err(Error::Corrupt("inline data flag"));
    }

    let fits = |end: usize| end <= GOOD_OLD_SIZE + extra_isize;
    let time = |at: usize, extra_at: usize| {
        let sec = le32(raw, at) as i32 as i64;
        if fits(extra_at + 4) {
            let extra = le32(raw, extra_at);
            Time {
                sec: sec + (((extra & 3) as i64) << 32),
                nsec: extra >> 2,
            }
        } else {
            Time { sec, nsec: 0 }
        }
    };

    let blocks = if sb.huge_file {
        let blocks = le32(raw, 0x1C) as u64 | (le16(raw, 0x74) as u64) << 32;
        if flags & HUGE_FILE_FL != 0 {
            blocks << (sb.block_shift - 9)
        } else {
            blocks
        }
    } else {
        le32(raw, 0x1C) as u64
    };
    let file_acl = le32(raw, 0x68) as u64
        | if sb.is_64bit {
            (le16(raw, 0x76) as u64) << 32
        } else {
            0
        };
    let block: [u8; BLOCK_LEN] = raw[BLOCK_AT..BLOCK_AT + BLOCK_LEN].try_into().unwrap();
    let rdev = match file_type {
        FileType::CharDevice | FileType::BlockDevice => decode_dev(&block),
        _ => (0, 0),
    };
    let ibody = if xattr::has_ibody(area) {
        area.to_vec()
    } else {
        Vec::new()
    };

    Ok(Inode {
        ino,
        mode,
        uid: le16(raw, 0x02) as u32 | (le16(raw, 0x78) as u32) << 16,
        gid: le16(raw, 0x18) as u32 | (le16(raw, 0x7A) as u32) << 16,
        size: le32(raw, 0x04) as u64 | (le32(raw, 0x6C) as u64) << 32,
        links,
        blocks,
        atime: time(0x08, 0x8C),
        mtime: time(0x10, 0x88),
        ctime: time(0x0C, 0x84),
        crtime: fits(0x94).then(|| time(0x90, 0x94)),
        flags,
        generation: le32(raw, 0x64),
        rdev,
        file_type,
        block,
        file_acl,
        ibody,
        csum_seed,
        dtime: le32(raw, 0x14),
        extra_isize: extra_isize as u16,
        place,
        as_of: AsOf::default(),
    })
}

/// A device number from `i_block`: the old 16-bit encoding in word 0, or
/// the new 32-bit one in word 1 when word 0 is zero.
fn decode_dev(block: &[u8; BLOCK_LEN]) -> (u32, u32) {
    let old = le32(block, 0);
    if old != 0 {
        return ((old >> 8) & 0xFF, old & 0xFF);
    }
    let new = le32(block, 4);
    (
        (new & 0xF_FF00) >> 8,
        (new & 0xFF) | ((new >> 12) & 0xF_FF00),
    )
}
