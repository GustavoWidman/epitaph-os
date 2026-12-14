//! Reads ext4 filesystems.
//!
//! [`Filesystem::open`] checks the superblock and the group descriptors;
//! the other calls parse inodes, extent trees and block maps, linear, htree
//! and inline directories, symlinks and extended attributes on demand. Every
//! metadata checksum is verified, and every on-disk length, offset and count
//! is checked before it is used, so a hostile image yields an [`Error`],
//! never a panic, an overflow, an unbounded allocation or an endless loop.
//!
//! The reader keeps no cache and no mutable state: a call costs the
//! [`BlockSource`] reads it makes, and a `Filesystem` is `Sync` when its
//! source is. The `craft` feature adds [`craft`], a writer of test images.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(feature = "craft")]
pub mod craft;
mod crc;
mod data;
mod dir;
mod hash;
mod inode;
mod superblock;
mod xattr;

use core::fmt;

pub use data::Mapping;
pub use dir::{DirEntry, Entry};
pub use inode::{Inode, Time};
pub use xattr::Xattr;

use superblock::Superblock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The block source failed.
    Io,
    /// Metadata contradicts itself or the filesystem's bounds.
    Corrupt(&'static str),
    /// A stored checksum does not match.
    Checksum(&'static str),
    /// The filesystem uses a feature this reader does not handle: the
    /// feature's name, as e2fsprogs names it (`"journal_dev"`, `"encrypt"`...).
    Unsupported(&'static str),
    NotDir,
    /// A name longer than 255 bytes.
    NameTooLong,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io => f.write_str("ext4: I/O error"),
            Self::Corrupt(what) => write!(f, "ext4: corrupt {what}"),
            Self::Checksum(what) => write!(f, "ext4: bad {what} checksum"),
            Self::Unsupported(feature) => write!(f, "ext4: unsupported feature {feature}"),
            Self::NotDir => f.write_str("ext4: not a directory"),
            Self::NameTooLong => f.write_str("ext4: name too long"),
        }
    }
}

/// Where the filesystem's bytes come from. The kernel implements it over
/// its block-device page cache and hands out references into cached pages,
/// so a read costs no copy.
pub trait BlockSource {
    type Bytes: core::ops::Deref<Target = [u8]>;

    /// `len` bytes at byte `offset` of the filesystem. Both are multiples
    /// of 1024 and the range never crosses a 4096-byte boundary.
    fn read(&self, offset: u64, len: usize) -> Result<Self::Bytes, Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// The caller will never write. A read-only open accepts `ro_compat`
    /// features it does not know, `mmp`, and a journal that needs recovery.
    pub read_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileType {
    Regular,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

impl FileType {
    /// The `S_IFMT` bits of this type in a mode.
    pub const fn mode_bits(self) -> u16 {
        match self {
            Self::Fifo => 0o010000,
            Self::CharDevice => 0o020000,
            Self::Directory => 0o040000,
            Self::BlockDevice => 0o060000,
            Self::Regular => 0o100000,
            Self::Symlink => 0o120000,
            Self::Socket => 0o140000,
        }
    }

    pub(crate) fn from_mode(mode: u16) -> Option<Self> {
        Some(match mode & 0o170000 {
            0o010000 => Self::Fifo,
            0o020000 => Self::CharDevice,
            0o040000 => Self::Directory,
            0o060000 => Self::BlockDevice,
            0o100000 => Self::Regular,
            0o120000 => Self::Symlink,
            0o140000 => Self::Socket,
            _ => return None,
        })
    }

    /// The type a directory entry's `file_type` byte names.
    pub(crate) fn from_dirent(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Regular,
            2 => Self::Directory,
            3 => Self::CharDevice,
            4 => Self::BlockDevice,
            5 => Self::Fifo,
            6 => Self::Socket,
            7 => Self::Symlink,
            _ => return None,
        })
    }

    #[cfg(feature = "craft")]
    pub(crate) const fn dirent_code(self) -> u8 {
        match self {
            Self::Regular => 1,
            Self::Directory => 2,
            Self::CharDevice => 3,
            Self::BlockDevice => 4,
            Self::Fifo => 5,
            Self::Socket => 6,
            Self::Symlink => 7,
        }
    }
}

/// What `statfs` reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    pub block_size: u32,
    pub blocks: u64,
    /// The sum of the group descriptors' free block counts.
    pub free_blocks: u64,
    /// Blocks only the reserved user may allocate.
    pub reserved_blocks: u64,
    pub inodes: u32,
    /// The sum of the group descriptors' free inode counts.
    pub free_inodes: u32,
    pub name_max: u32,
    pub uuid: [u8; 16],
    /// The volume label, NUL-padded.
    pub label: [u8; 16],
}

/// An open ext4 filesystem. Every method reads through the source; none
/// caches or mutates anything.
pub struct Filesystem<S: BlockSource> {
    source: S,
    sb: Superblock,
    free_blocks: u64,
    free_inodes: u32,
}

impl<S: BlockSource> Filesystem<S> {
    /// Reads and checks the superblock (magic, checksum, sizes, every count
    /// against the others) and every group descriptor (checksum, table
    /// locations inside the filesystem).
    ///
    /// Refuses with `Unsupported(name)` any incompat feature it does not
    /// handle, `bigalloc`, block sizes above 4096 (`"block size"`), and, when
    /// `!read_only`, unknown ro_compat features, `mmp` and a journal that
    /// needs recovery (`"needs_recovery"`). A read-only open of a filesystem
    /// that needs recovery reads it as it is on disk, without replaying the
    /// journal, and says so through [`Filesystem::needs_recovery`].
    pub fn open(source: S, options: Options) -> Result<Self, Error> {
        let raw = read_exact(&source, superblock::OFFSET, superblock::LEN)?;
        let sb = Superblock::parse(&raw, options)?;
        drop(raw);
        let mut fs = Self {
            source,
            sb,
            free_blocks: 0,
            free_inodes: 0,
        };
        for group in 0..fs.sb.groups {
            let group = fs.group(group)?;
            fs.free_blocks += group.free_blocks as u64;
            fs.free_inodes += group.free_inodes;
        }
        if fs.free_blocks > fs.sb.blocks_count || fs.free_inodes > fs.sb.inodes_count {
            return Err(Error::Corrupt("free counts"));
        }
        Ok(fs)
    }

    pub fn source(&self) -> &S {
        &self.source
    }

    pub fn block_size(&self) -> u32 {
        self.sb.block_size
    }

    /// The journal holds transactions not yet written to their places, so a
    /// read-only open sees the filesystem as of before them.
    pub fn needs_recovery(&self) -> bool {
        self.sb.needs_recovery
    }

    pub fn stats(&self) -> Stats {
        Stats {
            block_size: self.sb.block_size,
            blocks: self.sb.blocks_count,
            free_blocks: self.free_blocks,
            reserved_blocks: self.sb.reserved_blocks,
            inodes: self.sb.inodes_count,
            free_inodes: self.free_inodes,
            name_max: dir::NAME_MAX as u32,
            uuid: self.sb.uuid,
            label: self.sb.label,
        }
    }

    /// The root directory, inode 2.
    pub fn root(&self) -> Result<Inode, Error> {
        self.inode(inode::ROOT)
    }

    /// Inode `ino`, with its checksum verified. An inode that is not in use
    /// is `Corrupt("unused inode")`: only a corrupt directory names one.
    pub fn inode(&self, ino: u32) -> Result<Inode, Error> {
        let sb = &self.sb;
        if ino == 0 || ino > sb.inodes_count {
            return Err(Error::Corrupt("inode number"));
        }
        let index = ino - 1;
        let group = self.group(index / sb.inodes_per_group)?;
        let within = index % sb.inodes_per_group;
        if !group.holds(within, sb) {
            return Err(Error::Corrupt("unused inode"));
        }
        let offset = (group.inode_table << sb.block_shift) + within as u64 * sb.inode_size as u64;
        let chunk = sb.inode_size.max(1024);
        let base = offset & !(chunk as u64 - 1);
        let bytes = self.read_bytes(base, chunk as usize)?;
        let start = (offset - base) as usize;
        inode::parse(sb, ino, &bytes[start..start + sb.inode_size as usize])
    }

    /// `len` bytes at byte `offset`, as the source contract allows.
    fn read_bytes(&self, offset: u64, len: usize) -> Result<S::Bytes, Error> {
        read_exact(&self.source, offset, len)
    }

    /// Filesystem block `block`.
    fn read_block(&self, block: u64) -> Result<S::Bytes, Error> {
        if block >= self.sb.blocks_count {
            return Err(Error::Corrupt("block number"));
        }
        self.read_bytes(block << self.sb.block_shift, self.sb.block_size as usize)
    }
}

fn read_exact<S: BlockSource>(source: &S, offset: u64, len: usize) -> Result<S::Bytes, Error> {
    let bytes = source.read(offset, len)?;
    if bytes.len() != len {
        return Err(Error::Io);
    }
    Ok(bytes)
}

/// The little-endian `u16` at `at`; callers check the bounds.
pub(crate) fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

/// The little-endian `u32` at `at`; callers check the bounds.
pub(crate) fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}
