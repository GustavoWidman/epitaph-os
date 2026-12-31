//! Reads ext4 filesystems.
//!
//! [`Filesystem::open`] checks the superblock and the group descriptors;
//! the other calls parse inodes, extent trees and block maps, linear, htree
//! and inline directories, symlinks and extended attributes on demand. Every
//! metadata checksum is verified, and every on-disk length, offset and count
//! is checked before it is used, so a hostile image yields an [`Error`],
//! never a panic, an overflow, an unbounded allocation or an endless loop.
//!
//! The reader keeps no cache: a call costs the [`BlockSource`] reads it
//! makes, and a `Filesystem` is `Sync` when its source is.
//!
//! Over a [`BlockDevice`], [`Filesystem::mount`] opens the filesystem to
//! write it: it replays a journal that needs recovery, then takes changes
//! (`create`, `unlink`, `rename`, `truncate`, block allocation for file
//! data...) as `&mut self` calls. Each call changes metadata blocks in a
//! running transaction held in memory, which every read sees first, so the
//! filesystem reads as it will be once the transaction is on disk.
//! [`Filesystem::commit`] writes the transaction to the jbd2 journal's
//! log, where it joins the transactions committed before it; a crash at
//! any point leaves either all of it or none after replay. A checkpoint
//! writes the logged blocks to their places when the log runs short of
//! room, and at unmount; until then reads find them in memory. File data
//! never goes through the journal: the caller writes it to the blocks
//! [`Filesystem::allocate`] hands out before it commits, which is the
//! journal's ordered mode. The `craft` feature adds
//! [`craft`], a writer of test images.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(feature = "craft")]
pub mod craft;
mod crc;
mod data;
mod depth;
mod dir;
mod hash;
mod inode;
mod journal;
mod listing;
mod superblock;
mod write;
mod xattr;

use core::{fmt, ops::Range};

pub use data::{Mapping, FILE_BLOCKS_MAX};
pub use depth::Depth;
pub use dir::DirEntry;
pub use inode::{Inode, Time, BLOCK_LEN, CHANGEABLE_FLAGS, VISIBLE_FLAGS};
pub use listing::Entry;
pub use superblock::{DataMode, Defaults, OnError};
pub use write::{
    AllTold, Attr, Backups, Checkpoint, Commit, Fault, Faults, Growth, Named, NewNode, NoResume,
    NodeKind, Rename, Renamed, Rest, Run, Told, Trim, Trimming, Unlinked, XattrSet,
};
pub use xattr::Xattr;

use superblock::Superblock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The block source failed.
    Io,
    /// The block source found no memory to read or write with.
    NoMemory,
    /// The block source would have to wait for the block, and its caller
    /// must not.
    WouldWait,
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
    /// No free blocks or inodes are left.
    NoSpace,
    /// The name or attribute exists already.
    Exists,
    /// The name or attribute does not exist.
    NotFound,
    /// A directory to remove or replace holds entries.
    NotEmpty,
    IsDir,
    /// An inode or directory would pass the link count limit.
    TooManyLinks,
    /// An offset or size past what the inode can address.
    FileTooBig,
    /// An argument the call does not take.
    Invalid,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io => f.write_str("ext4: I/O error"),
            Self::NoMemory => f.write_str("ext4: out of memory"),
            Self::WouldWait => f.write_str("ext4: block not read yet"),
            Self::Corrupt(what) => write!(f, "ext4: corrupt {what}"),
            Self::Checksum(what) => write!(f, "ext4: bad {what} checksum"),
            Self::Unsupported(feature) => write!(f, "ext4: unsupported feature {feature}"),
            Self::NotDir => f.write_str("ext4: not a directory"),
            Self::NameTooLong => f.write_str("ext4: name too long"),
            Self::NoSpace => f.write_str("ext4: no space left"),
            Self::Exists => f.write_str("ext4: exists"),
            Self::NotFound => f.write_str("ext4: not found"),
            Self::NotEmpty => f.write_str("ext4: directory not empty"),
            Self::IsDir => f.write_str("ext4: is a directory"),
            Self::TooManyLinks => f.write_str("ext4: too many links"),
            Self::FileTooBig => f.write_str("ext4: file too big"),
            Self::Invalid => f.write_str("ext4: invalid argument"),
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

    /// [`BlockSource::read`] of bytes among others, those at `among`, which
    /// are worth reading at the same time if these come from the disk.
    fn read_with(&self, offset: u64, len: usize, _among: Range<u64>) -> Result<Self::Bytes, Error> {
        self.read(offset, len)
    }

    /// Hears that block `block` of the filesystem is damaged, as `err` says,
    /// which the call that read it then most often fails with.
    fn damaged(&self, _block: u64, _err: Error) {}

    /// Whether the bytes at `offset` are in memory, so that a read of them
    /// waits for no disk.
    fn is_at_hand(&self, _offset: u64) -> bool {
        true
    }
}

/// A source the filesystem can also write: metadata through the journal
/// and to its places, and the journal itself.
pub trait BlockDevice: BlockSource {
    /// Writes each `(offset, bytes)`, whole filesystem blocks at a byte
    /// offset, and returns once the device holds them all. Later reads of
    /// the source return the new bytes. Nothing is durable before `flush`.
    fn write(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error>;

    /// Writes as `write` does what a commit or a checkpoint brings to its
    /// place. The filesystem had these blocks in memory and reads them from
    /// the source from here on, so a source that caches can keep them.
    fn write_in_place(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error> {
        self.write(blocks)
    }

    /// Whether there is memory for `bytes` more, in many pieces, for a commit or
    /// a checkpoint that may be done again later.
    fn has_memory(&self, _bytes: usize) -> bool {
        true
    }

    /// Returns once every write that returned is durable.
    fn flush(&self) -> Result<(), Error>;

    /// Writes as `write` does and returns once the new bytes are durable.
    /// A device that writes past its cache need not flush the rest of it.
    fn write_durable(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error> {
        self.write(blocks)?;
        self.flush()
    }

    /// Fills the byte ranges of `runs`, each a start and a length, with zeros
    /// as `write` would. They are made of whole filesystem blocks and may be
    /// far longer than a write.
    fn zero(&self, runs: &[(u64, u64)]) -> Result<(), Error> {
        const ZEROS: [u8; 4096] = [0; 4096];
        for &(start, len) in runs {
            let mut at = start;
            while at < start + len {
                let piece = (4096 - at % 4096).min(start + len - at);
                self.write(&[(at, &ZEROS[..piece as usize])])?;
                at += piece;
            }
        }
        Ok(())
    }

    /// Tells the device that the byte ranges of `runs`, each a start and a
    /// length, hold nothing worth keeping, and returns once it knows. Freed
    /// blocks are discarded after the transaction that freed them is
    /// durable, and before anything else gets them; a device without discard
    /// ignores it. A source that caches drops what it has of them: a file
    /// that gets the blocks writes its data past the source.
    fn discard(&self, _runs: &[(u64, u64)]) -> Result<(), Error> {
        Ok(())
    }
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
    /// The blocks of the filesystem's own tables and journal.
    pub own_blocks: u64,
    /// The sum of the group descriptors' free block counts.
    pub free_blocks: u64,
    /// The free blocks that the next commit frees: no call hands them out
    /// before it.
    pub uncommitted_blocks: u64,
    /// Blocks kept for root and the user and the group in `reserved_for`:
    /// [`Filesystem::keep_blocks`] keeps them from the others.
    pub reserved_blocks: u64,
    pub reserved_for: (u32, u32),
    pub inodes: u32,
    /// The sum of the group descriptors' free inode counts.
    pub free_inodes: u32,
    pub name_max: u32,
    pub uuid: [u8; 16],
    /// The volume label, NUL-padded.
    pub label: [u8; 16],
}

/// An open ext4 filesystem. Every read goes through the running
/// transaction, then the blocks committed but not yet in their places,
/// then the source; only the `&mut self` calls of a mounted filesystem
/// change anything.
pub struct Filesystem<S: BlockSource> {
    source: S,
    sb: Superblock,
    own_blocks: u64,
    free_blocks: u64,
    /// How many of them allocations have to leave.
    kept_blocks: u64,
    free_inodes: u32,
    /// What a mounted filesystem keeps to write; `None` for [`open`]. It has a
    /// place of its own, as mounting passes the filesystem through several
    /// frames of a small stack.
    ///
    /// [`open`]: Filesystem::open
    state: Option<Box<write::State>>,
    verified: Verified,
    inode_tables: Vec<InodeTable>,
}

/// Where the inodes of a group are. Every group's is in memory: an inode is
/// found without a look at the descriptor of its group, which might have to
/// come from the disk, where nothing may fail any more.
struct InodeTable {
    /// Its first byte on the disk.
    start: u64,
    /// See [`superblock::Group::inodes_used`].
    used: u32,
}

/// Slots of [`Verified`], which take 128 KiB: enough for the directories of
/// a system's packages, or of an overlay with many layers.
const VERIFIED_SLOTS: usize = 1 << 15;

/// Blocks whose checksum held when they were read from the source, in a
/// table indexed by block number where a block evicts the one before it:
/// a block found here skips the check, any other is checked again. Only
/// this filesystem writes its blocks, each with its checksum, so a block
/// that passed stays good until it is freed.
///
/// A slot holds which of the blocks that share it passed, the first being 1,
/// or 0 for none. The few blocks of a huge filesystem whose count does not
/// fit are checked each time.
pub(crate) struct Verified(Box<[AtomicU32]>);

impl Verified {
    fn new() -> Self {
        Self((0..VERIFIED_SLOTS).map(|_| AtomicU32::new(0)).collect())
    }

    /// The slot of `block`, and what it holds once `block` passed.
    fn slot(&self, block: u64) -> (&AtomicU32, Option<u32>) {
        let count = block / VERIFIED_SLOTS as u64 + 1;
        let slot = &self.0[block as usize % VERIFIED_SLOTS];
        (slot, count.try_into().ok())
    }

    fn contains(&self, block: u64) -> bool {
        let (slot, count) = self.slot(block);
        Some(slot.load(Ordering::Relaxed)) == count
    }

    fn insert(&self, block: u64) {
        if let (slot, Some(count)) = self.slot(block) {
            slot.store(count, Ordering::Relaxed);
        }
    }

    /// Forgets blocks `start..start + len`, which were freed.
    pub(crate) fn forget(&self, start: u64, len: u64) {
        let end = start.saturating_add(len);
        if len < VERIFIED_SLOTS as u64 {
            for block in start..end {
                if let (slot, Some(count)) = self.slot(block) {
                    let order = Ordering::Relaxed;
                    let _ = slot.compare_exchange(count, 0, order, order);
                }
            }
            return;
        }
        for (at, slot) in self.0.iter().enumerate() {
            let held = slot.load(Ordering::Relaxed);
            let Some(count) = held.checked_sub(1) else {
                continue;
            };
            let block = u64::from(count) * VERIFIED_SLOTS as u64 + at as u64;
            if (start..end).contains(&block) {
                let _ = slot.compare_exchange(held, 0, Ordering::Relaxed, Ordering::Relaxed);
            }
        }
    }
}

/// Bytes the reader holds: from the source, with the number of the block
/// they lie in, or from a block this writer changed that is not yet in its
/// place, in the running transaction or committed.
pub(crate) enum Bytes<'a, B> {
    Source(B, u64),
    Txn(&'a [u8]),
}

impl<B: core::ops::Deref<Target = [u8]>> core::ops::Deref for Bytes<'_, B> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Source(bytes, _) => bytes,
            Self::Txn(bytes) => bytes,
        }
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Checks a block's checksum with `holds` unless the block is known
    /// good: one this writer made, or one whose check passed before.
    /// `Checksum(what)` when it fails.
    pub(crate) fn verify<B: core::ops::Deref<Target = [u8]>>(
        &self,
        bytes: &Bytes<'_, B>,
        what: &'static str,
        holds: impl FnOnce(&[u8]) -> bool,
    ) -> Result<(), Error> {
        self.check_once(bytes, |bytes| {
            holds(bytes).then_some(()).ok_or(Error::Checksum(what))
        })
    }

    /// Does `check` on a block unless the block is known good, as in
    /// [`Self::verify`].
    pub(crate) fn check_once<B: core::ops::Deref<Target = [u8]>>(
        &self,
        bytes: &Bytes<B>,
        check: impl FnOnce(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let block = match bytes {
            Bytes::Txn(_) => return Ok(()),
            Bytes::Source(_, block) if self.verified.contains(*block) => return Ok(()),
            Bytes::Source(_, block) => *block,
        };
        check(bytes).inspect_err(|&err| self.source.damaged(block, err))?;
        self.verified.insert(block);
        Ok(())
    }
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
            own_blocks: sb.first_data_block.into(),
            sb,
            free_blocks: 0,
            kept_blocks: 0,
            free_inodes: 0,
            state: None,
            verified: Verified::new(),
            inode_tables: Vec::new(),
        };
        let groups = fs.sb.groups as usize;
        let has_room = fs.inode_tables.try_reserve_exact(groups);
        has_room.map_err(|_| Error::NoMemory)?;
        for group in 0..fs.sb.groups {
            fs.own_blocks += fs.sb.own_blocks(group);
            let group = fs.group(group)?;
            fs.free_blocks += group.free_blocks as u64;
            fs.free_inodes += group.free_inodes;
            fs.inode_tables.push(InodeTable {
                start: group.inode_table << fs.sb.block_shift,
                used: group.inodes_used(&fs.sb),
            });
        }
        // Before a replay the descriptors may be of a larger filesystem than
        // the superblock, which comes to its place after them.
        let is_replayed = !fs.sb.needs_recovery;
        let has_more = fs.free_blocks > fs.sb.blocks_count || fs.free_inodes > fs.sb.inodes_count;
        if is_replayed && has_more {
            return Err(Error::Corrupt("free counts"));
        }
        if fs.has_journal() {
            // One that cannot be read fails who uses it.
            let journal = fs.unlinked_inode(fs.sb.journal_inum);
            fs.own_blocks += journal.map_or(0, |inode| inode.size >> fs.sb.block_shift);
        }
        Ok(fs)
    }

    pub fn source(&self) -> &S {
        &self.source
    }

    /// Whether the filesystem was opened to write, by
    /// [`Filesystem::mount`].
    pub fn writable(&self) -> bool {
        self.state.is_some()
    }

    pub fn block_size(&self) -> u32 {
        self.sb.block_size
    }

    /// The journal holds transactions not yet written to their places, so a
    /// read-only open sees the filesystem as of before them.
    pub fn needs_recovery(&self) -> bool {
        self.sb.needs_recovery
    }

    /// Whether the filesystem has a journal of its own.
    pub fn has_journal(&self) -> bool {
        self.sb.compat & superblock::COMPAT_HAS_JOURNAL != 0
    }

    /// The mount options that the superblock has.
    pub fn defaults(&self) -> Defaults {
        self.sb.defaults
    }

    pub fn stats(&self) -> Stats {
        Stats {
            block_size: self.sb.block_size,
            blocks: self.sb.blocks_count,
            own_blocks: self.own_blocks,
            free_blocks: self.free_blocks,
            uncommitted_blocks: self.uncommitted_blocks(),
            reserved_blocks: self.sb.reserved_blocks,
            reserved_for: self.sb.reserved_for,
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
        self.read_inode(ino, false)
    }

    /// Inode `ino` like [`Filesystem::inode`], and also one whose last
    /// link went while it is still in use, before
    /// [`Filesystem::release`] frees it.
    pub fn unlinked_inode(&self, ino: u32) -> Result<Inode, Error> {
        self.read_inode(ino, true)
    }

    /// Inode `ino`, or one without links, from its [bytes](Filesystem::bytes_of)
    /// and not from the disk. They have the same checksum there.
    pub fn inode_from(&self, ino: u32, bytes: &[u8]) -> Result<Inode, Error> {
        if ino == 0 || ino > self.sb.inodes_count || bytes.len() != self.sb.inode_size as usize {
            return Err(Error::Corrupt("inode number"));
        }
        inode::parse(&self.sb, ino, bytes, true)
    }

    /// Inode `ino` if it is a file that was made with `generation`, wherever
    /// the caller has the two from. Nobody may hold it if it has no links.
    pub fn inode_made_with(&self, ino: u32, generation: u32) -> Result<Option<Inode>, Error> {
        let sb = &self.sb;
        let may_be_file = (sb.first_ino..=sb.inodes_count).contains(&ino);
        if ino != inode::ROOT && !may_be_file {
            return Ok(None);
        }
        match self.read_inode(ino, true) {
            // No file ever had the number.
            Err(inode::UNUSED) => Ok(None),
            read => Ok(Some(read?).filter(|inode| inode.generation == generation)),
        }
    }

    /// Where inode `ino` is on the disk, in bytes, and whether it may be in
    /// use.
    fn inode_slot(&self, ino: u32) -> Result<(u64, bool), Error> {
        let sb = &self.sb;
        if ino == 0 || ino > sb.inodes_count {
            return Err(Error::Corrupt("inode number"));
        }
        let index = ino - 1;
        let table = &self.inode_tables[(index / sb.inodes_per_group) as usize];
        let within = index % sb.inodes_per_group;
        let place = table.start + u64::from(within) * u64::from(sb.inode_size);
        Ok((place, within < table.used))
    }

    /// The blocks of the inode table to read with that of inode `ino`, which
    /// is in use: programs look at the files of a directory one after another,
    /// and their inodes lie close to each other. None are past the last inode
    /// in use, where the table may never have been written.
    fn inodes_beside(&self, ino: u32) -> Range<u64> {
        let sb = &self.sb;
        let index = ino - 1;
        let table = &self.inode_tables[(index / sb.inodes_per_group) as usize];
        let per_block = sb.block_size / sb.inode_size;
        let first = table.start >> sb.block_shift;
        let block = first + u64::from(index % sb.inodes_per_group / per_block);
        let end = first + u64::from(table.used.div_ceil(per_block));
        superblock::read_with(block, first..end)
    }

    /// Inode `ino`; with `unlinked`, also one without links.
    pub(crate) fn read_inode(&self, ino: u32, unlinked: bool) -> Result<Inode, Error> {
        let sb = &self.sb;
        let (offset, may_be_used) = self.inode_slot(ino)?;
        if !may_be_used {
            return Err(inode::UNUSED);
        }
        let chunk = sb.inode_size.max(1024);
        let base = offset & !(chunk as u64 - 1);
        let bytes = self.read_bytes_with(base, chunk as usize, Some(self.inodes_beside(ino)))?;
        let start = (offset - base) as usize;
        inode::parse(
            sb,
            ino,
            &bytes[start..start + sb.inode_size as usize],
            unlinked,
        )
    }

    /// `len` bytes at byte `offset`, as the source contract allows, which
    /// keeps them inside one filesystem block: from the running
    /// transaction if it changed that block, else from the blocks committed
    /// but not yet in their places.
    fn read_bytes(&self, offset: u64, len: usize) -> Result<Bytes<'_, S::Bytes>, Error> {
        self.read_bytes_with(offset, len, None)
    }

    /// [`Filesystem::read_bytes`] of bytes in a block of `among`, which are
    /// read together if they are not in memory.
    fn read_bytes_with(
        &self,
        offset: u64,
        len: usize,
        among: Option<Range<u64>>,
    ) -> Result<Bytes<'_, S::Bytes>, Error> {
        if let Some(state) = &self.state {
            let block = offset >> self.sb.block_shift;
            if let Some(bytes) = state.latest(block) {
                let start = (offset - (block << self.sb.block_shift)) as usize;
                return Ok(Bytes::Txn(&bytes[start..start + len]));
            }
        }
        let block = offset >> self.sb.block_shift;
        let bytes = match among {
            None => self.source.read(offset, len)?,
            Some(among) => {
                let shift = self.sb.block_shift;
                let among = among.start << shift..among.end << shift;
                self.source.read_with(offset, len, among)?
            }
        };
        exactly(bytes, len).map(|bytes| Bytes::Source(bytes, block))
    }

    /// Filesystem block `block`.
    pub(crate) fn read_block(&self, block: u64) -> Result<Bytes<'_, S::Bytes>, Error> {
        if block >= self.sb.blocks_count {
            return Err(Error::Corrupt("block number"));
        }
        self.read_bytes(block << self.sb.block_shift, self.sb.block_size as usize)
    }
}

pub(crate) fn read_exact<S: BlockSource>(
    source: &S,
    offset: u64,
    len: usize,
) -> Result<S::Bytes, Error> {
    exactly(source.read(offset, len)?, len)
}

fn exactly<B: core::ops::Deref<Target = [u8]>>(bytes: B, len: usize) -> Result<B, Error> {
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

pub(crate) fn set16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn set32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::{Verified, VERIFIED_SLOTS};

    #[test]
    fn verified_blocks() {
        let slots = VERIFIED_SLOTS as u64;
        let verified = Verified::new();
        let blocks = [0, 7, slots + 1, 5 * slots - 1];
        for block in blocks {
            assert!(!verified.contains(block));
            verified.insert(block);
            assert!(verified.contains(block));
            assert!(!verified.contains(block + slots));
        }
        // One that shares the slot of another takes it.
        verified.insert(slots + 7);
        assert!(verified.contains(slots + 7) && !verified.contains(7));
        // Few blocks are looked up, and more than there are slots are found.
        verified.forget(slots, 8);
        assert!(!verified.contains(slots + 1) && !verified.contains(slots + 7));
        assert!(verified.contains(0) && verified.contains(5 * slots - 1));
        verified.forget(1, 5 * slots - 1);
        assert!(verified.contains(0) && !verified.contains(5 * slots - 1));
        // A block whose count is too large is never held.
        let far = slots << 32;
        verified.insert(far);
        assert!(!verified.contains(far) && verified.contains(0));
    }
}
