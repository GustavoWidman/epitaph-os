//! Writing: the running transaction, mount, commit and unmount, and the
//! types of the calls that change the filesystem.
//!
//! A change reads blocks through the transaction and copies each block it
//! changes into it, so later reads see the change. Bitmap checksums, group
//! descriptor checksums of those groups and the superblock's free counts and
//! checksum are brought up to date once, when the transaction commits.
//! Blocks freed by the running transaction are not handed out again before
//! it commits: until then a crash would leave them with their old owner.

mod bitmap;
mod dir;
mod extent;
mod inode;
mod ops;
mod xattr;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::crc::crc32c;
use crate::journal::Journal;
use crate::superblock::{self, INCOMPAT_RECOVER};
use crate::{le16, le32, set16, set32, BlockDevice, BlockSource, Error, Filesystem, Options, Time};

/// What a new inode is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind<'a> {
    Regular,
    Directory,
    Symlink(&'a [u8]),
    CharDevice(u32, u32),
    BlockDevice(u32, u32),
    Fifo,
    Socket,
}

/// A node to create: its kind, permission bits (with setuid, setgid and
/// sticky) and owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewNode<'a> {
    pub kind: NodeKind<'a>,
    pub perm: u16,
    pub uid: u32,
    pub gid: u32,
}

/// A change of an inode's attributes. Every change also sets `ctime`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attr {
    pub perm: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub atime: Option<Time>,
    pub mtime: Option<Time>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rename {
    /// Replace the target if it exists.
    Replace,
    /// Fail with `Exists` if the target exists.
    NoReplace,
    /// Swap source and target, which must both exist.
    Exchange,
}

/// How `set_xattr` treats an attribute that exists, or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XattrSet {
    Any,
    /// Fail with `Exists` if it exists.
    Create,
    /// Fail with `NotFound` unless it exists.
    Replace,
}

/// A run of a file's blocks on disk: logical block `logical` and the
/// `len - 1` after it live from filesystem block `physical` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub logical: u64,
    pub physical: u64,
    pub len: u64,
}

/// The metadata blocks the running transaction changed, by block number.
#[derive(Default)]
pub(crate) struct Txn {
    blocks: BTreeMap<u64, Box<[u8]>>,
}

impl Txn {
    pub(crate) fn get(&self, block: u64) -> Option<&[u8]> {
        self.blocks.get(&block).map(|bytes| &bytes[..])
    }
}

/// What a mounted filesystem keeps besides the transaction.
pub(crate) struct State {
    pub(crate) txn: Txn,
    /// Blocks the running transaction freed: start and length.
    freed: BTreeMap<u64, u64>,
    /// Groups whose bitmaps changed, for their checksums.
    dirty_groups: BTreeSet<u32>,
    journal: Option<Journal>,
    /// The orphan list as on disk, head first.
    orphans: Vec<u32>,
    /// The generation the next inode gets.
    generation: u32,
    /// The time of the latest change, for the commit block.
    now: Time,
    /// The group the next directory search starts from.
    dir_rotor: u32,
    /// A commit failed: the disk holds an unknown mix, so nothing more is
    /// written.
    failed: bool,
    /// The superblock on disk says the filesystem was unmounted cleanly,
    /// so the next commit marks it in use first.
    clean: bool,
}

impl<S: BlockSource> Filesystem<S> {
    pub(crate) fn state(&mut self) -> Result<&mut State, Error> {
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        if state.failed {
            return Err(Error::Io);
        }
        Ok(state)
    }

    /// Block `block`, in the transaction, to change: copied there from the
    /// source the first time.
    pub(crate) fn block_mut(&mut self, block: u64) -> Result<&mut [u8], Error> {
        if block >= self.sb.blocks_count {
            return Err(Error::Corrupt("block number"));
        }
        let shift = self.sb.block_shift;
        let len = self.sb.block_size as usize;
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        Ok(match state.txn.blocks.entry(block) {
            alloc::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            alloc::collections::btree_map::Entry::Vacant(entry) => {
                let bytes = crate::read_exact(&self.source, block << shift, len)?;
                entry.insert(bytes.to_vec().into_boxed_slice())
            }
        })
    }

    /// Block `block` in the transaction, zeroed, for a block that held
    /// nothing worth reading.
    pub(crate) fn block_new(&mut self, block: u64) -> Result<&mut [u8], Error> {
        if block >= self.sb.blocks_count {
            return Err(Error::Corrupt("block number"));
        }
        let len = self.sb.block_size as usize;
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        let bytes = alloc::vec![0u8; len].into_boxed_slice();
        state.txn.blocks.insert(block, bytes);
        Ok(state.txn.blocks.get_mut(&block).expect("just inserted"))
    }

    /// The superblock's 1024 bytes, in the transaction.
    pub(crate) fn sb_mut(&mut self) -> Result<&mut [u8], Error> {
        let block = superblock::OFFSET >> self.sb.block_shift;
        let at = (superblock::OFFSET - (block << self.sb.block_shift)) as usize;
        Ok(&mut self.block_mut(block)?[at..at + superblock::LEN])
    }

    /// Blocks the running transaction changed.
    pub fn pending_blocks(&self) -> usize {
        self.state
            .as_ref()
            .map_or(0, |state| state.txn.blocks.len())
    }

    /// The most blocks one transaction may change, a quarter of the
    /// journal; past it the caller should commit between changes.
    pub fn transaction_limit(&self) -> usize {
        self.state
            .as_ref()
            .and_then(|state| state.journal.as_ref())
            .map_or(4096, |journal| journal.capacity() as usize / 4)
    }

    /// Brings the checksums of the changed groups' bitmaps and descriptors,
    /// and the superblock's counts and checksum, up to date.
    fn finish_transaction(&mut self) -> Result<(), Error> {
        let state = self.state()?;
        let groups = core::mem::take(&mut state.dirty_groups);
        let now = state.now;
        for group in groups {
            self.update_bitmap_checksums(group)?;
        }
        let (free_blocks, free_inodes) = (self.free_blocks, self.free_inodes);
        let is_64bit = self.sb.is_64bit;
        let csum = self.sb.csum_seed.is_some();
        let sb = self.sb_mut()?;
        set32(sb, 0x0C, free_blocks as u32);
        if is_64bit {
            set32(sb, 0x158, (free_blocks >> 32) as u32);
        }
        set32(sb, 0x10, free_inodes);
        set32(sb, 0x30, now.sec as u32);
        if csum {
            let crc = crc32c(!0, &sb[..superblock::CHECKSUM_AT]);
            set32(sb, superblock::CHECKSUM_AT, crc);
        }
        Ok(())
    }

    /// Records the time of the change being made.
    pub(crate) fn stamp(&mut self, now: Time) -> Result<(), Error> {
        self.state()?.now = now;
        Ok(())
    }
}

/// Quota files the writer would have to keep in step with every
/// allocation.
const RO_COMPAT_QUOTA: u32 = 0x100;
const RO_COMPAT_PROJECT: u32 = 0x2000;

impl<S: BlockDevice> Filesystem<S> {
    /// Opens the filesystem on `source` to write it: replays the journal
    /// if it needs recovery, marks the filesystem in use, and frees the
    /// inodes on the orphan list that a crash left there. `now` stamps the
    /// mount.
    ///
    /// Refuses with `Unsupported` what [`Filesystem::open`] refuses for a
    /// writable open (but `needs_recovery`, which it replays), and
    /// `meta_bg`, `quota`, `project` or a filesystem without `extent`,
    /// which this writer does not handle.
    pub fn mount(source: S, now: Time) -> Result<Self, Error> {
        let fs = Self::open(source, Options { read_only: true })?;
        superblock::check_features(
            fs.sb.incompat & !INCOMPAT_RECOVER,
            fs.sb.ro_compat,
            Options { read_only: false },
        )?;
        if fs.sb.first_meta_bg.is_some() {
            return Err(Error::Unsupported("meta_bg"));
        }
        if fs.sb.incompat & superblock::INCOMPAT_EXTENTS == 0 {
            return Err(Error::Unsupported("extent"));
        }
        for (bit, name) in [(RO_COMPAT_QUOTA, "quota"), (RO_COMPAT_PROJECT, "project")] {
            if fs.sb.ro_compat & bit != 0 {
                return Err(Error::Unsupported(name));
            }
        }
        let mut fs = match fs.open_journal()? {
            Some(mut journal) if fs.sb.needs_recovery || journal.start() != 0 => {
                fs.replay(&mut journal)?;
                // The replay rewrote the superblock and descriptors.
                Self::open(fs.source, Options { read_only: true })?
            }
            _ => fs,
        };
        let mut journal = fs.open_journal()?;
        if let Some(journal) = &mut journal {
            fs.set_journal_features(journal)?;
            fs.write_journal_superblock(journal, 0)?;
        }
        let orphans = fs.orphan_chain()?;
        fs.state = Some(State {
            txn: Txn::default(),
            freed: BTreeMap::new(),
            dirty_groups: BTreeSet::new(),
            journal,
            orphans,
            generation: (now.sec as u32) ^ now.nsec.rotate_left(16),
            now,
            dir_rotor: 0,
            failed: false,
            clean: false,
        });
        let has_journal = fs
            .state
            .as_ref()
            .is_some_and(|state| state.journal.is_some());
        let sb = fs.sb_mut()?;
        if has_journal {
            let incompat = le32(sb, 0x60) | INCOMPAT_RECOVER;
            set32(sb, 0x60, incompat);
        }
        set32(sb, 0x2C, now.sec as u32);
        let count = le16(sb, 0x34).wrapping_add(1);
        set16(sb, 0x34, count);
        fs.finish_transaction()?;
        fs.write_in_place()?;
        fs.release_orphans()?;
        fs.release_orphan_file()?;
        fs.commit()?;
        Ok(fs)
    }

    /// Writes the running transaction to the journal and then to its
    /// places. Once it returns, the changes survive a crash. A failure
    /// leaves the filesystem failed: every later change fails with `Io`,
    /// and a remount replays what the journal holds.
    pub fn commit(&mut self) -> Result<(), Error> {
        if self.state()?.txn.blocks.is_empty() {
            return Ok(());
        }
        let state = self.state()?;
        if state.clean && state.journal.is_some() {
            state.clean = false;
            let sb = self.sb_mut()?;
            let incompat = le32(sb, 0x60) | INCOMPAT_RECOVER;
            set32(sb, 0x60, incompat);
        }
        self.finish_transaction()?;
        let result = self.commit_transaction();
        if result.is_err() {
            if let Some(state) = self.state.as_mut() {
                state.failed = true;
            }
        }
        result
    }

    fn commit_transaction(&mut self) -> Result<(), Error> {
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        let mut journal = state.journal.take();
        let now = (state.now.sec, state.now.nsec);
        let result = match &mut journal {
            Some(journal) => {
                let state = self.state.as_ref().ok_or(Error::Invalid)?;
                let blocks: Vec<(u64, &[u8])> = state
                    .txn
                    .blocks
                    .iter()
                    .map(|(&block, bytes)| (block, &bytes[..]))
                    .collect();
                self.journal_transaction(journal, &blocks, now)
            }
            None => Ok(()),
        };
        self.state.as_mut().ok_or(Error::Invalid)?.journal = journal;
        result?;
        self.write_in_place()
    }

    /// Writes the transaction's blocks to their places, flushes, and starts
    /// an empty one. Safe on its own only while the log is empty or holds
    /// the same blocks.
    fn write_in_place(&mut self) -> Result<(), Error> {
        let bs = self.sb.block_size as u64;
        let state = self.state.as_ref().ok_or(Error::Invalid)?;
        let list: Vec<(u64, &[u8])> = state
            .txn
            .blocks
            .iter()
            .map(|(&block, bytes)| (block * bs, &bytes[..]))
            .collect();
        if !list.is_empty() {
            self.source.write(&list)?;
        }
        self.source.flush()?;
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        state.txn.blocks.clear();
        let freed = core::mem::take(&mut state.freed);
        for (start, len) in freed {
            self.source.discard(start, len);
        }
        Ok(())
    }

    /// Commits, marks the journal empty and the filesystem cleanly
    /// unmounted. The filesystem stays usable: a later change marks it in
    /// use again when it commits.
    pub fn unmount(&mut self) -> Result<(), Error> {
        self.commit()?;
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        let mut journal = state.journal.take();
        if let Some(journal) = &mut journal {
            self.write_journal_superblock(journal, 0)?;
        }
        let has_journal = journal.is_some();
        self.state.as_mut().ok_or(Error::Invalid)?.journal = journal;
        if has_journal {
            let sb = self.sb_mut()?;
            let incompat = le32(sb, 0x60) & !INCOMPAT_RECOVER;
            set32(sb, 0x60, incompat);
        }
        self.finish_transaction()?;
        self.write_in_place()?;
        self.state()?.clean = true;
        Ok(())
    }
}
