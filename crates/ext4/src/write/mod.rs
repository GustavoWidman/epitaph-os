//! Writing: the running transaction, mount, commit, checkpoint and
//! unmount, and the types of the calls that change the filesystem.
//!
//! A change reads blocks through the transaction and copies each block it
//! changes into it, so later reads see the change. Bitmap checksums, group
//! descriptor checksums of those groups and the superblock's free counts and
//! checksum are brought up to date once, when the transaction commits.
//!
//! A commit appends the transaction to the journal's log and keeps its
//! blocks in memory, as the latest committed contents of blocks not yet in
//! their places, which every read and every change looks at after the
//! running transaction and before the disk. A checkpoint writes them to
//! their places once the log runs short of room, and at unmount. A commit
//! splits into a part that needs the filesystem ([`Filesystem::prepare_commit`]
//! and [`Filesystem::finish_commit`]) and the writes between them
//! ([`Commit::write`]), which do not, so changes can go on into a new
//! running transaction while the last one reaches the disk.
//!
//! Blocks freed by a transaction are not handed out again before it has
//! committed: until then a crash would leave them with their old owner.
//! When the log still holds a copy of a block the transaction frees, the
//! transaction revokes it, and the copy leaves memory once the transaction
//! has committed, so neither replay nor a checkpoint writes it over what
//! the block holds next.

mod bitmap;
mod commit;
mod dir;
mod extent;
pub(crate) mod group;
mod inode;
mod ops;
mod room;
mod search;
mod trim;
mod txn;
mod xattr;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Range;
use core::sync::atomic::{AtomicI64, AtomicU32, Ordering};

use crate::crc::crc32c;
use crate::inode::{AsOf, Inode};
use crate::journal::{Block, Journal};
use crate::superblock::{self, INCOMPAT_RECOVER};
use crate::{le16, le32, set16, set32, BlockDevice, BlockSource, Error, Filesystem, Lock, Locks};
use crate::{Options, Rank, Time, Xattr};
use bitmap::Runs;
pub use commit::{Checkpoint, Commit};
use group::Groups;
use search::Longest;
use trim::Trims;
pub use trim::{Trim, Trimming};
pub use txn::Room;
use txn::Txn;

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
/// sticky), owner and the extended attributes it starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewNode<'a> {
    pub kind: NodeKind<'a>,
    pub perm: u16,
    pub uid: u32,
    pub gid: u32,
    pub xattrs: &'a [Xattr],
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
    /// Put a character device with number 0, 0 of this owner where the
    /// source was, in the same transaction. An existing target is replaced
    /// only with `replace`.
    Whiteout { replace: bool, uid: u32, gid: u32 },
}

impl Rename {
    fn spares_target(self) -> bool {
        matches!(
            self,
            Rename::NoReplace | Rename::Whiteout { replace: false, .. }
        )
    }
}

/// The inodes a change of one name wrote, as they are on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    /// The one the name is or was of.
    pub inode: Inode,
    /// The directory the name is or was in.
    pub dir: Inode,
}

/// The inodes a rename wrote, as they are on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renamed {
    /// The directory of the old name.
    pub from: Inode,
    /// That of the new one, if it is another.
    pub to: Option<Inode>,
    pub moved: Inode,
    /// The one the new name was of. It has the old name after an exchange,
    /// and one link fewer otherwise.
    pub other: Option<Inode>,
    /// The number of the inode the old name is of.
    pub left: Option<u32>,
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
    /// The blocks read as zeros until marked written.
    pub unwritten: bool,
    /// The blocks were allocated by the call that returned the run.
    pub fresh: bool,
}

/// A commit, checkpoint or trim taken out of the filesystem and not yet
/// handed back.
enum InFlight {
    /// The commit of the transaction with this sequence (`None` without a
    /// journal), and the blocks it freed, which stay out of the allocator's
    /// reach until it has finished.
    Commit {
        sequence: Option<u32>,
        freed: Runs,
    },
    Checkpoint,
    /// The free blocks that a trim discards, out of the allocator's reach
    /// until it has finished.
    Trim(Runs),
}

/// The superblock names the first orphan and each inode names the next
/// in its deletion time. Keep the reverse links too, so releasing files
/// in arbitrary order need not scan or shift the rest of the list.
#[derive(Default)]
struct Orphans {
    head: u32,
    /// Zero marks the head. No entry means the inode is not an orphan.
    previous: BTreeMap<u32, u32>,
}

/// What a mounted filesystem keeps besides the transaction.
pub(crate) struct State<L: Locks> {
    txn: Txn<L>,
    /// The latest committed contents of blocks not yet in their places:
    /// those of transactions in the log, and without a journal those of the
    /// commit being written.
    committed: BTreeMap<u64, Block>,
    /// What the running transaction has of the groups.
    pub(crate) groups: Groups<L>,
    in_flight: Option<InFlight>,
    trims: Trims,
    longest: Longest,
    journal: Option<Journal>,
    orphans: L::Mutex<Orphans>,
    above: L::Spin<dir::Above>,
    layouts: dir::Layouts<L>,
    /// The generation the next inode gets.
    generation: AtomicU32,
    /// The time of the latest change, for the commit block.
    now: Latest,
    /// The group the next directory search starts from.
    dir_rotor: AtomicU32,
    /// A commit failed: the disk holds an unknown mix, so nothing more is
    /// written.
    failed: bool,
    /// The superblock on disk says the filesystem was unmounted cleanly,
    /// so the next commit marks it in use first.
    clean: bool,
    /// See [`Filesystem::fail_allocation`].
    #[cfg(feature = "craft")]
    allocations_left: L::Spin<Option<u32>>,
    /// See [`Filesystem::room_asked`].
    #[cfg(feature = "craft")]
    asked: AtomicU32,
}

/// The time of the latest change. Of two changes at once it may have the
/// seconds of one and the nanoseconds of the other.
struct Latest(AtomicI64, AtomicU32);

impl Latest {
    fn new(now: Time) -> Self {
        Self(now.sec.into(), now.nsec.into())
    }

    fn set(&self, now: Time) {
        self.0.store(now.sec, Ordering::Relaxed);
        self.1.store(now.nsec, Ordering::Relaxed);
    }

    fn get(&self) -> Time {
        Time {
            sec: self.0.load(Ordering::Relaxed),
            nsec: self.1.load(Ordering::Relaxed),
        }
    }
}

impl<L: Locks> State<L> {
    /// Block `block` as the next commit would leave it, if it differs from
    /// the disk: from the running transaction, else from the blocks
    /// committed but not yet in place.
    pub(crate) fn latest(&self, block: u64) -> Option<Block> {
        let running = self.txn.get(block);
        running.or_else(|| self.committed.get(&block).cloned())
    }

    /// [`State::latest`] of a block with inodes, and what copies of them are
    /// as of.
    pub(crate) fn latest_inodes(&self, block: u64) -> (Option<Block>, AsOf) {
        let (running, as_of) = self.txn.get_inodes(block);
        let latest = running.or_else(|| self.committed.get(&block).cloned());
        (latest, as_of)
    }

    /// The free blocks that the commit or trim in flight keeps, if one is.
    fn held_in_flight(&self) -> Option<&Runs> {
        match &self.in_flight {
            Some(InFlight::Commit { freed, .. }) => Some(freed),
            Some(InFlight::Trim(held)) => Some(held),
            _ => None,
        }
    }
}

impl<S: BlockSource> Filesystem<S> {
    pub(crate) fn state(&mut self) -> Result<&mut State<S::Locks>, Error> {
        self.running()?;
        self.state.as_mut().ok_or(Error::Invalid)
    }

    /// What a filesystem to write keeps, while no commit has failed.
    pub(crate) fn running(&self) -> Result<&State<S::Locks>, Error> {
        let state = self.state.as_ref().ok_or(Error::Invalid)?;
        if state.failed {
            return Err(Error::Io);
        }
        Ok(state)
    }

    /// Has `edit` change block `block` in the transaction, in one hold:
    /// nobody reads half of what it does. It is a short one and looks at no
    /// other block. The block gets there the first time, from its committed
    /// contents or the source.
    pub(crate) fn edit<R>(
        &self,
        block: u64,
        edit: impl FnOnce(&mut [u8]) -> R,
    ) -> Result<R, Error> {
        let state = self.state.as_ref().ok_or(Error::Invalid)?;
        let edit = match state.txn.edit(block, edit) {
            Ok(done) => return Ok(done),
            Err(edit) => edit,
        };
        if block >= self.sb.blocks_count {
            return Err(Error::Corrupt("block number"));
        }
        let bytes = match state.committed.get(&block) {
            Some(committed) => committed.clone(),
            None => {
                let (offset, len) = (block << self.sb.block_shift, self.sb.block_size as usize);
                Arc::new(crate::read_exact(&self.source, offset, len)?.to_vec())
            }
        };
        state.txn.bring(block, bytes);
        let done = state.txn.edit(block, edit);
        Ok(done.unwrap_or_else(|_| unreachable!("the block was brought")))
    }

    /// Brings block `block` into the transaction, so that an edit of it
    /// cannot fail after other changes.
    pub(crate) fn ready(&self, block: u64) -> Result<(), Error> {
        self.edit(block, |_| ())
    }

    /// Gives block `block` the contents `bytes` in the transaction, whatever
    /// it held.
    pub(crate) fn put(&self, block: u64, bytes: Vec<u8>) -> Result<(), Error> {
        if block >= self.sb.blocks_count {
            return Err(Error::Corrupt("block number"));
        }
        let state = self.state.as_ref().ok_or(Error::Invalid)?;
        state.txn.put(block, bytes);
        Ok(())
    }

    /// Where the superblock is: its block and its place there.
    fn sb_location(&self) -> (u64, Range<usize>) {
        let block = superblock::OFFSET >> self.sb.block_shift;
        let at = (superblock::OFFSET - (block << self.sb.block_shift)) as usize;
        (block, at..at + superblock::LEN)
    }

    /// [`Filesystem::edit`] for the superblock's 1024 bytes.
    pub(crate) fn edit_sb<R>(&self, edit: impl FnOnce(&mut [u8]) -> R) -> Result<R, Error> {
        let (block, at) = self.sb_location();
        self.edit(block, |bytes| edit(&mut bytes[at]))
    }

    /// Blocks the running transaction changed.
    pub fn pending_blocks(&self) -> usize {
        self.state.as_ref().map_or(0, |state| state.txn.len())
    }

    /// The most blocks one transaction may change, a quarter of the
    /// journal; past it the caller should commit between changes. See also
    /// [`Filesystem::limit_transaction`].
    pub fn transaction_limit(&self) -> usize {
        self.state
            .as_ref()
            .and_then(|state| state.journal.as_ref())
            .map_or(4096, |journal| journal.capacity() as usize / 4)
    }

    /// Brings directory leaf, bitmap and descriptor checksums and the
    /// superblock's counts and checksum up to date before any block leaves
    /// the running transaction, with or without a journal.
    fn finish_transaction(&mut self) -> Result<(), Error> {
        let state = self.state()?;
        state.txn.seal_leaves(|bytes, seed| {
            let at = bytes.len() - crate::dir::TAIL_LEN;
            let sum = crate::dir::leaf_checksum(seed, &bytes[..at]);
            set32(bytes, at + 8, sum);
        });
        let groups = state.groups.take_changed();
        let now = state.now.get();
        for group in groups {
            self.update_bitmap_checksums(group)?;
        }
        let free_blocks = self.free_blocks.load(Ordering::Acquire);
        let free_inodes = self.free_inodes.load(Ordering::Acquire);
        let is_64bit = self.sb.is_64bit;
        let csum = self.sb.csum_seed.is_some();
        // The superblock records whole seconds. Successive commits can
        // share its last logged copy when the counters also stayed put.
        // Always finish a block the transaction itself touched, including
        // orphan list and recovery flag changes that need a new checksum.
        let (block, at) = self.sb_location();
        let state = self.running()?;
        if !state.txn.contains(block)
            && state.committed.get(&block).is_some_and(|bytes| {
                let sb = &bytes[at];
                le32(sb, 0x30) == now.sec as u32
                    && le32(sb, 0x0C) == free_blocks as u32
                    && (!is_64bit || le32(sb, 0x158) == (free_blocks >> 32) as u32)
                    && le32(sb, 0x10) == free_inodes
            })
        {
            return Ok(());
        }
        self.edit_sb(|sb| {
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
        })
    }

    /// Records the time of the change being made.
    pub(crate) fn stamp(&self, now: Time) -> Result<(), Error> {
        self.running()?.now.set(now);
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
    /// inodes on the orphan list that a crash left there. A list that names
    /// what cannot be on it ends there, as on Linux. `now` stamps the mount.
    ///
    /// Refuses with `Unsupported` what [`Filesystem::open`] refuses for a
    /// writable open (but `needs_recovery`, which it replays), and
    /// `meta_bg`, `quota`, `project` or a filesystem without `extent`,
    /// which this writer does not handle.
    pub fn mount(source: S, now: Time) -> Result<Self, Error> {
        // Each step is its own function so that no step's frame stays on
        // the stack under the next: a kernel thread's stack is small.
        let mut fs = Self::recover(source)?;
        fs.begin(now)?;
        fs.write_in_place()?;
        fs.release_orphans()?;
        fs.release_orphan_file()?;
        fs.commit()?;
        Ok(fs)
    }

    /// Opens the filesystem on `source`, refuses what the writer does not
    /// handle, and replays the journal if it needs recovery.
    #[inline(never)]
    fn recover(source: S) -> Result<Self, Error> {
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
        match fs.open_journal()? {
            Some(mut journal) if fs.sb.needs_recovery || journal.start() != 0 => {
                fs.replay(&mut journal)?;
                // The replay rewrote the superblock and descriptors.
                Self::open(fs.source, Options { read_only: true })
            }
            _ => Ok(fs),
        }
    }

    /// Starts writing: sets up the running transaction and marks the
    /// filesystem mounted, and in use if it has a journal.
    #[inline(never)]
    fn begin(&mut self, now: Time) -> Result<(), Error> {
        let mut journal = self.open_journal()?;
        if let Some(journal) = &mut journal {
            self.set_journal_features(journal)?;
            self.write_journal_superblock(journal, 0)?;
        }
        let (orphans, cut_after) = self.orphan_chain()?;
        self.state = Some(State {
            txn: Txn::new(),
            committed: BTreeMap::new(),
            groups: Groups::new(),
            in_flight: None,
            trims: Trims::default(),
            longest: Longest::new(self.sb.groups),
            journal,
            orphans: Lock::new(orphans, Rank::Orphans),
            layouts: dir::Layouts::new(),
            above: Lock::new(dir::Above::new(), Rank::Leaf),
            generation: AtomicU32::new((now.sec as u32) ^ now.nsec.rotate_left(16)),
            now: Latest::new(now),
            dir_rotor: AtomicU32::new(0),
            failed: false,
            clean: false,
            #[cfg(feature = "craft")]
            allocations_left: Lock::new(None, Rank::Leaf),
            #[cfg(feature = "craft")]
            asked: AtomicU32::new(0),
        });
        if let Some(last) = cut_after {
            self.cut_orphans(last)?;
        }
        let has_journal = self
            .state
            .as_ref()
            .is_some_and(|state| state.journal.is_some());
        self.edit_sb(|sb| {
            if has_journal {
                let incompat = le32(sb, 0x60) | INCOMPAT_RECOVER;
                set32(sb, 0x60, incompat);
            }
            set32(sb, 0x2C, now.sec as u32);
            let count = le16(sb, 0x34).wrapping_add(1);
            set16(sb, 0x34, count);
        })?;
        self.finish_transaction()
    }
}
