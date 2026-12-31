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
mod faults;
mod grow;
mod in_place;
mod inode;
mod names;
mod ops;
mod rest;
mod search;
mod steps;
mod trim;
mod xattr;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;

use crate::crc::crc32c;
use crate::inode::Inode;
use crate::journal::{copy_of, Block, Journal};
use crate::superblock::{self, Group, INCOMPAT_RECOVER};
use crate::{le16, le32, set16, set32, BlockDevice, BlockSource, Error, Filesystem, Options};
use crate::{Time, Xattr};
use bitmap::{Damaged, Runs};
pub use commit::{Checkpoint, Commit};
pub use faults::{AllTold, Fault, Faults, Told};
pub use grow::{Backups, Growth};
pub use rest::{NoResume, Rest, Unlinked};
use search::Longest;
use trim::Trims;
pub use trim::{Trim, Trimming};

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

/// The metadata blocks the running transaction changed, by block number.
/// Each is the transaction's own until it commits, so a change edits it
/// without a copy; a commit then shares it with the committed blocks and
/// with the commit's writes.
#[derive(Default)]
pub(crate) struct Txn {
    blocks: BTreeMap<u64, Block>,
    /// Directory leaves edited in place, by physical block and inode seed.
    /// Their tails stay in place. Only the checksum needs updating.
    leaves: BTreeMap<u64, u32>,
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
pub(crate) struct State {
    pub(crate) txn: Txn,
    /// The latest committed contents of blocks not yet in their places:
    /// those of transactions in the log, and without a journal those of the
    /// commit being written.
    committed: BTreeMap<u64, Block>,
    /// Blocks the running transaction freed.
    freed: Runs,
    in_flight: Option<InFlight>,
    trims: Trims,
    longest: Longest,
    damaged: Damaged,
    /// Descriptors written in this transaction, until their bitmap
    /// checksums are finalized. Inode lookups reuse the parsed fields.
    pub(crate) dirty_groups: BTreeMap<u32, Group>,
    journal: Option<Journal>,
    orphans: Orphans,
    /// The files whose blocks past their end, or all of them, go in more than
    /// one transaction. They are on the orphan list until the last.
    cuts: BTreeSet<u32>,
    /// See [`Filesystem::is_unfinished`].
    unfinished: BTreeSet<u32>,
    above: dir::Above,
    /// The generation the next inode gets.
    generation: u32,
    /// The time of the latest change, for the commit block.
    now: Time,
    /// The group the next directory search starts from.
    dir_rotor: u32,
    /// The superblock in its place may be of a smaller filesystem.
    grown: bool,
    /// A commit failed: the disk holds an unknown mix, so nothing more is
    /// written.
    failed: bool,
    /// The superblock on disk says the filesystem was unmounted cleanly,
    /// so the next commit marks it in use first.
    clean: bool,
    /// It said so when the filesystem was mounted. Without a journal only
    /// `e2fsck` can say it again of one that crashed.
    was_whole: bool,
    /// See [`Filesystem::fail_allocation`].
    #[cfg(feature = "craft")]
    allocations_left: Option<u32>,
}

impl State {
    /// Block `block` as the next commit would leave it, if it differs from
    /// the disk: from the running transaction, else from the blocks
    /// committed but not yet in place.
    pub(crate) fn latest(&self, block: u64) -> Option<&[u8]> {
        self.txn
            .blocks
            .get(&block)
            .or_else(|| self.committed.get(&block))
            .map(|bytes| &bytes[..])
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
    /// Whether changes can reach the disk: it was opened to write, and no
    /// commit has failed since.
    pub fn takes_changes(&self) -> bool {
        self.state.as_ref().is_some_and(|state| !state.failed)
    }

    /// Ends the changes, as a commit that fails does: every later one fails
    /// with [`Error::Io`], and the next mount finds the filesystem as the
    /// last commit left it.
    pub fn abort(&mut self) {
        if let Some(state) = self.state.as_mut() {
            state.failed = true;
        }
    }

    pub(crate) fn state(&mut self) -> Result<&mut State, Error> {
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        if state.failed {
            return Err(Error::Io);
        }
        Ok(state)
    }

    /// Block `block`, in the transaction, to change: copied there the first
    /// time from its committed contents, or the source.
    pub(crate) fn block_mut(&mut self, block: u64) -> Result<&mut [u8], Error> {
        if block >= self.sb.blocks_count {
            return Err(Error::Corrupt("block number"));
        }
        let shift = self.sb.block_shift;
        let len = self.sb.block_size as usize;
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        let bytes = match state.txn.blocks.entry(block) {
            alloc::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            alloc::collections::btree_map::Entry::Vacant(entry) => {
                let bytes = match state.committed.get(&block) {
                    Some(committed) => committed.clone(),
                    None => {
                        Arc::new(crate::read_exact(&self.source, block << shift, len)?.to_vec())
                    }
                };
                entry.insert(bytes)
            }
        };
        // A block shared with the committed ones is copied here.
        Ok(&mut Arc::make_mut(bytes)[..])
    }

    /// Brings block `block` into the transaction as it is, so that
    /// [`Filesystem::block_mut`] with it needs neither memory nor the source.
    pub(crate) fn own_block(&mut self, block: u64) -> Result<(), Error> {
        let len = self.sb.block_size as usize;
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        if state.txn.blocks.contains_key(&block) {
            return Ok(());
        }
        let bytes = match state.committed.get(&block) {
            Some(committed) => copy_of(committed)?,
            None => {
                let at = block << self.sb.block_shift;
                copy_of(&crate::read_exact(&self.source, at, len)?)?
            }
        };
        state.txn.blocks.insert(block, Arc::new(bytes));
        Ok(())
    }

    /// Block `block` in the transaction, zeroed, for a block that held
    /// nothing worth reading.
    pub(crate) fn block_new(&mut self, block: u64) -> Result<&mut [u8], Error> {
        if block >= self.sb.blocks_count {
            return Err(Error::Corrupt("block number"));
        }
        let len = self.sb.block_size as usize;
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        // A directory leaf can become the root of an htree.
        state.txn.leaves.remove(&block);
        state
            .txn
            .blocks
            .insert(block, Arc::new(alloc::vec![0u8; len]));
        let bytes = state.txn.blocks.get_mut(&block).expect("just inserted");
        Ok(&mut Arc::make_mut(bytes)[..])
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

    /// The superblock's block, and where in it the superblock begins.
    pub(crate) fn superblock_place(&self) -> (u64, usize) {
        let block = superblock::OFFSET >> self.sb.block_shift;
        let at = superblock::OFFSET - (block << self.sb.block_shift);
        (block, at as usize)
    }

    /// Whether the running transaction can do without the superblock. It
    /// records whole seconds, so successive commits can share its last logged
    /// copy when the counts also stayed put. One that the transaction itself
    /// touched always needs a new checksum, also for changes of the orphan
    /// list and the recovery flag.
    fn has_logged_superblock(&self) -> bool {
        let Some(state) = &self.state else {
            return false;
        };
        let (block, at) = self.superblock_place();
        !state.txn.blocks.contains_key(&block)
            && state.committed.get(&block).is_some_and(|bytes| {
                let sb = &bytes[at..];
                le32(sb, 0x30) == state.now.sec as u32
                    && le32(sb, 0x0C) == self.free_blocks as u32
                    && (!self.sb.is_64bit || le32(sb, 0x158) == (self.free_blocks >> 32) as u32)
                    && le32(sb, 0x10) == self.free_inodes
            })
    }

    /// Brings the superblock into the transaction if that has to have it, so
    /// that [`Filesystem::finish_transaction`] needs no memory.
    fn ready_superblock(&mut self) -> Result<(), Error> {
        match self.has_logged_superblock() {
            true => Ok(()),
            false => self.own_block(self.superblock_place().0),
        }
    }

    /// Brings directory leaf, bitmap and descriptor checksums and the
    /// superblock's counts and checksum up to date before any block leaves
    /// the running transaction, with or without a journal. The blocks are the
    /// transaction's own, but for the superblock, for which there is
    /// [`Filesystem::ready_superblock`]. After a failure the whole may be done
    /// again.
    fn finish_transaction(&mut self) -> Result<(), Error> {
        let state = self.state()?;
        for (block, &seed) in &state.txn.leaves {
            let bytes = state.txn.blocks.get_mut(block);
            let bytes = bytes.expect("dirty directory leaf");
            let bytes = Arc::make_mut(bytes);
            let at = bytes.len() - crate::dir::TAIL_LEN;
            let sum = crate::dir::leaf_checksum(seed, &bytes[..at]);
            set32(bytes, at + 8, sum);
        }
        let now = state.now;
        let groups = core::mem::take(&mut state.dirty_groups);
        let summed = groups
            .keys()
            .try_for_each(|&group| self.update_bitmap_checksums(group));
        let state = self.state()?;
        if let Err(err) = summed {
            state.dirty_groups = groups;
            return Err(err);
        }
        state.txn.leaves.clear();
        if self.has_logged_superblock() {
            return Ok(());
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

/// `s_state`, and its bits for a filesystem that was unmounted and for one
/// that has errors.
const STATE_AT: usize = 0x3A;
const VALID_FS: u16 = 1;
const ERROR_FS: u16 = 2;

/// Has the superblock `sb` say that somebody uses the filesystem. After a
/// crash that asks for the journal, or without one for `e2fsck`.
fn say_in_use(sb: &mut [u8], has_journal: bool) {
    if has_journal {
        let incompat = le32(sb, 0x60) | INCOMPAT_RECOVER;
        set32(sb, 0x60, incompat);
    } else {
        let state = le16(sb, STATE_AT) & !VALID_FS;
        set16(sb, STATE_AT, state);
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
    /// `quota`, `project` or a filesystem without `extent`,
    /// which this writer does not handle.
    pub fn mount(source: S, now: Time) -> Result<Self, Error> {
        // Each step is its own function so that no step's frame stays on
        // the stack under the next: a kernel thread's stack is small.
        let mut fs = Self::recover(source)?;
        fs.begin(now)?;
        fs.write_in_place()?;
        fs.clear_journal_error()?;
        // What the file names may move on to the list.
        fs.release_orphan_file()?;
        fs.release_orphans()?;
        fs.commit()?;
        Ok(fs)
    }

    /// Opens the filesystem on `source`, refuses what the writer does not
    /// handle, and replays the journal if it needs recovery.
    #[inline(never)]
    fn recover(source: S) -> Result<Self, Error> {
        let fs = Self::open_writable(source)?;
        match fs.open_journal()? {
            Some(mut journal) if fs.sb.needs_recovery || journal.start() != 0 => {
                fs.replay(&mut journal)?;
                // The replay rewrote the superblock and descriptors.
                let mut fs = Self::open(fs.source, Options { read_only: true })?;
                // The flag stays on the disk while the filesystem is in use.
                fs.sb.needs_recovery = false;
                Ok(fs)
            }
            _ => Ok(fs),
        }
    }

    /// Opens the filesystem on `source` as it is, and refuses what the writer
    /// does not handle.
    #[inline(never)]
    fn open_writable(source: S) -> Result<Self, Error> {
        let fs = Self::open(source, Options { read_only: true })?;
        superblock::check_features(
            fs.sb.incompat & !INCOMPAT_RECOVER,
            fs.sb.ro_compat,
            Options { read_only: false },
        )?;
        if fs.sb.incompat & superblock::INCOMPAT_EXTENTS == 0 {
            return Err(Error::Unsupported("extent"));
        }
        for (bit, name) in [(RO_COMPAT_QUOTA, "quota"), (RO_COMPAT_PROJECT, "project")] {
            if fs.sb.ro_compat & bit != 0 {
                return Err(Error::Unsupported(name));
            }
        }
        Ok(fs)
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
        self.start(journal, orphans, now);
        if let Some(last) = cut_after {
            self.cut_orphans(last)?;
        }
        self.state()?.was_whole = self.is_whole()?;
        if self
            .state()?
            .journal
            .as_ref()
            .is_some_and(Journal::has_error)
        {
            self.mark_errors()?;
        }
        let has_journal = self.state()?.journal.is_some();
        let sb = self.sb_mut()?;
        say_in_use(sb, has_journal);
        set32(sb, 0x2C, now.sec as u32);
        let count = le16(sb, 0x34).wrapping_add(1);
        set16(sb, 0x34, count);
        self.finish_transaction()
    }

    /// Takes the error out of the journal, whose log is empty, now that the
    /// superblock of the filesystem on the disk has it.
    fn clear_journal_error(&mut self) -> Result<(), Error> {
        let Some(mut journal) = self.state()?.journal.take_if(|journal| journal.has_error()) else {
            return Ok(());
        };
        journal.clear_error();
        let cleared = self.write_journal_superblock(&mut journal, 0);
        self.state()?.journal = Some(journal);
        cleared
    }

    /// Whether the superblock says that the filesystem was unmounted.
    fn is_whole(&self) -> Result<bool, Error> {
        let block = superblock::OFFSET >> self.sb.block_shift;
        let at = (superblock::OFFSET - (block << self.sb.block_shift)) as usize;
        Ok(le16(&self.read_block(block)?, at + STATE_AT) & VALID_FS != 0)
    }

    /// Sets up the running transaction. Nothing is written.
    fn start(&mut self, journal: Option<Journal>, orphans: Orphans, now: Time) {
        self.state = Some(Box::new(State {
            txn: Txn::default(),
            committed: BTreeMap::new(),
            freed: Runs::default(),
            in_flight: None,
            trims: Trims::default(),
            longest: Longest::new(self.sb.groups),
            damaged: Damaged::default(),
            dirty_groups: BTreeMap::new(),
            journal,
            orphans,
            cuts: BTreeSet::new(),
            unfinished: BTreeSet::new(),
            above: dir::Above::new(),
            generation: (now.sec as u32) ^ now.nsec.rotate_left(16),
            now,
            dir_rotor: 0,
            grown: false,
            failed: false,
            clean: false,
            was_whole: false,
            #[cfg(feature = "craft")]
            allocations_left: None,
        }));
    }
}
