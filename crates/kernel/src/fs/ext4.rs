//! ext4 on a block device: the `ext4` crate behind the VFS's inodes.
//!
//! Metadata comes through the block device's page cache, which the crate
//! borrows pages of without copying. File data has a page cache of its own
//! per inode: a missing page is read straight from the disk blocks the
//! extent tree names into the page that `read`, `mmap` and `execve` then
//! share. Sequential reads grow a read-ahead window up to 4 MiB and keep
//! the next window in flight, and so does a program that goes through a
//! mapping in order. Any other fault reads the 1 MiB around its page and
//! waits for 128 KiB of it; see `vfs::ahead`.
//!
//! A read-write mount writes through the crate's journal. Every change to
//! metadata goes into the crate's running transaction under the
//! filesystem's lock. A `write` copies into the file's pages, marks them
//! dirty and sets the file's size and time in memory. Each hole touched
//! reserves space for its blocks, so a write fails with `ENOSPC` at
//! once when the disk is full, after a commit if that frees blocks, and
//! touches no metadata. Writeback gives
//! the holes blocks in runs as long as the dirty pages allow, as unwritten
//! extents, writes the data, then marks the blocks written and grows the
//! size on disk to cover them: a commit at any moment exposes zeros at
//! worst, never a block's earlier contents, so commits write no file data.
//!
//! A commit takes the running transaction out under the lock and writes
//! it to the journal without it, so changes go on meanwhile into the next
//! one; committed blocks reach their places at a checkpoint, when the log
//! runs short of room or of memory. The flusher thread writes every dirty
//! file back and commits every 5 s, as do `sync`, `syncfs` and unmount.
//! `fsync` writes back its own file, then commits only if a transaction
//! not yet durable changed the file's inode, `fdatasync` only if it changed
//! the size or blocks, and otherwise flushes the disk if it may still hold
//! file data in its cache. Past a tenth of memory in dirty pages, a thread
//! that is there for as long as that lasts writes them back, and past a
//! fifth writers wait for it; see `pressure`. A shared writable mapping maps
//! a clean page read-only; its first store faults and marks the page dirty,
//! and writeback maps it read-only again before it writes it.
//!
//! `O_DIRECT` moves whole sectors between the disk and a page-aligned
//! bounce buffer: a read writes the file's dirty pages back first, and a
//! write of whole pages the cache holds none of goes to unwritten blocks
//! like writeback does; any other direct write goes through the cache and
//! is written back before it returns.
//!
//! Under memory pressure, clean pages no one maps go first, a clock over
//! each file's pages and the device's.
//!
//! An inode whose last link goes while it is open moves to the orphan
//! list, and a file of `O_TMPFILE` is on it until it gets a name; the flusher frees it once nothing holds it, and a mount after a
//! crash frees what the list holds.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    cell::Cell,
    ops::{Deref, Range, RangeBounds},
    sync::atomic::{
        fence, AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
    },
    time::Duration,
};

use abi::{Errno, FallocFlags, Timespec};
use cred::{Capability, Cred, FILE_CAPS_XATTR};
use ext4::{BlockSource, DataMode, Defaults, Error, Filesystem, OnError, Options};
use spin::Once;
use vfs::{
    ahead::{Faults, Marks, Nearby, Reads},
    dirty::Due,
    flags, AccessTimes, Acl, AclKind, Acls, Arrival, Cached, Dev, DirEntry, DirectIo, FileOps,
    FileSystem, FileType, FileUsage, FsStats, Handle, Inode, Known, LastWrites, Listing, Metadata,
    NameLock, NewNode, Page, PageSet, PollEvents, RenameMode, RunSink, SetAttr, Tag, TimeSet,
    Times, Told, TrimRange, Watcher, WriteAt, WriteErrors, LISTING_END, PAGE_SIZE, S_ISGID,
    S_ISUID, XATTR_CREATE, XATTR_REPLACE,
};

use crate::{
    block::{
        filled::Filled,
        pages::{self, Look, Lookup, PageList, Pages},
        Batch, BlockDevice, BlockFile, Bounce, Completion, Op, Submitted, SECTOR_SIZE,
    },
    cgroup::memory::{self, Account, Choice, ForAll},
    log,
    mm::{
        asked, contents,
        frame::{self, Purpose},
        Row,
    },
    process::{self, signal::is_ending, Life},
    sched::{self, WaitQueue},
    sync::{Mutex, MutexGuard, ReadGuard, RwLock, SpinLock, WriteGuard},
    time::{self, Instant},
};

use super::{
    caches::{
        dirty_for_disks, dirty_thresholds, make_room, may_be_dirty, ForMemory, Inodes, Share,
        DIRTY, DIRTY_PERIODS, WRITING,
    },
    clock::{self, forget_names, Clock, Clocked, Forgettable, HasPages, Pieces, Table, MAX_NAMES},
    mounts::{self, Found, Mount, Mounts, OnDisk},
};

pub(crate) mod faults;
mod fiemap;
mod freeze;
mod pressure;
mod resize;
pub mod rest;
pub mod resume;
mod shift;
mod shutdown;
mod trim;
pub use fiemap::{fiemap, physical_block, start_swap};

const PAGE: u64 = PAGE_SIZE as u64;
/// Files whose writeback is in flight at once.
const WRITEBACK_WAVE: usize = 64;
/// How many pages the flusher sends before it has the disk make them durable:
/// 8 MiB. A flush covers everything that the disk has taken, whoever wrote it,
/// so an `fsync` beside the flusher waits for up to this much of its data.
const UNFLUSHED: usize = (8 << 20) / PAGE_SIZE;
const EXT4_SUPER_MAGIC: i64 = 0xef53;
/// How long a change waits in memory before the flusher commits it, as
/// Linux's default `commit=` does.
const COMMIT_INTERVAL: Duration = Duration::from_secs(5);
/// How long closing the filesystem waits for whoever holds an unlinked
/// inode to let go of it: the kernel holds one for a moment while it writes
/// files back or reclaims memory, a program for as long as it likes.
const ORPHAN_WAIT: Duration = Duration::from_secs(1);
/// How long somebody who has more to do with the journal lets others who wait
/// for it go first.
const GIVE_WAY: Duration = Duration::from_millis(1);
/// The most blocks adding a name or a small file takes: the new inode's, one
/// for the access control lists it gets from the directory, and the
/// directory's as it grows or turns into an indexed one.
const NAME_CHANGE_BLOCKS: u64 = 9;
/// The size of the largest file that the call that removes it frees. A larger
/// one waits for the commit, so that others do not wait for the filesystem
/// meanwhile.
const SMALL_FILE: u64 = 4 << 20;
/// The most commits that a change waits for when it finds no room, as on
/// Linux.
const COMMITS_FOR_ROOM: usize = 3;
/// What [`Node`] knows about a file's capabilities.
const FILE_CAPS_UNKNOWN: u8 = 0;
const FILE_CAPS_NONE: u8 = 1;
const FILE_CAPS_SOME: u8 = 2;
/// What [`Node`] knows about a file's access control lists: nothing, that
/// there is none, that there is only a default one, or that there is one of
/// who may use it.
const ACLS_UNKNOWN: u8 = 0;
const ACLS_NONE: u8 = 1;
const ACLS_DEFAULT: u8 = 2;
const ACLS_ACCESS: u8 = 3;

/// The inode of the root directory.
const ROOT_INO: u32 = 2;

/// Every mounted filesystem, for `sync` and reclaim.
static MOUNTED: SpinLock<Vec<Weak<Shared>>> = SpinLock::new(Vec::new());
/// One mount at a time, so a device mounted twice at once is one
/// filesystem.
static MOUNTING: Mutex<()> = Mutex::new(());

/// The filesystem's bytes, from the device's page cache.
pub struct Source {
    device: Arc<BlockDevice>,
    /// Whether a commit tells the disk which blocks it freed.
    discards: bool,
    /// Where it leaves which block is damaged, if anybody asks.
    blamed: Option<Arc<faults::Blamed>>,
}

/// Bytes of a cached device page.
pub struct Bytes {
    page: Arc<Page>,
    start: usize,
    len: usize,
}

impl Deref for Bytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // The crate reads only under the filesystem's lock, which every
        // write of metadata holds exclusively.
        contents::bytes(&self.page, self.start..self.start + self.len)
    }
}

impl BlockSource for Source {
    type Bytes = Bytes;

    fn read(&self, offset: u64, len: usize) -> Result<Bytes, Error> {
        let start = (offset % PAGE) as usize;
        if start + len > PAGE_SIZE {
            return Err(Error::Io);
        }
        let page = self
            .device
            .cache
            .page(&self.device, offset / PAGE)
            .map_err(source_error)?;
        Ok(Bytes { page, start, len })
    }

    fn read_with(&self, offset: u64, len: usize, among: Range<u64>) -> Result<Bytes, Error> {
        let start = (offset % PAGE) as usize;
        if start + len > PAGE_SIZE {
            return Err(Error::Io);
        }
        let among = among.start / PAGE..among.end.div_ceil(PAGE);
        let page = self
            .device
            .cache
            .page_with(&self.device, offset / PAGE, among)
            .map_err(source_error)?;
        Ok(Bytes { page, start, len })
    }

    fn damaged(&self, block: u64, err: Error) {
        if let Some(blamed) = &self.blamed {
            blamed.set(block, err);
        }
    }

    fn is_at_hand(&self, offset: u64) -> bool {
        self.device.cache.has(offset / PAGE)
    }
}

impl Source {
    /// Drops what the cache of the device has of the byte ranges `runs`.
    fn forget(&self, runs: &[(u64, u64)]) {
        for &(start, len) in runs {
            let pages = start / PAGE..(start + len).div_ceil(PAGE);
            self.device.cache.forget(pages);
        }
    }
}

impl ext4::BlockDevice for Source {
    fn write(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error> {
        until_sent(|| self.device.cache.write_many(&self.device, blocks))
    }

    /// A large commit leaves some pages for the small things that nobody can do
    /// without, its writes among them.
    fn has_memory(&self, bytes: usize) -> bool {
        #[cfg(feature = "ktest")]
        if COMMITS_LACK_MEMORY.load(Ordering::Relaxed) {
            return false;
        }
        bytes <= asked::PROMISED || frame::has_frames(bytes.div_ceil(PAGE_SIZE), Purpose::Contents)
    }

    fn write_in_place(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error> {
        until_sent(|| self.device.cache.write_kept(&self.device, blocks))
    }

    fn flush(&self) -> Result<(), Error> {
        until_sent(|| self.device.flush())
    }

    fn write_durable(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error> {
        until_sent(|| self.device.cache.write_durable(&self.device, blocks))
    }

    fn zero(&self, runs: &[(u64, u64)]) -> Result<(), Error> {
        self.forget(runs);
        let sectors = |&(start, len): &(u64, u64)| (start / SECTOR_SIZE, len / SECTOR_SIZE);
        let zeroed = until_sent(|| self.device.erase(Op::WriteZeroes, runs.iter().map(sectors)));
        // A program may have read the device meanwhile.
        self.forget(runs);
        zeroed
    }

    fn discard(&self, runs: &[(u64, u64)]) -> Result<(), Error> {
        self.forget(runs);
        if !self.discards {
            return Ok(());
        }
        let runs = runs
            .iter()
            .map(|&(start, len)| (start / SECTOR_SIZE, len / SECTOR_SIZE));
        self.device.erase(Op::Discard, runs).map_err(source_error)
    }
}

/// Does `write`, a write of metadata or a flush, again for as long as there
/// is no memory to send it: the filesystem cannot go on without it. The
/// memory comes back with the writes that others have on their way.
fn until_sent(write: impl Fn() -> Result<(), Errno>) -> Result<(), Error> {
    sched::patiently(|| loop {
        match write() {
            Err(Errno::ENOMEM) => sched::sleep(Duration::from_millis(1)),
            result => return result.map_err(source_error),
        }
    })
}

/// `FILEID_INO32_GEN`: a handle of an inode number and its generation.
const INO32_GENERATION: i32 = 1;

/// What the crate hears of a device that failed with `errno`.
fn source_error(errno: Errno) -> Error {
    match errno {
        Errno::ENOMEM => Error::NoMemory,
        Errno::EAGAIN => Error::WouldWait,
        _ => Error::Io,
    }
}

/// The errno a crate error becomes: damaged metadata is `EUCLEAN` and a wrong
/// checksum `EBADMSG`, as on Linux, whose mount tells of any damage to the
/// group descriptors alike.
fn errno(err: Error) -> Errno {
    match err {
        Error::Io => Errno::EIO,
        Error::NoMemory => Errno::ENOMEM,
        Error::WouldWait => Errno::EAGAIN,
        Error::Corrupt(_) | Error::Checksum("group descriptor") => Errno::EUCLEAN,
        Error::Checksum(_) => Errno::EBADMSG,
        Error::Unsupported(_) => Errno::EOPNOTSUPP,
        Error::NotDir => Errno::ENOTDIR,
        Error::NameTooLong => Errno::ENAMETOOLONG,
        Error::NoSpace => Errno::ENOSPC,
        Error::Exists => Errno::EEXIST,
        Error::NotFound => Errno::ENOENT,
        Error::NotEmpty => Errno::ENOTEMPTY,
        Error::IsDir => Errno::EISDIR,
        Error::TooManyLinks => Errno::EMLINK,
        Error::FileTooBig => Errno::EFBIG,
        Error::Invalid => Errno::EINVAL,
    }
}

/// Reports a crate error that says the disk is damaged or out of reach on
/// the console once it reaches a caller, so a damaged image says what is
/// wrong.
fn report(err: Error) -> Errno {
    if matches!(
        err,
        Error::Io | Error::Corrupt(_) | Error::Checksum(_) | Error::Unsupported(_)
    ) {
        log!(Error, "Epitaph {err}");
    }
    errno(err)
}

fn now() -> ext4::Time {
    ext4_time_of(time::timestamp())
}

/// A time after every one that a file has; see [`time::later_timestamp`].
fn later() -> ext4::Time {
    ext4_time_of(time::later_timestamp())
}

fn ext4_time_of(time: Duration) -> ext4::Time {
    ext4::Time {
        sec: time.as_secs() as i64,
        nsec: time.subsec_nanos(),
    }
}

/// Whether transaction sequence `a` comes after `b`, as jbd2 compares
/// sequences that wrap.
fn after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// A transaction sequence a node remembers, in an atomic; `u64::MAX` on a
/// filesystem without a journal, whose transactions have none.
fn sequence_value(sequence: Option<u32>) -> u64 {
    sequence.map_or(u64::MAX, u64::from)
}

fn sequence_of(value: u64) -> Option<u32> {
    u32::try_from(value).ok()
}

/// The attributes a new file with `acls` starts with.
fn stored_acls(acls: &Acls) -> Vec<ext4::Xattr> {
    let mut stored = Vec::new();
    for kind in [AclKind::Default, AclKind::Access] {
        if let Some(acl) = acls.get(kind) {
            stored.push(ext4::Xattr {
                name: kind.xattr().to_vec(),
                value: acl.to_xattr(|_, id| Some(id)),
            });
        }
    }
    stored
}

fn ext4_time(time: Timespec) -> ext4::Time {
    ext4::Time {
        sec: time.tv_sec,
        nsec: time.tv_nsec as u32,
    }
}

/// A name change checks space before taking the write lock and the size
/// of the transaction after letting it go, and an `fsync` which transaction
/// is durable. Only writers change these. Publishing before unlock gives
/// each check what the last completed writer left. A concurrent change can
/// still get ahead of the caller, just as it could after the caller dropped a
/// read guard.
mod mounted {
    use alloc::sync::Arc;
    use core::ops::{Deref, DerefMut, Range};
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    use ext4::Filesystem;

    use super::{after, faults::Found, sequence_of, sequence_value, Source, NAME_CHANGE_BLOCKS};
    use crate::{
        cgroup::memory::ForAll,
        sync::{ReadGuard, RwLock, WriteGuard},
    };

    pub(super) struct Mounted {
        fs: RwLock<Filesystem<Source>>,
        space: AtomicU64,
        pending: AtomicUsize,
        limit: AtomicUsize,
        /// The last durable transaction, as [`sequence_value`] stores it.
        committed: AtomicU64,
        takes_changes: AtomicBool,
        /// See [`Mounted::data_blocks`]. The end moves when the filesystem
        /// grows.
        first_data_block: u64,
        data_end: AtomicU64,
        found: Arc<Found>,
    }

    /// The available count and whether a commit can return blocks must
    /// come from the same writer. Even the byte size fits in a u64, so
    /// the high bit of the block count is spare.
    pub(super) struct Space(u64);

    impl Space {
        const UNCOMMITTED: u64 = 1 << 63;

        pub(super) fn new(stats: &ext4::Stats) -> Self {
            let available = stats.free_blocks - stats.uncommitted_blocks;
            Self(if stats.uncommitted_blocks == 0 {
                available
            } else {
                available | Self::UNCOMMITTED
            })
        }

        pub(super) fn fits(&self, promised: u64) -> bool {
            (promised == 0 && self.0 & Self::UNCOMMITTED == 0)
                || promised + NAME_CHANGE_BLOCKS <= self.0 & !Self::UNCOMMITTED
        }
    }

    impl Mounted {
        pub(super) fn new(fs: Filesystem<Source>, found: Arc<Found>) -> Self {
            Self {
                found,
                space: AtomicU64::new(Space::new(&fs.stats()).0),
                pending: AtomicUsize::new(fs.pending_blocks()),
                limit: AtomicUsize::new(fs.transaction_limit()),
                committed: AtomicU64::new(sequence_value(fs.committed_sequence())),
                takes_changes: AtomicBool::new(fs.takes_changes()),
                first_data_block: fs.data_blocks().start,
                data_end: AtomicU64::new(fs.data_blocks().end),
                fs: RwLock::new(fs),
            }
        }

        pub(super) fn read(&self) -> ReadGuard<'_, Filesystem<Source>> {
            self.fs.read()
        }

        pub(super) fn write(&self) -> Writer<'_> {
            Writer {
                mounted: self,
                fs: self.fs.write(),
                _for_all: ForAll::begin(),
            }
        }

        pub(super) fn space(&self) -> Space {
            Space(self.space.load(Ordering::Acquire))
        }

        /// Whether the transaction `sequence` is durable. Never without a
        /// journal.
        pub(super) fn has_committed(&self, sequence: u32) -> bool {
            let committed = sequence_of(self.committed.load(Ordering::Acquire));
            committed.is_some_and(|committed| !after(sequence, committed))
        }

        /// Where files may have their data.
        pub(super) fn data_blocks(&self) -> Range<u64> {
            self.first_data_block..self.data_end.load(Ordering::Acquire)
        }

        /// See [`Filesystem::takes_changes`].
        pub(super) fn takes_changes(&self) -> bool {
            self.takes_changes.load(Ordering::Acquire)
        }

        /// Whether the transaction is as large as it may get.
        pub(super) fn full(&self) -> bool {
            self.pending.load(Ordering::Acquire) > self.limit.load(Ordering::Relaxed)
        }

        /// Whether the transaction has half of the journal: no change that
        /// goes in steps brings it further than about there.
        pub(super) fn overfull(&self) -> bool {
            self.pending.load(Ordering::Acquire) > 2 * self.limit.load(Ordering::Relaxed)
        }

        /// Whether the transaction has three quarters of the journal. One
        /// that gets larger than all of it cannot be committed any more.
        pub(super) fn has_most(&self) -> bool {
            self.pending.load(Ordering::Acquire) > 3 * self.limit.load(Ordering::Relaxed)
        }

        /// Whether the transaction is three quarters of the way there. A
        /// commit that starts now has the last quarter as its time to write
        /// the transaction before anyone waits.
        pub(super) fn filling(&self) -> bool {
            let limit = self.limit.load(Ordering::Relaxed);
            self.pending.load(Ordering::Acquire) > limit - limit / 4
        }
    }

    pub(super) struct Writer<'a> {
        mounted: &'a Mounted,
        fs: WriteGuard<'a, Filesystem<Source>>,
        /// What a transaction has is the filesystem's, not of whoever adds to
        /// it.
        _for_all: ForAll,
    }

    impl Writer<'_> {
        /// Journal capacity is fixed until a read-write remount.
        pub(super) fn replace(&mut self, fs: Filesystem<Source>) {
            self.mounted
                .limit
                .store(fs.transaction_limit(), Ordering::Relaxed);
            *self.fs = fs;
        }
    }

    impl Deref for Writer<'_> {
        type Target = Filesystem<Source>;

        fn deref(&self) -> &Self::Target {
            &self.fs
        }
    }

    impl DerefMut for Writer<'_> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.fs
        }
    }

    impl Drop for Writer<'_> {
        fn drop(&mut self) {
            self.keep_blocks(0);
            self.mounted
                .space
                .store(Space::new(&self.stats()).0, Ordering::Release);
            self.mounted
                .pending
                .store(self.pending_blocks(), Ordering::Release);
            self.mounted
                .committed
                .store(sequence_value(self.committed_sequence()), Ordering::Release);
            self.mounted
                .takes_changes
                .store(self.takes_changes(), Ordering::Release);
            self.mounted
                .data_end
                .store(self.data_blocks().end, Ordering::Release);
            if self.has_damage() {
                self.mounted.found.act(false);
            }
        }
    }
}

struct Shared {
    /// The bytes of a block, at most a page.
    block_size: u64,
    /// Whether inodes keep more than the seconds of their times.
    nanoseconds: bool,
    fs: mounted::Mounted,
    device: Arc<BlockDevice>,
    name_lock: NameLock,
    /// Every inode read so far, with its pages, so a second lookup hands
    /// out the same one and a file read again comes from memory. Only
    /// `drop_caches`, reclaim and the freeing of unlinked inodes let them
    /// go. They hold the filesystem in turn; the last unmount empties it.
    nodes: SpinLock<BTreeMap<u32, Arc<Node>>>,
    /// Those of `nodes` that have something that can go without them.
    filled: Arc<Filled>,
    clock: Clock,
    /// The device name `mount` was given, for `/proc/mounts`.
    source: Vec<u8>,
    read_only: AtomicBool,
    synchrony: vfs::Synchrony,
    /// The writebacks of any file that lost data, for `syncfs`.
    lost: WriteErrors,
    /// One commit, checkpoint or step of a trim on its way to the disk at a
    /// time.
    committing: Mutex<()>,
    /// Those that found the transaction full. Woken when a commit took it
    /// out, and when `committing` is free.
    room: sched::WaitQueue,
    /// One resize at a time.
    resizing: Mutex<()>,
    /// Whether the filesystem takes changes; see [`Shared::freeze`].
    freezing: freeze::Freezing,
    pressure: pressure::Pressure,
    /// How much file data the flusher, the thread of `pressure` and a wait of
    /// `sync_file_range` each have on its way to the disk at once.
    depth: ext4::Depth,
    /// How many wait to commit, which a trim lets go first.
    commits_waiting: AtomicUsize,
    /// `discard`: commits tell the disk which blocks they freed.
    discard: AtomicBool,
    /// Mounted without a look at the journal, whose changes the bitmaps on
    /// the disk may lack.
    noload: bool,
    /// The files with dirty pages, writeback in flight, or times not yet
    /// in the transaction.
    dirty: SpinLock<BTreeMap<u32, Arc<Node>>>,
    /// How many writes of file data the disk has finished, and how many of
    /// them it had finished when the last flush or commit that went well
    /// began: while the first is larger, some data may sit in the disk's
    /// own cache.
    data_writes: AtomicU64,
    flushed_writes: AtomicU64,
    /// Blocks promised to dirty pages that have none yet; they count as
    /// used, so a write that would not find room at writeback fails at
    /// once with `ENOSPC`.
    reserved: AtomicU64,
    /// Blocks that the holder of `committing` waits for, which nobody else
    /// may take; see [`Claim`].
    claimed: AtomicU64,
    /// The inodes on the orphan list: unlinked while something held them, or
    /// not named yet.
    orphans: SpinLock<BTreeSet<u32>>,
    /// Has it commit what there is and write no file back.
    filling: AtomicBool,
    /// Files the flusher writes back at once, without a commit.
    soon: SpinLock<BTreeSet<u32>>,
    /// Has the flusher do what [`Shared::write_back_of`] does for memory.
    for_memory: ForMemory,
    flusher: Arc<sched::WaitQueue>,
    /// Who needs the blocks of a removed file that a wave writes.
    waves: sched::WaitQueue,
    stop: AtomicBool,
    /// The mounts of it in the tree.
    mounts: Mounts<Shared>,
    /// Whether a new file gets the group of its directory in any case.
    grpid: AtomicBool,
    /// `minixdf`: `statfs` counts the blocks of the filesystem's own tables.
    minixdf: AtomicBool,
    /// The blocks reserved for root, and the user and the group that may
    /// take them too.
    root_blocks: u64,
    resuid: AtomicU32,
    resgid: AtomicU32,
    /// The data mode that the mount or the superblock names. Data is ordered
    /// whatever it is.
    data: Option<DataMode>,
    /// The filesystem is shut down: reads and changes fail with `EIO`.
    is_down: AtomicBool,
    found: Arc<faults::Found>,
}

/// `committing`, held.
struct Turn<'a> {
    /// Some until it is dropped, but while others have their turn.
    one: Option<MutexGuard<'a, ()>>,
    room: &'a sched::WaitQueue,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.one = None;
        self.room.wake_all();
    }
}

/// Where a change can meet others, for tests to have it meet them.
pub(crate) mod pause {
    #[derive(Clone, Copy, PartialEq)]
    pub(crate) enum Point {
        /// It found none, and has not asked for its turn to commit.
        NoRoom,
        /// It has its turn and is about to try.
        Turn,
        /// A change of the superblocks begins.
        Superblocks,
        /// A truncate has what it needs, and is about to cut the file.
        Cut,
    }

    #[cfg(feature = "ktest")]
    mod hook {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicUsize, Ordering};

        use super::Point;
        use crate::sync::SpinLock;

        type Hook = Arc<dyn Fn(Point) + Send + Sync>;
        static HOOK: SpinLock<Option<Hook>> = SpinLock::new(None);

        /// Has every thread that comes to a point run `hook`.
        pub(crate) fn set(hook: Option<Hook>) {
            *HOOK.lock() = hook;
        }

        /// How many times there is no memory for what a written file has.
        pub(crate) static REFUSALS: AtomicUsize = AtomicUsize::new(0);

        pub(crate) fn has_memory() -> bool {
            let take = |left: usize| left.checked_sub(1);
            let order = Ordering::Relaxed;
            REFUSALS.try_update(order, order, take).is_err()
        }

        pub(crate) fn come_to(point: Point) {
            let hook = HOOK.lock().clone();
            if let Some(hook) = hook {
                hook(point);
            }
        }
    }

    #[cfg(feature = "ktest")]
    pub(crate) use hook::{come_to, has_memory, set, REFUSALS};

    #[cfg(not(feature = "ktest"))]
    pub(crate) fn come_to(_: Point) {}

    #[cfg(not(feature = "ktest"))]
    pub(crate) fn has_memory() -> bool {
        true
    }
}

/// What a try to change the filesystem came to.
enum Tried<T> {
    Done(T),
    /// A commit may bring the room it lacks: this many blocks beside those
    /// promised to others, or 0 if it was promised its own.
    Lacks(u64),
}

/// The blocks that a caller waits for while it holds `committing`. Everybody
/// else leaves them alone, so what a commit gives back is still there when the
/// caller gets to it. Who fails for that waits for `committing` next. Blocks
/// that were promised before are not the claim's: a writeback takes them
/// without a look at it.
struct Claim<'a>(&'a Shared);

impl Claim<'_> {
    /// Has it be `blocks` at least.
    fn raise(&self, blocks: u64) {
        if blocks > self.0.claimed.load(Ordering::Relaxed) {
            self.0.claimed.store(blocks, Ordering::Relaxed);
            // Those that did not see it are through with their try after this.
            drop(self.0.fs.write());
        }
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.claimed.store(0, Ordering::Relaxed);
    }
}

/// Whether the calling thread is about to end.
fn is_killed() -> bool {
    let task = sched::current();
    task.user().is_some_and(process::signal::is_killed)
}

/// What who needs a commit does while there is no memory for it.
#[derive(Clone, Copy, PartialEq)]
enum Without {
    /// It waits until it is killed. The memory may be what a program has that
    /// ends for it.
    Waits,
    /// It goes on with an error, as it makes memory itself, or comes again.
    Fails,
    /// [`Without::Fails`], for a reclaim. Who waits for memory runs one, and
    /// may hold a file's writeback, so it does not wait for that either, but
    /// tells [`caches::may_go_soon`](super::caches::may_go_soon) of it.
    Reclaims,
}

/// How long the last process waits for memory that does not come back, for all
/// filesystems together. It is the first one, which no signal kills, and ends
/// the system: a machine whose memory nobody gives back starts again all the
/// same.
const LAST_WAITS: Duration = match cfg!(feature = "ktest") {
    true => Duration::from_millis(500),
    false => Duration::from_secs(10),
};

/// When the last process gives up, and how many pages were free when that was
/// set. For [`LAST_WAITS`] after that it does so at once.
static LAST_GIVES_UP: SpinLock<Option<(Instant, usize)>> = SpinLock::new(None);

/// Has every commit find no memory.
#[cfg(feature = "ktest")]
pub(crate) static COMMITS_LACK_MEMORY: AtomicBool = AtomicBool::new(false);

/// Has every caller count as the first process.
#[cfg(feature = "ktest")]
pub(crate) static ALL_ARE_FIRST: AtomicBool = AtomicBool::new(false);

/// Whether the caller is the first process and has ended all others, as it does
/// before it ends the system. While others run, it waits as they do: a
/// filesystem that it unmounts would lose what was not committed.
fn is_last() -> bool {
    let is_first =
        sched::with_current(|task| task.user().is_some_and(|me| me.process().pid() == 1));
    #[cfg(feature = "ktest")]
    let is_first = is_first || ALL_ARE_FIRST.load(Ordering::Relaxed);
    let mut is_last = is_first;
    if is_first {
        process::for_each(|other| {
            let has_ended = matches!(other.life(), Life::Zombie(_));
            is_last &= other.pid() == 1 || has_ended || is_ending(other);
        });
    }
    is_last
}

/// Whether the last process, which lacks memory, has waited long enough since
/// there was more of it.
fn last_gives_up() -> bool {
    let (now, free) = (time::now(), frame::free_pages());
    let mut gives_up = LAST_GIVES_UP.lock();
    match *gives_up {
        Some((at, before))
            if now < at + LAST_WAITS && free < before + asked::PROMISED / PAGE_SIZE =>
        {
            now >= at
        }
        _ => {
            *gives_up = Some((now + LAST_WAITS, free));
            false
        }
    }
}

impl Shared {
    /// What `work` gives, which holds nothing when it returns. Who waits does
    /// so until there is the memory for it, or gets `EINTR` if it is killed
    /// before. The last process gets `ENOMEM` after [`LAST_WAITS`].
    fn with_memory<T>(
        &self,
        without: Without,
        mut work: impl FnMut() -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let mut has_waited = false;
        loop {
            match work() {
                Err(Errno::ENOMEM) if without == Without::Waits => {}
                done => {
                    if done.is_ok() && has_waited {
                        *LAST_GIVES_UP.lock() = None;
                    }
                    return done;
                }
            }
            has_waited = true;
            // It may say that no process is left that could end for memory. The
            // changes are not on the disk then either, and memory still comes
            // back: a file of a tmpfs is deleted, a disk or a server answers.
            memory::wait_for_some(memory::Holds::Something);
            if is_last() && last_gives_up() {
                log!(
                    Error,
                    "Epitaph ext4: no memory to write out what changed on {}",
                    self.device.name
                );
                return Err(Errno::ENOMEM);
            }
            // Others may have taken it by the next try.
            let soon = time::now() + Duration::from_millis(1);
            if sched::sleep_until_woken(Some(soon), is_killed) {
                return Err(Errno::EINTR);
            }
        }
    }

    /// Sets what `options` says and a mounted filesystem can change.
    fn configure(&self, options: &MountOptions) {
        if let Some(grpid) = options.grpid {
            self.grpid.store(grpid, Ordering::Relaxed);
        }
        if let Some(minixdf) = options.minixdf {
            self.minixdf.store(minixdf, Ordering::Relaxed);
        }
        if let Some(discard) = options.discard {
            self.discard.store(discard, Ordering::Relaxed);
        }
        if let Some(uid) = options.resuid {
            self.resuid.store(uid, Ordering::Relaxed);
        }
        if let Some(gid) = options.resgid {
            self.resgid.store(gid, Ordering::Relaxed);
        }
        if let Some(on_error) = options.on_error {
            self.found.set_on_error(on_error);
        }
    }

    /// All that [`Shared::configure`] sets and the data mode, as
    /// [`MountOptions::parse`] reads them.
    fn all_options(&self) -> String {
        let is = |option: &AtomicBool| option.load(Ordering::Relaxed);
        let either = |is_set, yes, no| if is_set { yes } else { no };
        let mut text = format!(
            "{},{},{},resuid={},resgid={}",
            either(is(&self.grpid), "grpid", "nogrpid"),
            either(is(&self.minixdf), "minixdf", "bsddf"),
            either(is(&self.discard), "discard", "nodiscard"),
            self.resuid.load(Ordering::Relaxed),
            self.resgid.load(Ordering::Relaxed),
        );
        text.push_str(match self.data {
            Some(DataMode::Journal) => ",data=journal",
            Some(DataMode::Ordered) => ",data=ordered",
            Some(DataMode::Writeback) => ",data=writeback",
            None => "",
        });
        text.push_str(self.found.option().unwrap_or_default());
        text
    }

    /// How many free blocks the calling thread has to leave: those reserved
    /// for root, unless it is privileged or the user or in the group that
    /// may take them. The kernel's own threads may, unless they act for
    /// somebody who may not.
    fn kept_from_caller(&self) -> u64 {
        let may_take = |cred: &Arc<Cred>| {
            let gid = self.resgid.load(Ordering::Relaxed);
            cred.fsuid == self.resuid.load(Ordering::Relaxed)
                || gid != 0 && cred.in_group(gid)
                || cred.capable(Capability::SysResource)
        };
        if self.root_blocks == 0 {
            return 0;
        }
        let task = sched::current();
        let may = match task.user() {
            Some(_) => process::with_cred(may_take),
            None => task.acts_for().is_none_or(|cred| may_take(&cred)),
        };
        match may {
            true => 0,
            false => self.root_blocks,
        }
    }

    /// The filesystem for a change that takes blocks nobody reserved, of
    /// which it leaves those that are not the caller's to take. The next
    /// one to write it is free of that.
    fn write_as_caller(&self) -> mounted::Writer<'_> {
        let kept = self.kept_from_caller();
        let mut fs = self.fs.write();
        if kept != 0 {
            fs.keep_blocks(kept + self.reserved.load(Ordering::Relaxed));
        }
        fs
    }

    /// Whether the filesystem may be changed. Once the disk failed a commit
    /// nothing more reaches it, so a write must not end in the cache and look
    /// as if it had gone well.
    fn writable(&self) -> Result<(), Errno> {
        self.takes_writes()?;
        match self.read_only.load(Ordering::Relaxed) || !self.fs.takes_changes() {
            true => Err(Errno::EROFS),
            false => Ok(()),
        }
    }

    fn source(&self) -> Source {
        Source {
            device: self.device.clone(),
            discards: self.discard.load(Ordering::Relaxed) && self.device.disk.discards(),
            blamed: None,
        }
    }

    /// Commits the running transaction: takes it out under the
    /// filesystem's lock, so changes go on into a new one, and writes it to
    /// the journal without the lock. Frees the orphans nothing holds first,
    /// and checkpoints when the log is short of room or holds more than
    /// memory can spare. File data is not written: every block a
    /// transaction maps either got its data before it was marked written,
    /// or is unwritten and reads as zeros.
    fn commit(&self, without: Without) -> Result<(), Errno> {
        match self.read_only.load(Ordering::Relaxed) {
            true => Ok(()),
            false => self.commit_through(None, without).map(drop),
        }
    }

    /// Commits unless the transaction `sequence` is durable already, as a
    /// commit that ran while this one waited may have made it; returns
    /// whether this call committed. `None` commits whatever runs, and as
    /// often as it takes to free the orphans that nothing holds. `EAGAIN`
    /// for a caller that must not wait. One that waits for memory lets others
    /// commit meanwhile.
    fn commit_through(&self, sequence: Option<u32>, without: Without) -> Result<bool, Errno> {
        if !sched::may_wait() {
            return Err(Errno::EAGAIN);
        }
        // Neither the commit of another nor who changes the filesystem holds
        // up a caller that needs no commit.
        if sequence.is_some_and(|sequence| self.fs.has_committed(sequence)) {
            return Ok(false);
        }
        self.with_memory(without, || {
            self.commit_in_turn(&mut self.turn_to_commit(), sequence)
        })
    }

    /// Waits for `committing`, ahead of the next step of a trim.
    fn turn_to_commit(&self) -> Turn<'_> {
        self.commits_waiting.fetch_add(1, Ordering::Relaxed);
        let one = self.turn();
        self.commits_waiting.fetch_sub(1, Ordering::Relaxed);
        one
    }

    /// Waits for `committing`.
    fn turn(&self) -> Turn<'_> {
        Turn {
            one: Some(self.committing.lock()),
            room: &self.room,
        }
    }

    /// [`Shared::turn`] if that needs no wait.
    fn try_turn(&self) -> Option<Turn<'_>> {
        Some(Turn {
            one: Some(self.committing.try_lock()?),
            room: &self.room,
        })
    }

    /// [`Shared::commit_through`] for a caller that has its turn. Between two
    /// commits others who wait for theirs have it.
    fn commit_in_turn<'a>(
        &'a self,
        turn: &mut Turn<'a>,
        sequence: Option<u32>,
    ) -> Result<bool, Errno> {
        let mut committed = false;
        loop {
            self.takes_writes()?;
            if sequence.is_some_and(|sequence| self.fs.has_committed(sequence)) {
                return Ok(committed);
            }
            if self.freezing.is_frozen() || !self.fs.read().writable() {
                return Ok(committed);
            }
            let more = !self.read_only.load(Ordering::Relaxed) && self.reap();
            committed |= self.commit_running()?;
            if !more || sequence.is_some() {
                return Ok(committed);
            }
            if self.commits_waiting.load(Ordering::Relaxed) != 0 {
                turn.one = None;
                self.room.wake_all();
                sched::sleep(GIVE_WAY);
                turn.one = Some(self.committing.lock());
            }
        }
    }

    /// Commits the running transaction, if it holds anything, for
    /// [`Shared::commit_through`].
    fn commit_running(&self) -> Result<bool, Errno> {
        self.checkpoint_if_needed()?;
        let (commit, damage) = {
            let mut fs = self.fs.write();
            self.tell_faults(&mut fs);
            (fs.prepare_commit(), fs.take_damage())
        };
        self.say_of_group(damage);
        let Some(commit) = commit.map_err(|err| self.report_journal(err))? else {
            return Ok(false);
        };
        self.room.wake_all();
        let data = self.data_writes.load(Ordering::Acquire);
        let written = commit.write(&self.source());
        let finished = self.fs.write().finish_commit(commit, written);
        finished.map_err(|err| self.report_journal(err))?;
        self.flushed_writes.fetch_max(data, Ordering::AcqRel);
        Ok(true)
    }

    /// Flushes the disk's cache if it may hold file data that no flush or
    /// commit has covered.
    fn flush_data(&self) -> Result<(), Errno> {
        let data = self.data_writes.load(Ordering::Acquire);
        if self.flushed_writes.load(Ordering::Acquire) < data {
            self.device.flush()?;
            self.flushed_writes.fetch_max(data, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Makes `change` to the filesystem, with a commit first if the running
    /// transaction is near what the journal holds, and tries it again as
    /// [`Shared::after_commits`] while it finds no room. The caller holds none
    /// of the locks a commit takes.
    ///
    /// A failed try must leave the filesystem whole, and no node behind it:
    /// what it did goes to the disk, and others change the filesystem before
    /// the next try, which may fail too. So a step that changes an inode is
    /// one call of the crate that changes nothing when it fails, or `change`
    /// has the node take the inode as the step left it, before anything else
    /// can fail. A node that kept the extents of blocks that a step freed
    /// would read and write the file that gets them next.
    fn change<T>(
        &self,
        without: Without,
        change: impl Fn(&mut Filesystem<Source>) -> Result<T, Error>,
    ) -> Result<T, Errno> {
        self.takes_writes()?;
        self.after_change();
        self.make(without, change)
    }

    /// [`Shared::change`], but only if the transaction has room for it, see
    /// [`Shared::room_for_change`]: for a change that can be left out.
    fn change_with_room<T>(
        &self,
        without: Without,
        change: impl Fn(&mut Filesystem<Source>) -> Result<T, Error>,
    ) -> Result<T, Errno> {
        self.takes_writes()?;
        self.room_for_change(without)?;
        self.make(without, change)
    }

    /// Makes `change` for [`Shared::change`], in the running transaction as it
    /// is.
    fn make<T>(
        &self,
        without: Without,
        change: impl Fn(&mut Filesystem<Source>) -> Result<T, Error>,
    ) -> Result<T, Errno> {
        let attempt = || {
            let result = change(&mut self.fs.write());
            match result {
                Err(Error::NoSpace) => Ok(Tried::Lacks(0)),
                result => result.map(Tried::Done).map_err(|err| self.report(err)),
            }
        };
        match attempt()? {
            Tried::Done(done) => Ok(done),
            Tried::Lacks(blocks) => self.after_commits(without, blocks, attempt, |_| {
                // It may be the transaction that has no room.
                self.commit_frees() || self.fs.full()
            }),
        }
    }

    /// What `attempt` makes, tried again after commits for as long as it lacks
    /// room, at first `lacks` blocks: those that the running transaction freed
    /// come back only with its commit. `attempt` is not to look at the claim,
    /// which is the caller's own here.
    ///
    /// `frees` says whether a commit gives back what is lacking, and is asked
    /// after each try that failed: what others took before it and have given
    /// back since counts. When it says no there is no commit, so a call that
    /// fails on a full disk stays cheap.
    ///
    /// It ends though others go on to remove files. They get no new blocks
    /// while the [`Claim`] stands, so what is free only grows, and the first
    /// commit that `frees` hopes for is enough. The commits after that are for
    /// what a writeback may take beside its promise, for the extents of its
    /// file, or for a change without a claim, and there are no more than
    /// [`COMMITS_FOR_ROOM`]. A caller that is killed gets `EINTR`, but for a
    /// change that has its blocks promised, which may be a writeback's.
    ///
    /// Without memory for a commit it does as `without` says, and starts over
    /// once there is some. The caller may hold locks of a file or a directory
    /// meanwhile, as in [`Shared::room_for_change`]: no reclaim waits for them,
    /// and if a process that is to end for its memory does, another one is
    /// chosen after a while.
    ///
    /// No trim holds blocks during these tries.
    fn after_commits<T>(
        &self,
        without: Without,
        lacks: u64,
        attempt: impl Fn() -> Result<Tried<T>, Errno>,
        frees: impl Fn(u64) -> bool,
    ) -> Result<T, Errno> {
        if !sched::may_wait() {
            return Err(Errno::EAGAIN);
        }
        pause::come_to(pause::Point::NoRoom);
        self.with_memory(without, || self.commit_for_room(lacks, &attempt, &frees))?
    }

    /// [`Shared::after_commits`] while there is memory: the error of a commit,
    /// or else what `attempt` came to in the end.
    fn commit_for_room<T>(
        &self,
        mut lacks: u64,
        attempt: impl Fn() -> Result<Tried<T>, Errno>,
        frees: impl Fn(u64) -> bool,
    ) -> Result<Result<T, Errno>, Errno> {
        let mut turn = self.turn_to_commit();
        let claim = Claim(self);
        claim.raise(lacks);
        for commits in 0.. {
            pause::come_to(pause::Point::Turn);
            match attempt() {
                Ok(Tried::Done(done)) => return Ok(Ok(done)),
                Ok(Tried::Lacks(blocks)) => lacks = blocks,
                Err(err) => return Ok(Err(err)),
            }
            claim.raise(lacks);
            if commits == COMMITS_FOR_ROOM || !frees(lacks) {
                break;
            }
            if lacks != 0 && is_killed() {
                return Err(Errno::EINTR);
            }
            self.commit_in_turn(&mut turn, None)?;
        }
        Ok(Err(Errno::ENOSPC))
    }

    /// Whether a commit gives blocks back: those freed since the last one, or
    /// those of an unlinked file that nothing holds any more.
    fn commit_frees(&self) -> bool {
        let freed = self.fs.read().stats().uncommitted_blocks;
        freed > 0 || self.any_doomed()
    }

    /// Whether a commit makes room for `blocks` blocks beside those promised:
    /// with those freed since the last one and those of unlinked files that
    /// nothing holds any more.
    fn commit_makes_room(&self, blocks: u64) -> bool {
        let (free, promised) = {
            let fs = self.fs.read();
            let promised = self.reserved.load(Ordering::Relaxed);
            (fs.stats().free_blocks, promised)
        };
        self.commit_frees() && promised + blocks <= free + self.doomed_blocks()
    }

    /// How many blocks the unlinked files have, or were promised, that nothing
    /// holds any more. So nothing has their inner locks either, under which
    /// others take the ones held here.
    fn doomed_blocks(&self) -> u64 {
        let orphans = self.orphans.lock();
        let (nodes, dirty) = (self.nodes.lock(), self.dirty.lock());
        let doomed = orphans.iter().filter_map(|ino| {
            let node = nodes.get(ino)?;
            is_doomed(node, &dirty).then_some(node)
        });
        doomed
            .map(|node| {
                let sectors = node.raw.lock().blocks;
                sectors * SECTOR_SIZE / self.block_size + node.promised()
            })
            .sum()
    }

    /// Whether an unlinked file that nothing holds any more is yet to be
    /// freed.
    fn any_doomed(&self) -> bool {
        let orphans = self.orphans.lock();
        first_doomed(&orphans, &self.nodes.lock(), &self.dirty.lock(), ..).is_some()
    }

    /// [`Shared::any_doomed`], of the files `inos`.
    fn any_doomed_of(&self, inos: &[u32]) -> bool {
        let orphans = self.orphans.lock();
        if orphans.is_empty() {
            return false;
        }
        let (nodes, dirty) = (self.nodes.lock(), self.dirty.lock());
        inos.iter()
            .any(|&ino| first_doomed(&orphans, &nodes, &dirty, ino..=ino).is_some())
    }

    /// Writes the blocks the log holds to their places when the log lacks
    /// room for the next transaction or they take more memory than a
    /// sixty-fourth of it. The caller holds `committing`.
    fn checkpoint_if_needed(&self) -> Result<(), Errno> {
        let total = (crate::mm::stats().total_bytes / PAGE) as usize;
        let is_needed = {
            let fs = self.fs.read();
            fs.needs_checkpoint() || fs.checkpoint_blocks() > total / 64
        };
        match is_needed {
            true => self.checkpoint(),
            false => Ok(()),
        }
    }

    /// Writes the blocks the log holds to their places. The caller holds
    /// `committing`.
    fn checkpoint(&self) -> Result<(), Errno> {
        let checkpoint = self.fs.write().prepare_checkpoint();
        let checkpoint = checkpoint.map_err(|err| self.report_journal(err))?;
        let Some(checkpoint) = checkpoint else {
            return Ok(());
        };
        let written = checkpoint.write(&self.source());
        let finished = self.fs.write().finish_checkpoint(checkpoint, written);
        finished.map_err(|err| self.report_journal(err))
    }

    /// Makes `change` to the superblocks and brings them to their places at
    /// once, as programs read them there while the filesystem is mounted.
    /// Until they are there, a freeze waits for the change, and another one, a
    /// commit, a read-only remount and a shutdown for its turn. So either the
    /// disk has the change in the end or this fails.
    ///
    /// Where the disk fails, the filesystem is given up as for any commit, with
    /// the change in memory. The next mount has it if the log got it before.
    fn change_superblocks(
        &self,
        change: impl FnOnce(&mut Filesystem<Source>) -> Result<(), Error>,
    ) -> Result<(), Errno> {
        pause::come_to(pause::Point::Superblocks);
        let _changing = self.start_change()?;
        self.after_change();
        let mut turn = Some(self.turn_to_commit());
        self.writable()?;
        change(&mut self.fs.write()).map_err(|err| self.report(err))?;
        self.with_memory(Without::Waits, || {
            let mut turn = turn.take().unwrap_or_else(|| self.turn_to_commit());
            self.commit_in_turn(&mut turn, None)?;
            self.checkpoint()
        })
    }

    /// Makes everything written so far durable: `sync`, `syncfs` and the
    /// flusher. On a frozen filesystem all is.
    fn sync(&self, without: Without) -> Result<(), Errno> {
        self.is_up()?;
        match self.read_only.load(Ordering::Relaxed) || self.freezing.is_frozen() {
            true => Ok(()),
            false => self.takes_writes().and_then(|()| self.write_out(without)),
        }
    }

    /// Writes every file's dirty pages and times, then commits, and flushes
    /// the disk if the commit did not.
    fn write_out(&self, without: Without) -> Result<(), Errno> {
        let written = self.write_back_all(without);
        let committed = self.commit_through(None, without).map(drop);
        let flushed = self.flush_data();
        written.and(committed).and(flushed)
    }

    /// Writes everything out, frees every unlinked inode and marks the disk
    /// cleanly unmounted, once nothing changes the filesystem any more but a
    /// writeback or a commit on its way. Fails with `EBUSY` while something
    /// keeps an unlinked inode, which then stays on the disk's orphan list.
    fn close(&self) -> Result<(), Errno> {
        let give_up = time::now() + ORPHAN_WAIT;
        loop {
            self.write_out(Without::Waits)?;
            let is_closed = self.with_memory(Without::Waits, || {
                let _one = self.turn();
                self.reap();
                let fs = self.fs.write();
                if !fs.writable() {
                    return Ok(true);
                }
                let has_none = self.orphans.lock().is_empty();
                match has_none {
                    true => self.leave_clean(fs).map(|()| true),
                    false => Ok(false),
                }
            })?;
            if is_closed {
                return Ok(());
            }
            if time::now() >= give_up {
                return Err(Errno::EBUSY);
            }
            sched::sleep(Duration::from_millis(1));
        }
    }

    /// Commits what `fs` has, brings it to its place and marks the disk cleanly
    /// unmounted. The caller holds `committing`.
    fn leave_clean(&self, mut fs: mounted::Writer<'_>) -> Result<(), Errno> {
        self.tell_faults(&mut fs);
        let left = fs.unmount();
        drop(fs);
        left.map_err(|err| self.report_journal(err))
    }

    /// Writes back every file with dirty pages or times, and waits for the
    /// writebacks others have in flight.
    fn write_back_all(&self, without: Without) -> Result<(), Errno> {
        let files: Vec<u32> = self.dirty.lock().keys().copied().collect();
        self.write_back_files(&files, Flushes::BetweenPieces, without)
    }

    /// Writes every file back that has pages charged to `account` or below it,
    /// or any, and has the disk flushed as `flushes` says.
    fn write_back_of(&self, account: Option<&Account>, flushes: Flushes) {
        if self.read_only.load(Ordering::Relaxed) {
            return;
        }
        let dirty: Vec<u32> = {
            let dirty = self.dirty.lock();
            let mine = dirty.iter().filter(|(_, node)| node.pages.has_of(account));
            mine.map(|(&ino, _)| ino).collect()
        };
        // An error is the file's next `fsync`'s to tell.
        let _ = self.write_back_files(&dirty, flushes, Without::Reclaims);
        // It leaves out a file that a commit frees with its pages. Removed
        // files without a page of `account` are not worth a commit here.
        if self.any_doomed_of(&dirty) {
            let _ = self.commit(Without::Reclaims);
        }
    }

    /// Has the flusher write the file `ino` back now.
    fn write_back_soon(&self, ino: u32) {
        self.soon.lock().insert(ino);
        self.flusher.wake_all();
    }

    /// How many pages of files go to the disk before a wait for them.
    fn piece(&self) -> usize {
        self.depth.bytes() as usize / PAGE_SIZE
    }

    /// Writes back those of `files`, which are in order, that are still dirty:
    /// what is dirty in each when its turn comes, and no more, so a file that
    /// is written without end does not keep the others waiting.
    ///
    /// The files go together up to the depth of [`Shared::depth`], each file's
    /// data sent before the wait for any, so their writes reach the disk
    /// together. A larger file goes in pieces, with its writeback lock let go
    /// between them. The locks are taken in inode order like every other holder
    /// of more than one. `flushes` says whether the disk's cache is flushed
    /// before more than [`UNFLUSHED`] is in it. A wave leaves out a file that
    /// nobody can read any more, which stays listed as dirty for one who opens
    /// it by its handle before a commit frees it.
    fn write_back_files(
        &self,
        files: &[u32],
        flushes: Flushes,
        without: Without,
    ) -> Result<(), Errno> {
        let mut result = Ok(());
        let mut unflushed = 0;
        for files in files.chunks(WRITEBACK_WAVE) {
            let wave = Wave::new(self, files);
            let mut nodes = wave.files.iter().peekable();
            let mut due = None;
            while nodes.peek().is_some() {
                if flushes == Flushes::BetweenPieces && unflushed >= UNFLUSHED {
                    result = self.flush_data().and(result);
                    unflushed = 0;
                }
                let mut pending = Vec::with_capacity(nodes.len());
                let depth = self.piece();
                let whole = match flushes {
                    Flushes::BetweenPieces => depth.min(UNFLUSHED - unflushed),
                    Flushes::Never => depth,
                };
                let mut room = whole;
                let begun = time::now();
                while let Some(&node) = nodes.peek().filter(|_| room > 0) {
                    let started = match self.is_left_to_waves(node) {
                        true => Ok(None),
                        false => node.start_write_back(&mut due, room, What::DataAndTime, without),
                    };
                    let is_last = match &started {
                        Ok(None) => true,
                        Err(err) if stays_dirty(*err) => true,
                        _ => due.as_ref().is_none_or(PageSet::is_empty),
                    };
                    if is_last {
                        due = None;
                        nodes.next();
                    }
                    match started {
                        Ok(Some(started)) => {
                            room -= started.pages;
                            pending.push((node, started, is_last));
                        }
                        ended => {
                            result = ended.map(drop).and(result);
                            if is_last {
                                wave.is_through_with(node);
                            }
                        }
                    }
                }
                let sent = whole - room;
                unflushed += sent;
                for (_, started, _) in &pending {
                    // An error is for the end of the writeback to tell.
                    let _ = started.done.wait();
                }
                let took = time::now().as_nanos() - begun.as_nanos();
                self.depth.learn((sent * PAGE_SIZE) as u64, took);
                for (node, started, is_last) in pending {
                    if let Err(err) = started.finish() {
                        result = Err(err);
                    }
                    if is_last {
                        wave.is_through_with(node);
                    }
                }
                self.pressure.eased();
            }
        }
        result
    }

    /// Whether nobody can read the file of `node` any more, which has no name
    /// and which nothing holds but waves.
    fn is_left_to_waves(&self, node: &Arc<Node>) -> bool {
        let _nodes = self.nodes.lock();
        is_left(node, &self.dirty.lock())
    }

    /// Waits until no wave writes a removed file any more that nothing else
    /// holds, so that a commit can free its blocks. Each is waited for once:
    /// no later wave takes it. `EINTR` for a caller that is killed meanwhile,
    /// which must not go on to wait for the same disk in a commit. The caller
    /// holds no writeback lock, as a wave may wait for that.
    fn wait_for_removed(&self) -> Result<(), Errno> {
        let mut next = 0;
        while let Some(ino) = self.first_removed_in_wave(next..) {
            next = ino + 1;
            let ended = || match self.first_removed_in_wave(ino..=ino) {
                None => Some(Ok(())),
                Some(_) => is_killed().then_some(Err(Errno::EINTR)),
            };
            sched::io_wait(|| self.waves.wait_until(ended))?;
        }
        Ok(())
    }

    /// The first removed file of `range` that a wave is still to be through
    /// with, and that nothing but waves holds.
    fn first_removed_in_wave(&self, range: impl RangeBounds<u32>) -> Option<u32> {
        let orphans = self.orphans.lock();
        let nodes = self.nodes.lock();
        let dirty = self.dirty.lock();
        orphans.range(range).copied().find(|ino| {
            nodes
                .get(ino)
                .is_some_and(|node| node.waves.are_writing() && is_left(node, &dirty))
        })
    }

    /// Has the flusher commit once the transaction nears its limit, and
    /// waits for room at the limit, unless the caller must not wait. Called
    /// with no lock held, after a change. That is made, so a caller that is
    /// killed goes on.
    fn after_change(&self) {
        let _ = self.room_for_change(Without::Waits);
    }

    /// [`Shared::after_change`] ahead of a change. While there is no memory to
    /// commit a transaction that has half of the journal, nothing more goes
    /// into it: larger than the journal it would be the filesystem's last. The
    /// caller may hold locks of a file, which a reclaim does not wait for.
    fn room_for_change(&self, without: Without) -> Result<(), Errno> {
        if !self.fs.filling() {
            return Ok(());
        }
        if self.fs.full() && sched::may_wait() {
            return self.with_memory(without, || self.wait_for_room());
        }
        if !self.filling.swap(true, Ordering::AcqRel) {
            self.flusher.wake_all();
        }
        Ok(())
    }

    /// Waits, whoever the caller is, for the transaction that the next step of
    /// a cut goes into. The cut has to get to its end, as a file that grew
    /// before that would show what is left of it. One that is killed, whose own
    /// memory may be what a commit lacks, waits for that only once the
    /// transaction has most of the journal.
    fn next_step(&self) {
        let has_room = || sched::patiently(|| self.room_for_change(Without::Waits)).is_ok();
        while !has_room() && self.fs.has_most() {
            sched::sleep(Duration::from_millis(1));
        }
    }

    /// Waits until a commit took the full transaction out, not until it is
    /// on the disk, or commits if nobody does: the caller may be the flusher,
    /// or the flusher busy with files. It waits longest while the
    /// transaction before is still being written, or a checkpoint has to
    /// make room in the log. `ENOMEM` if there is no memory for the commit and
    /// the transaction can take no more.
    fn wait_for_room(&self) -> Result<(), Errno> {
        self.commits_waiting.fetch_add(1, Ordering::Relaxed);
        let turn = self.room.wait_until(|| match self.fs.full() {
            true => self.try_turn().map(Some),
            false => Some(None),
        });
        self.commits_waiting.fetch_sub(1, Ordering::Relaxed);
        let Some(mut turn) = turn.filter(|_| !self.read_only.load(Ordering::Relaxed)) else {
            return Ok(());
        };
        match self.commit_in_turn(&mut turn, None) {
            Err(Errno::ENOMEM) if self.fs.overfull() => Err(Errno::ENOMEM),
            // An error is for the next change and the next `fsync` to tell.
            _ => Ok(()),
        }
    }

    /// Commits for [`Shared::after_change`], unless that has been done.
    fn commit_filling(&self) -> Result<(), Errno> {
        let mut turn = self.turn_to_commit();
        match self.fs.filling() {
            true => self.commit_in_turn(&mut turn, None).map(drop),
            false => Ok(()),
        }
    }

    /// Holds back a writer of `node` while there are more dirty pages than
    /// may wait for the disk, and has them written back before that.
    fn throttle(self: &Arc<Self>, node: &Node, pages: usize) {
        let (dirty, limits) = (dirty_for_disks(), dirty_thresholds());
        if dirty > limits.most {
            self.hold_back(node);
        } else if dirty > limits.background {
            self.press();
        }
        make_room(pages);
    }

    /// Whether [`Shared::throttle`] would hold a writer back.
    fn throttles(&self) -> bool {
        dirty_for_disks() > dirty_thresholds().most
    }

    /// Promises `blocks` blocks to pages that have none yet, if the
    /// filesystem has them beside its other promises, the `claimed` ones and a
    /// margin for the extent tree blocks their writeback may need, as Linux
    /// keeps one, and beside what is kept from the caller.
    fn reserve(
        &self,
        fs: &Filesystem<Source>,
        blocks: u64,
        claimed: u64,
    ) -> Result<Tried<()>, Errno> {
        if blocks == 0 {
            return Ok(Tried::Done(()));
        }
        let stats = fs.stats();
        let lacks = blocks + spare_blocks(&stats) + self.kept_from_caller();
        let promised = self
            .reserved
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |promised| {
                let free = stats.free_blocks - stats.uncommitted_blocks;
                (promised + claimed + lacks <= free).then_some(promised + blocks)
            });
        match promised {
            Ok(_) => Ok(Tried::Done(())),
            Err(promised) => self.after_commit(&stats, promised, lacks),
        }
    }

    /// Makes sure a change of names finds the few blocks it may need beside
    /// those promised to pages, or fails with `ENOSPC`. Beside the blocks kept
    /// from the caller it only frees what it can: whether the change needs
    /// any block, and finds one, shows when it runs.
    fn room_for_names(&self, without: Without) -> Result<(), Errno> {
        let taken = || {
            let promised = self.reserved.load(Ordering::Relaxed);
            promised + self.claimed.load(Ordering::Relaxed)
        };
        let promised = taken();
        if self.fs.space().fits(promised + self.root_blocks) {
            return Ok(());
        }
        match self.kept_from_caller() {
            0 => {}
            kept => self.free_doomed(without, promised + kept + NAME_CHANGE_BLOCKS)?,
        }
        if self.fs.space().fits(taken()) {
            return Ok(());
        }
        self.with_room(without, |fs, claimed| {
            let stats = fs.stats();
            let space = mounted::Space::new(&stats);
            let promised = self.reserved.load(Ordering::Relaxed);
            if space.fits(promised + claimed) {
                return Ok(Tried::Done(()));
            }
            match space.fits(promised) {
                true => Ok(Tried::Lacks(NAME_CHANGE_BLOCKS)),
                false => self.after_commit(&stats, promised, NAME_CHANGE_BLOCKS),
            }
        })
    }

    /// Makes `change`, a change of names that may need a new inode, tried
    /// again as [`Shared::after_commits`] while it finds none free, or no
    /// block: an unlinked file keeps its inode until a commit. A failed try
    /// must leave the filesystem whole. The caller holds none of the locks a
    /// commit takes, nor a writeback lock.
    fn change_names<T>(
        &self,
        change: impl Fn(&mut Filesystem<Source>) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let attempt = |has_turn: bool| {
            let mut fs = self.write_as_caller();
            // The last inode is for who waits for one.
            let is_claimed = !has_turn && self.claimed.load(Ordering::Relaxed) != 0;
            if is_claimed && fs.stats().free_inodes <= 1 {
                return Ok(Tried::Lacks(NAME_CHANGE_BLOCKS));
            }
            match change(&mut fs) {
                Err(Errno::ENOSPC) => Ok(Tried::Lacks(NAME_CHANGE_BLOCKS)),
                result => result.map(Tried::Done),
            }
        };
        let lacks = match attempt(false)? {
            Tried::Done(done) => return Ok(done),
            Tried::Lacks(blocks) => blocks,
        };
        if sched::may_wait() {
            self.wait_for_removed()?;
        }
        self.after_commits(
            Without::Waits,
            lacks,
            || attempt(true),
            |_| {
                // Blocks are no help to a change that lacks an inode.
                let has_inodes = self.fs.read().stats().free_inodes != 0;
                match has_inodes {
                    true => self.commit_frees(),
                    false => self.any_doomed(),
                }
            },
        )
    }

    /// Commits if fewer than `needed` blocks are free, and it frees the
    /// blocks of an unlinked file that nothing holds any more. Those freed
    /// since the last commit count as free where blocks are kept from the
    /// caller, so that for them there is no need to.
    fn free_doomed(&self, without: Without, needed: u64) -> Result<(), Errno> {
        let lacks = || self.fs.read().stats().free_blocks < needed;
        if !sched::may_wait() || !lacks() {
            return Ok(());
        }
        self.wait_for_removed()?;
        let helps = || lacks() && self.any_doomed();
        if !helps() {
            return Ok(());
        }
        self.with_memory(without, || {
            let mut turn = self.turn_to_commit();
            match helps() {
                true => self.commit_in_turn(&mut turn, None).map(drop),
                false => Ok(()),
            }
        })
    }

    /// That a caller lacks room for `lacks` blocks beside the `promised` ones,
    /// if a commit may bring it, with those freed since the last one and those
    /// of unlinked files that nothing holds any more; `ENOSPC` if not.
    fn after_commit<T>(
        &self,
        stats: &ext4::Stats,
        promised: u64,
        lacks: u64,
    ) -> Result<Tried<T>, Errno> {
        match promised + lacks <= stats.free_blocks || !self.orphans.lock().is_empty() {
            true => Ok(Tried::Lacks(lacks)),
            false => Err(Errno::ENOSPC),
        }
    }

    /// What `attempt` makes of the filesystem, beside the blocks that somebody
    /// else claims, tried again as [`Shared::after_commits`] for as long as it
    /// needs the blocks a commit frees.
    /// The caller holds none of the locks a commit takes, nor a writeback
    /// lock.
    fn with_room<T>(
        &self,
        without: Without,
        attempt: impl Fn(&Filesystem<Source>, u64) -> Result<Tried<T>, Errno>,
    ) -> Result<T, Errno> {
        let first = {
            let fs = self.fs.read();
            attempt(&fs, self.claimed.load(Ordering::Relaxed))?
        };
        let lacks = match first {
            Tried::Done(done) => return Ok(done),
            Tried::Lacks(blocks) => blocks,
        };
        if sched::may_wait() {
            self.wait_for_removed()?;
        }
        let attempt = || attempt(&self.fs.read(), 0);
        let frees = |blocks| self.commit_makes_room(blocks);
        self.after_commits(without, lacks, attempt, frees)
    }

    fn unreserve(&self, blocks: u64) {
        if blocks != 0 {
            self.reserved.fetch_sub(blocks, Ordering::Relaxed);
        }
    }

    /// Frees orphans that nothing holds any more, until the running
    /// transaction is as large as the journal likes them. Returns whether
    /// it stopped there, with some perhaps left for the next transaction.
    fn reap(&self) -> bool {
        if self.orphans.lock().is_empty() {
            return false;
        }
        // From the choice of an inode to its end, so that nobody finds it
        // in between.
        let mut fs = self.fs.write();
        // As a commit that finds no memory is made again, and so is this: what
        // is freed each time could make the transaction larger than the log.
        if fs.pending_blocks() > fs.transaction_limit() {
            return self.any_doomed();
        }
        let mut next = 0;
        while let Some(node) = self.take_doomed(next) {
            next = node.ino;
            node.forget_dirty(0..u64::MAX);
            let released = fs.release(node.ino, now());
            if released.is_ok() && fs.is_unfinished(node.ino) {
                self.free_later(&fs, node);
            } else {
                next += 1;
            }
            if let Err(err) = released {
                let ino = next - 1;
                log!(Error, "Epitaph ext4: freeing inode {ino} failed: {err}");
                self.keep_damage(ino, err);
            }
            if fs.pending_blocks() > fs.transaction_limit() {
                return true;
            }
        }
        false
    }

    /// Puts the unlinked file `node`, of which a transaction had no room for
    /// all the blocks, among those that the next one frees.
    fn free_later(&self, fs: &Filesystem<Source>, node: Arc<Node>) {
        if let Ok(raw) = fs.unlinked_inode(node.ino) {
            *node.raw.lock() = raw;
        }
        let ino = node.ino;
        let mut nodes = self.nodes.lock();
        node.pages.note_again();
        nodes.insert(ino, node);
        drop(nodes);
        self.orphans.lock().insert(ino);
    }

    /// Takes the first orphan from inode `from` on that has no links and
    /// that nothing holds out of the tables.
    fn take_doomed(&self, from: u32) -> Option<Arc<Node>> {
        let mut orphans = self.orphans.lock();
        let mut nodes = self.nodes.lock();
        let mut dirty = self.dirty.lock();
        let ino = first_doomed(&orphans, &nodes, &dirty, from..)?;
        orphans.remove(&ino);
        let node = nodes.remove(&ino)?;
        node.leave(&mut dirty);
        Some(node)
    }

    /// The inode `ino` lost its last link: frees it at once if nothing
    /// holds it, it is small and the transaction has room, else puts it on
    /// the orphan list for the next commit to free once nothing holds it.
    fn unlinked(&self, fs: &mut Filesystem<Source>, ino: u32) -> Result<(), Errno> {
        let is_full = fs.pending_blocks() > fs.transaction_limit();
        let (waits, unused) = {
            let mut nodes = self.nodes.lock();
            let waits = nodes.get(&ino).is_some_and(|node| {
                is_full || !node.is_small() || is_held(node, &self.dirty.lock())
            });
            // Under the same lock, so that nobody finds it any more.
            (waits, if waits { None } else { nodes.remove(&ino) })
        };
        if waits {
            fs.orphan(ino).map_err(|err| self.report_of(ino, err))?;
            self.orphans.lock().insert(ino);
            return Ok(());
        }
        if let Some(node) = &unused {
            node.leave(&mut self.dirty.lock());
            node.forget_dirty(0..u64::MAX);
        }
        fs.release(ino, now())
            .map_err(|err| self.report_of(ino, err))?;
        // Without a node the next mount has the rest.
        if let Some(node) = unused.filter(|_| fs.is_unfinished(ino)) {
            self.free_later(fs, node);
        }
        Ok(())
    }

    /// Takes `raw`, which a change just wrote and gave its `ctime`, into its
    /// node, if one is cached.
    fn changed(&self, fs: &mut Filesystem<Source>, raw: ext4::Inode) {
        let node = self.nodes.lock().get(&raw.ino).cloned();
        if let Some(node) = node {
            node.stamped(fs, raw, false, Stamps::Changed);
        }
    }

    /// Takes the newest copy of inode `ino` into its node, if one is
    /// cached, after a change that gave the inode its `ctime`.
    fn refresh(&self, fs: &mut Filesystem<Source>, ino: u32) {
        let node = self.nodes.lock().get(&ino).cloned();
        if let Some(node) = node {
            if let Ok(raw) = fs.unlinked_inode(ino) {
                node.stamped(fs, raw, false, Stamps::Changed);
            }
        }
    }

    /// The files in memory, for reclaim.
    fn table(&self) -> Table<'_, u32, Node> {
        Table {
            files: &self.nodes,
            filled: &self.filled,
        }
    }

    /// Drops up to `want` clean pages of `choice` that no one holds or maps,
    /// of files first, then of the device, then the names that directories were
    /// asked for. Without `waits` it takes no lock it would wait for and
    /// allocates nothing; see [`reclaim`].
    fn reclaim(&self, choice: &Choice, want: usize, waits: bool) -> usize {
        let mut dropped = self.table().reclaim(choice, want, waits);
        // Nobody pays for the rest.
        if choice.account().is_none() && dropped < want {
            dropped += self.device.cache.reclaim(choice, want - dropped);
        }
        if choice.account().is_none() && dropped < want {
            let left = want - dropped;
            dropped += self.table().forget_names(left, waits, |node| &node.names);
        }
        dropped
    }
}

impl OnDisk for Shared {
    fn all() -> &'static SpinLock<Vec<Weak<Self>>> {
        &MOUNTED
    }

    fn mounts(&self) -> &Mounts<Self> {
        &self.mounts
    }

    fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Relaxed)
    }

    /// A frozen one waits for whoever mounts the device again to thaw it.
    fn outlives_mounts(&self) -> bool {
        self.freezing.is_frozen()
    }

    /// Stops the flusher, writes everything out, frees every unlinked
    /// inode and marks the disk cleanly unmounted, unless the filesystem was
    /// given up before.
    fn shut_down(&self) {
        self.stop.store(true, Ordering::Release);
        self.flusher.wake_all();
        self.pressure.stop();
        if !self.read_only.load(Ordering::Relaxed) && self.takes_writes().is_ok() {
            if let Err(err) = self.close() {
                log!(
                    Error,
                    "Epitaph ext4: unmounting {} failed: {err:?}",
                    self.device.name
                );
            }
        }
        self.end_changes();
        self.found.end();
        self.read_only.store(true, Ordering::Relaxed);
        // The nodes hold the filesystem; letting them go breaks the cycle.
        let nodes = core::mem::take(&mut *self.nodes.lock());
        drop(nodes);
    }
}

/// The free blocks that promises to pages leave alone.
fn spare_blocks(stats: &ext4::Stats) -> u64 {
    (stats.blocks / 50).clamp(16, 4096)
}

/// Whether anything but the filesystem's own lists, `dirty` and those of its
/// nodes, waves that are through with it and callers that remove its name
/// holds `node`. The nodes are locked.
fn is_held(node: &Arc<Node>, dirty: &BTreeMap<u32, Arc<Node>>) -> bool {
    node.waves.are_writing() || is_open(node, dirty)
}

/// [`is_held`], of holders other than waves.
fn is_open(node: &Arc<Node>, dirty: &BTreeMap<u32, Arc<Node>>) -> bool {
    let holders = Arc::strong_count(node);
    // A caller that is through with a removal takes itself out of `leaving`
    // before it drops its reference. Counted the other way round, one that
    // does both in between would hide somebody else's.
    fence(Ordering::Acquire);
    let leaving = node.leaving.load(Ordering::Relaxed);
    let waves = node.waves.holding.load(Ordering::Relaxed);
    let listed = usize::from(dirty.contains_key(&node.ino));
    holders > 1 + listed + waves + leaving
}

/// Whether `node` has no name and nothing but waves holds it. The nodes are
/// locked.
fn is_left(node: &Arc<Node>, dirty: &BTreeMap<u32, Arc<Node>>) -> bool {
    node.raw.lock().links == 0 && !is_open(node, dirty)
}

/// The files that [`Shared::write_back_files`] writes at a time.
struct Wave<'a> {
    shared: &'a Shared,
    files: Vec<Arc<Node>>,
}

/// The waves that have a file, counted while the nodes are locked. Who waits
/// for the blocks of a removed file looks at `writing`: they can be freed once
/// that is zero, though a wave keeps its references until all of its files are
/// written, as the locks it holds borrow them. `holding` tells those references
/// from the ones of programs that have the file open.
#[derive(Default)]
struct Waves {
    /// Those with a reference to it.
    holding: AtomicUsize,
    /// Those of them that are not through with it.
    writing: AtomicUsize,
}

impl Waves {
    fn are_writing(&self) -> bool {
        self.writing.load(Ordering::Relaxed) != 0
    }
}

impl<'a> Wave<'a> {
    /// A wave of those of `files` that are dirty and that somebody can read.
    fn new(shared: &'a Shared, files: &[u32]) -> Self {
        let mut wave = Vec::with_capacity(files.len());
        let _nodes = shared.nodes.lock();
        let dirty = shared.dirty.lock();
        for node in files.iter().filter_map(|ino| dirty.get(ino)) {
            if !is_left(node, &dirty) {
                node.waves.holding.fetch_add(1, Ordering::Relaxed);
                node.waves.writing.fetch_add(1, Ordering::Relaxed);
                wave.push(node.clone());
            }
        }
        Self {
            shared,
            files: wave,
        }
    }

    /// Lets who waits for the blocks of `node` have a commit free it: the wave
    /// has only the reference left, and does not look at the file again.
    fn is_through_with(&self, node: &Node) {
        {
            let _nodes = self.shared.nodes.lock();
            node.waves.writing.fetch_sub(1, Ordering::Relaxed);
        }
        self.shared.waves.wake_all();
    }
}

impl Drop for Wave<'_> {
    fn drop(&mut self) {
        for node in self.files.drain(..) {
            // The last reference to a file that was freed since goes once the
            // nodes are not locked any more.
            let _freed = {
                let nodes = self.shared.nodes.lock();
                node.waves.holding.fetch_sub(1, Ordering::Relaxed);
                let is_there = nodes
                    .get(&node.ino)
                    .is_some_and(|it| Arc::ptr_eq(it, &node));
                (!is_there).then_some(node)
            };
        }
    }
}

/// The first of `orphans` in `range` that has no links and that nothing holds
/// out of the tables `nodes` and `dirty`.
fn first_doomed(
    orphans: &BTreeSet<u32>,
    nodes: &BTreeMap<u32, Arc<Node>>,
    dirty: &BTreeMap<u32, Arc<Node>>,
    range: impl RangeBounds<u32>,
) -> Option<u32> {
    orphans
        .range(range)
        .copied()
        .find(|ino| nodes.get(ino).is_some_and(|node| is_doomed(node, dirty)))
}

/// Whether `node` has no name and nothing holds it any more. The nodes are
/// locked.
fn is_doomed(node: &Arc<Node>, dirty: &BTreeMap<u32, Arc<Node>>) -> bool {
    node.raw.lock().links == 0 && !is_held(node, dirty)
}

/// Has every flusher look at [`DIRTY_PERIODS`] again.
pub(super) fn wake_flushers() {
    for shared in mounted() {
        shared.flusher.wake_all();
    }
}

/// Runs the flusher of `shared`: a commit every [`COMMIT_INTERVAL`] that
/// something changed, and when the transaction fills. Data goes to the disk
/// before each, or more often if [`DIRTY_PERIODS`] ask for that. In between it
/// writes back the files [`Shared::write_back_soon`] names.
fn flusher(shared: Arc<Shared>) {
    /// What it was woken for.
    #[derive(PartialEq)]
    enum Work {
        Look,
        End,
        Transaction,
        Memory,
        Files,
    }
    let since_boot = || Duration::from_nanos(time::now().as_nanos());
    let mut due = Due::new(COMMIT_INTERVAL, since_boot());
    loop {
        let longest = DIRTY_PERIODS.longest();
        let left = due.next(longest).saturating_sub(since_boot());
        let work = shared
            .flusher
            .wait_until_deadline(Some(time::now() + left), || {
                if shared.stop.load(Ordering::Acquire) {
                    return Some(Work::Look);
                }
                if shared.found.is_due() && !shared.freezing.is_frozen() {
                    return Some(Work::End);
                }
                if shared.filling.swap(false, Ordering::AcqRel) {
                    return Some(Work::Transaction);
                }
                if shared.for_memory.is_due() {
                    return Some(Work::Memory);
                }
                if !shared.soon.lock().is_empty() {
                    return Some(Work::Files);
                }
                (DIRTY_PERIODS.longest() != longest).then_some(Work::Look)
            });
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        shared.end_changes();
        if work == Some(Work::Memory) {
            // The pages go before what they were copied to is safe.
            shared.write_back_of(None, Flushes::Never);
            shared.for_memory.is_done();
        }
        let (writes, commits) = due.take(since_boot(), longest);
        if writes || work == Some(Work::Files) {
            let soon = core::mem::take(&mut *shared.soon.lock());
            // An error is the file's next `fsync`'s to tell.
            if !writes && !shared.read_only.load(Ordering::Relaxed) {
                let soon = Vec::from_iter(soon);
                let _ = shared.write_back_files(&soon, Flushes::BetweenPieces, Without::Fails);
            }
        }
        if shared.read_only.load(Ordering::Relaxed) || shared.takes_writes().is_err() {
            continue;
        }
        if writes && !commits {
            let _ = shared.write_back_all(Without::Fails);
        }
        let committed = match (writes, commits) {
            (true, true) => shared.sync(Without::Fails),
            (false, true) => shared.commit(Without::Fails),
            _ if work == Some(Work::Transaction) => shared.commit_filling(),
            _ => Ok(()),
        };
        // Without memory for it, the next one has the changes.
        if let Some(err) = committed.err().filter(|err| *err != Errno::ENOMEM) {
            log!(
                Error,
                "Epitaph ext4: commit on {} failed: {err:?}",
                shared.device.name
            );
        }
    }
}

/// Drops up to about `want` clean cache pages no one maps, from every
/// mounted filesystem. Never waits for a lock, so it may run where an
/// allocation failed. Returns how many it dropped.
pub fn reclaim(choice: &Choice, want: usize) -> usize {
    let Some(mounted) = MOUNTED.try_lock() else {
        return 0;
    };
    let mut dropped = 0;
    for shared in mounted.iter().filter_map(|shared| shared.upgrade()) {
        if dropped >= want {
            break;
        }
        dropped += shared.reclaim(choice, want - dropped, false);
    }
    dropped
}

/// How many inodes one page of memory has.
const NODES_PER_PAGE: usize = PAGE_SIZE / size_of::<Node>();
// A million files that were looked at take a gigabyte with four in a page and
// a third more with three. The counts of its `Arc` and the group that pays for
// it are beside a node, in 20 bytes.
const _: () = assert!(size_of::<Node>() <= 1024 - 20);
// A group pays for these too, which takes 4 bytes.
const _: () = assert!(size_of::<Changes>() <= 256 - 4);

/// The mounted filesystems.
fn mounted() -> Vec<Arc<Shared>> {
    MOUNTED.lock().iter().filter_map(Weak::upgrade).collect()
}

impl Clocked for Shared {
    fn drop_mapped(
        &self,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
        any: bool,
    ) -> (usize, bool) {
        self.clock
            .drop_mapped(&self.table(), choice, want, visits, any)
    }
}

/// Runs `work` as a reclaim that has come to the filesystem mounted last.
#[cfg(feature = "ktest")]
pub(crate) fn at_the_last(work: impl FnOnce()) {
    let mounted = MOUNTED.lock();
    let held = mounted.iter().rev().find_map(Weak::upgrade);
    work();
    drop(held);
    drop(mounted);
}

/// What the mounted filesystems have for the clock of mapped pages.
pub(super) fn clocked() -> impl Iterator<Item = Arc<dyn Clocked>> {
    mounted()
        .into_iter()
        .map(|shared| shared as Arc<dyn Clocked>)
}

/// Drops up to `want` clean pages of files that no one maps and that were not
/// used since the last sweep, for as long as `visits` are left, from the
/// filesystem that was mounted as number `nth` of all. Returns how many, and
/// whether it came to its last file; `None` without such a filesystem. Never
/// waits for a lock and allocates nothing.
pub(super) fn sweep(
    nth: usize,
    choice: &Choice,
    want: usize,
    visits: &mut usize,
) -> Option<(usize, bool)> {
    let mounted = MOUNTED.try_lock()?;
    let shared = mounted.iter().filter_map(Weak::upgrade).nth(nth)?;
    Some(shared.clock.sweep(&shared.table(), choice, want, visits))
}

/// The same for the pages of the disks themselves, for the part of `share` that
/// is theirs. Waits for spin locks only.
pub(super) fn sweep_disks(choice: &Choice, want: usize, share: &Share) -> usize {
    let mut dropped = 0;
    for shared in mounted() {
        let cache = &shared.device.cache;
        let left = want.saturating_sub(dropped);
        dropped += cache.sweep_on(choice, left, &mut share.of(cache.len()));
    }
    dropped
}

/// Drops up to about `want` clean file pages of `choice` that no one maps, and
/// returns how many. Waits for spin locks only.
pub fn reclaim_of(choice: &Choice, want: usize) -> usize {
    let mut dropped = 0;
    for shared in mounted() {
        dropped += shared.reclaim(choice, want.saturating_sub(dropped), true);
    }
    dropped
}

/// How many pages of disks the mounted filesystems have.
pub(super) fn buffers() -> usize {
    let mounted = mounted();
    mounted.iter().map(|shared| shared.device.cache.len()).sum()
}

/// The inodes in memory, of every mounted filesystem.
pub(super) fn inodes() -> Inodes {
    let mounted = mounted();
    let each = mounted.iter().map(|shared| {
        let all = shared.nodes.lock().len();
        let dirty = shared.dirty.lock().len();
        Inodes::of::<Node>(all, dirty)
    });
    each.sum()
}

/// Forgets the inodes that nothing holds or used lately, among the part of
/// `share` that is theirs, and returns how many pages they took. Waits for
/// spin locks only.
pub(super) fn forget_idle(choice: &Choice, share: &Share) -> usize {
    static FORGOTTEN: Pieces = Pieces::new();
    let forget = |shared: &Arc<Shared>| {
        let visits = share.of_known(shared.nodes.lock().len());
        shared.clock.forget(&shared.nodes, choice, visits)
    };
    FORGOTTEN.pages(mounted().iter().map(forget).sum(), NODES_PER_PAGE)
}

/// Forgets about `want` pages' worth of inodes that nothing holds, and returns
/// how many pages that may free.
pub(super) fn forget_unused(want: usize) -> usize {
    let want = want.saturating_mul(NODES_PER_PAGE);
    let mut forgotten = 0;
    for shared in mounted() {
        forgotten += clock::forget_any(&shared.nodes, want.saturating_sub(forgotten));
    }
    forgotten.div_ceil(NODES_PER_PAGE)
}

/// How many files have pages that reclaim does not know of.
#[cfg(feature = "ktest")]
pub(super) fn unknown() -> usize {
    mounted()
        .iter()
        .map(|shared| shared.table().unknown())
        .sum()
}

/// How many names all directories keep that they were asked for.
#[cfg(feature = "ktest")]
pub fn names_kept() -> usize {
    let of_one = |shared: &Arc<Shared>| shared.table().names_kept(|node| &node.names);
    mounted().iter().map(of_one).sum()
}

/// Unmaps up to about `want` clean file pages of `choice` from every address
/// space, and returns how many. Waits for spin locks only.
pub fn unmap_of(choice: &Choice, want: usize) -> usize {
    let mut unmapped = 0;
    for shared in mounted() {
        shared.table().each_of(choice.account(), |node| {
            unmapped += node.unmap_of(choice, want.saturating_sub(unmapped));
            unmapped < want
        });
    }
    unmapped
}

/// See [`super::caches::write_back_of`].
pub(super) fn write_back_of(account: Option<&Account>) {
    for shared in mounted() {
        match account.is_none() && shared.device.disk.is_on_a_loop() {
            true if shared.dirty.lock().is_empty() => {}
            true => shared.for_memory.leave_to(&shared.flusher),
            false => shared.write_back_of(account, Flushes::BetweenPieces),
        }
    }
}

/// Whether a flusher writes files back that [`write_back_of`] left to it.
pub(super) fn is_writing_for_memory() -> bool {
    mounted().iter().any(|shared| shared.for_memory.is_due())
}

/// Writes back and commits every mounted filesystem, as `sync` asks.
pub fn sync_all() {
    for shared in mounted() {
        let _ = shared.sync(Without::Waits);
    }
}

pub struct Ext4Fs {
    shared: Mount<Shared>,
    root: Arc<Node>,
}

/// Mounts the ext4 filesystem on `device`. A read-write mount needs a
/// writable disk (`EACCES`), replays the journal and frees what the
/// orphan list holds. A read-only mount of a filesystem that needs
/// recovery replays the journal too, so on a read-only disk it fails with
/// `EROFS`, as on Linux, unless `noload` asks for what is there. The same
/// device mounted again is the same filesystem, or a new one after the last
/// unmount of that, which it waits for. A filesystem that does not fit
/// its device, or uses a feature the crate does not have, fails with
/// `EINVAL` and says why.
pub fn mount(
    device: Arc<BlockDevice>,
    source: Vec<u8>,
    read_only: bool,
) -> Result<Arc<Ext4Fs>, Errno> {
    mount_with(device, source, read_only, MountOptions::default())
}

/// [`mount`] with `options`. With `noload` nothing is replayed, and a
/// filesystem that needs it can only be read.
pub fn mount_with(
    device: Arc<BlockDevice>,
    source: Vec<u8>,
    read_only: bool,
    options: MountOptions,
) -> Result<Arc<Ext4Fs>, Errno> {
    let _one = match mounts::find::<Shared>(&MOUNTING, &device, read_only)? {
        Found::Nothing(one) => one,
        Found::Mounted(shared) => {
            let root = Node::get(shared.filesystem(), ROOT_INO)
                .map_err(|err| shared.report_inode(ROOT_INO, err))?;
            return Ok(Arc::new(Ext4Fs { shared, root }));
        }
    };
    if !read_only && device.read_only() {
        return Err(Errno::EACCES);
    }
    // Opening and starting are their own functions so that neither frame
    // stays on the stack under the other: mounting runs on a task's small
    // kernel stack, and replaying the journal and freeing orphans go deep.
    let claim = BlockFile::open(device, true)?;
    let _for_all = ForAll::begin();
    let fs = open(&claim.device, read_only, options.noload)?;
    start(share(fs, claim, source, read_only, options))
}

/// Whether the filesystem that is mounted on `device` is read-only, or `None`
/// if none is.
pub(super) fn is_read_only_on(device: &Arc<BlockDevice>) -> Option<bool> {
    mounts::is_read_only_on::<Shared>(device)
}

/// Opens the filesystem on `device` for [`mount`]: replays the journal
/// and frees orphans if it is to be written or needs recovery.
#[inline(never)]
fn open(
    device: &Arc<BlockDevice>,
    read_only: bool,
    noload: bool,
) -> Result<Filesystem<Source>, Errno> {
    if let Some(fs) = open_as_it_is(device, read_only, noload)? {
        return Ok(fs);
    }
    let mut fs = mount_to_write(device, Arc::default())?;
    if read_only {
        fs.unmount().map_err(report)?;
    }
    Ok(fs)
}

/// The filesystem on `device` for a mount that writes nothing, not even what
/// the journal holds, and `None` for any other. It is never inlined, so that
/// the filesystem it looks at is not in the frame of the caller.
#[inline(never)]
fn open_as_it_is(
    device: &Arc<BlockDevice>,
    read_only: bool,
    noload: bool,
) -> Result<Option<Filesystem<Source>>, Errno> {
    let opened = Filesystem::open(source_of(device), Options { read_only: true });
    let opened = opened.map_err(report)?;
    let stats = opened.stats();
    let bytes = stats.blocks.checked_mul(u64::from(stats.block_size));
    if bytes.is_none_or(|bytes| bytes > device.bytes()) {
        log!(
            Error,
            "Epitaph ext4: {} blocks of {} bytes do not fit {}",
            stats.blocks,
            stats.block_size,
            device.name
        );
        return Err(Errno::EINVAL);
    }
    if stats.block_size < device.disk.logical() {
        log!(
            Error,
            "Epitaph ext4: {} has {}-byte blocks on a disk of {}-byte ones",
            device.name,
            stats.block_size,
            device.disk.logical()
        );
        return Err(Errno::EINVAL);
    }
    if noload && !read_only && opened.needs_recovery() {
        log!(
            Error,
            "Epitaph ext4: {} needs journal recovery, which noload leaves out; \
             it can only be mounted read-only",
            device.name
        );
        return Err(Errno::EINVAL);
    }
    let replays = opened.needs_recovery() && !noload;
    if replays && device.read_only() {
        log!(
            Error,
            "Epitaph ext4: {} needs journal recovery and is read-only; \
             noload mounts it as it is",
            device.name
        );
        return Err(Errno::EROFS);
    }
    if replays {
        log!(Info, "Epitaph ext4: {}: replaying the journal", device.name);
    }
    if !read_only || replays {
        return Ok(None);
    }
    if opened.needs_recovery() {
        log!(
            Warning,
            "Epitaph ext4: {} needs journal recovery; reading it as it is on disk",
            device.name
        );
    }
    Ok(Some(opened))
}

/// Mounts the filesystem on `device` in the crate, which replays the
/// journal.
fn mount_to_write(
    device: &Arc<BlockDevice>,
    blamed: Arc<faults::Blamed>,
) -> Result<Filesystem<Source>, Errno> {
    let source = Source {
        blamed: Some(blamed),
        ..source_of(device)
    };
    Filesystem::mount(source, now()).map_err(|err| tell_damage(device, err))
}

/// Logs why the filesystem on `device` did not mount. A journal that cannot be
/// trusted says where and what to do, as the machine may have no other way to
/// its root. It is never inlined, so that the filesystem it opens for that is
/// not in the frame of the caller.
#[inline(never)]
fn tell_damage(device: &Arc<BlockDevice>, err: Error) -> Errno {
    let damaged = matches!(err, Error::Checksum(_) | Error::Corrupt(_))
        .then(|| Filesystem::open(source_of(device), Options { read_only: true }).ok())
        .flatten()
        .and_then(|fs| fs.damaged_journal_block().ok().flatten());
    let Some(block) = damaged else {
        return report(err);
    };
    log!(
        Error,
        "Epitaph ext4: {}: block {block} of the journal has a wrong checksum, so the \
         changes it holds are not replayed; run e2fsck on the filesystem to mount it again",
        device.name
    );
    errno(err)
}

fn source_of(device: &Arc<BlockDevice>) -> Source {
    Source {
        device: device.clone(),
        discards: false,
        blamed: Some(Arc::default()),
    }
}

/// Wraps the opened `fs` for [`start`].
#[inline(never)]
fn share(
    fs: Filesystem<Source>,
    claim: BlockFile,
    source: Vec<u8>,
    read_only: bool,
    options: MountOptions,
) -> Arc<Shared> {
    let stats = fs.stats();
    let defaults = MountOptions::of_superblock(&fs.defaults(), &claim.device.name);
    let data = options.data.or(defaults.data);
    if data == Some(DataMode::Journal) {
        log!(
            Warning,
            "Epitaph ext4: {}: data=journal is not supported; the filesystem is mounted with \
             data=ordered",
            claim.device.name
        );
    }
    let flusher = Arc::new(sched::WaitQueue::new());
    let blamed = fs.source().blamed.clone().unwrap_or_default();
    let found = faults::Found::new(blamed, fs.defaults().on_error, flusher.clone());
    let found = Arc::new(found);
    let shared = Arc::new(Shared {
        block_size: u64::from(fs.block_size()),
        nanoseconds: fs.has_nanoseconds(),
        fs: mounted::Mounted::new(fs, found.clone()),
        device: claim.device.clone(),
        name_lock: NameLock::new(),
        nodes: SpinLock::new(BTreeMap::new()),
        filled: Arc::default(),
        clock: Clock::new(),
        source,
        read_only: AtomicBool::new(read_only),
        synchrony: vfs::Synchrony::default(),
        lost: WriteErrors::default(),
        committing: Mutex::new(()),
        resizing: Mutex::new(()),
        room: sched::WaitQueue::new(),
        freezing: freeze::Freezing::new(),
        pressure: pressure::Pressure::new(),
        depth: ext4::Depth::new(),
        commits_waiting: AtomicUsize::new(0),
        discard: AtomicBool::new(false),
        noload: options.noload,
        dirty: SpinLock::new(BTreeMap::new()),
        data_writes: AtomicU64::new(0),
        flushed_writes: AtomicU64::new(0),
        reserved: AtomicU64::new(0),
        claimed: AtomicU64::new(0),
        orphans: SpinLock::new(BTreeSet::new()),
        filling: AtomicBool::new(false),
        soon: SpinLock::new(BTreeSet::new()),
        for_memory: ForMemory::default(),
        flusher,
        waves: sched::WaitQueue::new(),
        stop: AtomicBool::new(false),
        mounts: Mounts::new(claim),
        grpid: AtomicBool::new(false),
        minixdf: AtomicBool::new(false),
        root_blocks: stats.reserved_blocks,
        resuid: AtomicU32::new(stats.reserved_for.0),
        resgid: AtomicU32::new(stats.reserved_for.1),
        data,
        is_down: AtomicBool::new(false),
        found,
    });
    shared.configure(&defaults);
    shared.configure(&options);
    shared
}

/// Has `shared` mounted for the first time, with its flusher.
fn start(shared: Arc<Shared>) -> Result<Arc<Ext4Fs>, Errno> {
    match run(&shared) {
        Ok(root) => {
            MOUNTED.lock().push(Arc::downgrade(&shared));
            let shared = Mount::first(shared);
            Ok(Arc::new(Ext4Fs { shared, root }))
        }
        Err(err) => {
            shared.shut_down();
            Err(err)
        }
    }
}

/// Reads the root of the filesystem `shared` and starts its flusher.
fn run(shared: &Arc<Shared>) -> Result<Arc<Node>, Errno> {
    let root = Node::get(shared, ROOT_INO).map_err(|err| shared.report_inode(ROOT_INO, err))?;
    if root.raw().file_type() != ext4::FileType::Directory {
        log!(Error, "Epitaph ext4: the root is not a directory");
        return Err(Errno::EUCLEAN);
    }
    let thread = shared.clone();
    if sched::spawn("ext4-flush", move || flusher(thread)).is_err() {
        return Err(Errno::ENOMEM);
    }
    shared.watch_to_panic()?;
    // The mount may have come across some while it freed files.
    if shared.fs.read().has_damage() {
        shared.found.act(false);
    }
    Ok(root)
}

/// What the options of a mount ask for, `None` where they say nothing.
#[derive(Clone, Copy, Default)]
pub struct MountOptions {
    /// `noload`: the journal is left as it is, for a read-only look at what
    /// is on the disk.
    noload: bool,
    /// `grpid`: a new file gets the group of its directory.
    grpid: Option<bool>,
    /// `minixdf`: `statfs` counts the filesystem's own tables too.
    minixdf: Option<bool>,
    /// `discard`: commits tell the disk which blocks they freed.
    discard: Option<bool>,
    /// The user and the group that may take the blocks reserved for root.
    resuid: Option<u32>,
    resgid: Option<u32>,
    /// `data=`: the way of file data to the disk.
    data: Option<DataMode>,
    /// `errors=`: what is to come of damage.
    on_error: Option<OnError>,
}

impl MountOptions {
    /// The options that the superblock of `device` has. Those in text that
    /// are none leave the filesystem to be mounted without them, as on Linux.
    fn of_superblock(defaults: &Defaults, device: &str) -> MountOptions {
        let text = defaults.options();
        let named = MountOptions::parse(text).unwrap_or_else(|_| {
            log!(
                Warning,
                "Epitaph ext4: {device}: the mount options in the superblock are not valid: {}",
                text.escape_ascii()
            );
            MountOptions::default()
        });
        MountOptions {
            grpid: named.grpid.or(defaults.grpid.then_some(true)),
            discard: named.discard.or(defaults.discard.then_some(true)),
            data: named.data.or(defaults.data),
            ..named
        }
    }

    /// Reads the options that Linux's ext4 has. Most of them are policies
    /// of its journal and its allocator, which are fixed here: they are
    /// accepted and change nothing.
    pub fn parse(options: &[u8]) -> vfs::Result<MountOptions> {
        let mut parsed = MountOptions::default();
        let text = core::str::from_utf8(options).map_err(|_| Errno::EINVAL)?;
        for option in text.split(',').filter(|one| !one.is_empty()) {
            if !parsed.take(option)? {
                return Err(Errno::EINVAL);
            }
        }
        Ok(parsed)
    }

    /// Takes one option in. Returns whether it is one.
    fn take(&mut self, option: &str) -> vfs::Result<bool> {
        let Some((key, value)) = option.split_once('=') else {
            match option {
                "noload" | "norecovery" => self.noload = true,
                "grpid" | "bsdgroups" => self.grpid = Some(true),
                "nogrpid" | "sysvgroups" => self.grpid = Some(false),
                "bsddf" => self.minixdf = Some(false),
                "minixdf" => self.minixdf = Some(true),
                "discard" => self.discard = Some(true),
                "nodiscard" => self.discard = Some(false),
                _ => return Ok(is_flag(option)),
            }
            return Ok(true);
        };
        match key {
            "errors" => {
                self.on_error = match value {
                    "continue" => Some(OnError::Continue),
                    "remount-ro" => Some(OnError::RemountRo),
                    "panic" => Some(OnError::Panic),
                    _ => return Ok(false),
                };
                return Ok(true);
            }
            "data" => {
                self.data = match value {
                    "journal" => Some(DataMode::Journal),
                    "ordered" => Some(DataMode::Ordered),
                    "writeback" => Some(DataMode::Writeback),
                    _ => return Ok(false),
                };
                return Ok(true);
            }
            "data_err" => return Ok(matches!(value, "ignore" | "abort")),
            "jqfmt" => return Ok(matches!(value, "vfsold" | "vfsv0" | "vfsv1")),
            _ => {}
        }
        let n = number(value)?;
        Ok(match key {
            "commit" => n <= i32::MAX as u32 / 1000,
            "inode_readahead_blks" => n == 0 || n.is_power_of_two() && n <= 1 << 30,
            "journal_ioprio" => n <= 7,
            "mb_optimize_scan" => n <= 1,
            "resuid" | "resgid" if n == u32::MAX => false,
            "resuid" => {
                self.resuid = Some(n);
                true
            }
            "resgid" => {
                self.resgid = Some(n);
                true
            }
            "sb" if n != 1 => {
                log!(
                    Error,
                    "Epitaph ext4: sb={n}: only the first superblock can be used; \
                     e2fsck -b restores it from another"
                );
                false
            }
            "sb" | "min_batch_time" | "max_batch_time" | "barrier" | "stripe" | "auto_da_alloc"
            | "init_itable" | "max_dir_size_kb" => true,
            _ => false,
        })
    }
}

/// The value of a numeric option: decimal, or octal or hexadecimal with the
/// prefixes of C.
fn number(value: &str) -> vfs::Result<u32> {
    let value = value.strip_suffix('\n').unwrap_or(value);
    let digits = value.strip_prefix('+').unwrap_or(value);
    let (digits, base) = match digits.as_bytes() {
        [b'0', b'x' | b'X', ..] => (&digits[2..], 16),
        [b'0', ..] => (digits, 8),
        _ => (digits, 10),
    };
    if digits.starts_with('+') {
        return Err(Errno::EINVAL);
    }
    u32::from_str_radix(digits, base).map_err(|_| Errno::EINVAL)
}

/// Whether `option` is one without a value that changes nothing.
fn is_flag(option: &str) -> bool {
    matches!(
        option,
        "acl"
            | "user_xattr"
            | "debug"
            | "nouid32"
            | "journal_checksum"
            | "nojournal_checksum"
            | "journal_async_commit"
            | "barrier"
            | "nobarrier"
            | "delalloc"
            | "nodelalloc"
            | "dioread_lock"
            | "dioread_nolock"
            | "nodioread_nolock"
            | "block_validity"
            | "noblock_validity"
            | "init_itable"
            | "noinit_itable"
            | "auto_da_alloc"
            | "noauto_da_alloc"
            | "warn_on_error"
            | "nowarn_on_error"
            | "i_version"
            | "nombcache"
            | "no_mbcache"
            | "prefetch_block_bitmaps"
            | "no_prefetch_block_bitmaps"
            | "quota"
            | "noquota"
            | "usrquota"
            | "grpquota"
            | "prjquota"
    )
}

impl FileSystem for Ext4Fs {
    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.shared.name_lock)
    }

    fn reconfigure(&self, options: &[u8], _cred: &vfs::Cred) -> vfs::Result<()> {
        let options = MountOptions::parse(options)?;
        // `mount` repeats what `/proc/mounts` or the table of filesystems
        // says.
        let stays = [None, Some(DataMode::Ordered), self.shared.data];
        if !stays.contains(&options.data) {
            log!(
                Error,
                "Epitaph ext4: {}: a remount cannot change the data mode",
                self.shared.device.name
            );
            return Err(Errno::EINVAL);
        }
        self.shared.configure(&options);
        self.shared.filesystem().watch_to_panic()
    }

    fn finds_by_handle(&self, _connectable: bool) -> bool {
        true
    }

    fn keeps_acls(&self) -> bool {
        true
    }

    fn by_handle(&self, handle: &Handle) -> vfs::Result<Arc<dyn Inode>> {
        let word = |at: usize| {
            let bytes = handle.bytes.get(at..at + 4)?;
            Some(u32::from_ne_bytes(bytes.try_into().expect("4 bytes")))
        };
        let (INO32_GENERATION, Some(ino), Some(generation)) = (handle.kind, word(0), word(4))
        else {
            return Err(Errno::ESTALE);
        };
        // Until the end, so that the inode is not freed under this.
        let fs = self.shared.fs.read();
        let raw = fs
            .inode_made_with(ino, generation)
            .map_err(|err| self.shared.report_inode(ino, err))?;
        let raw = raw.ok_or(Errno::ESTALE)?;
        // One without a name is there for as long as somebody has it open.
        let is_open = || {
            let nodes = self.shared.nodes.lock();
            nodes
                .get(&ino)
                .is_some_and(|node| is_held(node, &self.shared.dirty.lock()))
        };
        if raw.links == 0 && !is_open() {
            return Err(Errno::ESTALE);
        }
        Ok(Node::insert(self.shared.filesystem(), &fs, raw))
    }

    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn dev(&self) -> Dev {
        self.shared.device.dev
    }

    fn name(&self) -> &'static str {
        "ext4"
    }

    fn uuid(&self) -> Option<[u8; 16]> {
        Some(self.shared.fs.read().stats().uuid)
    }

    fn may_set_uuid(&self) -> vfs::Result<()> {
        match self.shared.fs.read().takes_uuid() {
            true => Ok(()),
            false => Err(Errno::EOPNOTSUPP),
        }
    }

    fn set_uuid(&self, uuid: [u8; 16]) -> vfs::Result<()> {
        self.may_set_uuid()?;
        self.shared.change_superblocks(|fs| fs.set_uuid(uuid))
    }

    fn label(&self) -> Option<[u8; 16]> {
        Some(self.shared.fs.read().stats().label)
    }

    fn set_label(&self, label: [u8; 16]) -> vfs::Result<()> {
        self.shared.change_superblocks(|fs| fs.set_label(label))
    }

    fn source(&self) -> Option<Vec<u8>> {
        Some(self.shared.source.clone())
    }

    fn synchrony(&self) -> Option<&vfs::Synchrony> {
        Some(&self.shared.synchrony)
    }

    fn read_only(&self) -> bool {
        self.shared.read_only.load(Ordering::Relaxed)
    }

    fn stats(&self) -> Option<FsStats> {
        let stats = self.shared.fs.read().stats();
        let free = stats
            .free_blocks
            .saturating_sub(self.shared.reserved.load(Ordering::Relaxed));
        let half = |at: usize| u64::from_le_bytes(stats.uuid[at..at + 8].try_into().unwrap());
        let fsid = half(0) ^ half(8);
        Some(FsStats {
            magic: EXT4_SUPER_MAGIC,
            block_size: u64::from(stats.block_size),
            transfer_size: None,
            blocks: match self.shared.minixdf.load(Ordering::Relaxed) {
                true => stats.blocks,
                false => stats.blocks.saturating_sub(stats.own_blocks),
            },
            free_blocks: free,
            available_blocks: free.saturating_sub(stats.reserved_blocks),
            files: u64::from(stats.inodes),
            free_files: u64::from(stats.free_inodes),
            name_max: u64::from(stats.name_max),
            fsid: [fsid as i32, (fsid >> 32) as i32],
        })
    }

    fn drop_caches(&self) -> usize {
        // Inodes no one else holds go with their pages; the others keep
        // the pages someone maps, reads, or changed.
        let (unused, used): (Vec<Arc<Node>>, Vec<Arc<Node>>) = {
            let mut nodes = self.shared.nodes.lock();
            let all = core::mem::take(&mut *nodes);
            let (unused, used): (Vec<_>, Vec<_>) =
                all.into_values().partition(|node| node.is_unused());
            nodes.extend(used.iter().map(|node| (node.ino, node.clone())));
            (unused, used)
        };
        let dropped = unused.iter().map(|node| node.pages.len()).sum::<usize>();
        drop(unused);
        let of_used = |node: &Arc<Node>| node.drop_clean() + forget_names(node.names.lock());
        dropped + used.iter().map(of_used).sum::<usize>()
    }

    fn sync(&self) -> vfs::Result<()> {
        self.shared.sync(Without::Waits)
    }

    fn lost(&self) -> Option<&WriteErrors> {
        Some(&self.shared.lost)
    }

    fn options(&self) -> String {
        let shared = &self.shared;
        let on_error = shared.found.option();
        let options = [
            (shared.minixdf.load(Ordering::Relaxed), ",minixdf"),
            (on_error.is_some(), on_error.unwrap_or_default()),
            (shared.discard.load(Ordering::Relaxed), ",discard"),
            // What is in force, whatever was asked for.
            (shared.data.is_some(), ",data=ordered"),
            (shared.is_down(), ",shutdown"),
            (shared.found.has_ended(), ",emergency_ro"),
        ];
        let set = options.iter().filter(|(is_set, _)| *is_set);
        set.map(|&(_, name)| name).collect()
    }

    fn may_trim(&self) -> vfs::Result<()> {
        self.shared.may_trim()
    }

    fn trim(&self, range: TrimRange) -> vfs::Result<u64> {
        self.shared.trim(range)
    }

    fn may_have_quotas(&self) -> bool {
        true
    }

    fn start_change(&self) -> vfs::Result<usize> {
        self.shared.start_outer_change()
    }

    fn end_change(&self, started: usize) {
        self.shared.end_outer_change(started);
    }

    fn freeze(&self) -> vfs::Result<()> {
        self.shared.freeze(Without::Waits)
    }

    fn thaw(&self) -> vfs::Result<()> {
        self.shared.thaw()
    }

    fn can_resize(&self) -> bool {
        true
    }

    fn resize(&self, blocks: u64) -> vfs::Result<()> {
        self.shared.resize(blocks)
    }

    fn can_shut_down(&self) -> bool {
        true
    }

    fn shut_down(&self, last: LastWrites) -> vfs::Result<()> {
        self.shared.give_up(last)
    }

    fn remount(&self, read_only: bool) -> vfs::Result<()> {
        let shared = &self.shared;
        // A freeze looks at `read_only` too, and lets the disk alone after.
        let _still = shared.freezing.hold_still();
        if shared.freezing.is_frozen() {
            return Err(Errno::EBUSY);
        }
        if read_only == shared.read_only.load(Ordering::Relaxed) {
            return Ok(());
        }
        if shared.takes_writes().is_err() {
            return Err(Errno::EROFS);
        }
        if read_only {
            shared.sync(Without::Waits)?;
            // No change starts from here on; those on their way are out
            // once the filesystem is closed.
            shared.read_only.store(true, Ordering::Relaxed);
            return shared.close().inspect_err(|_| {
                shared.read_only.store(false, Ordering::Relaxed);
            });
        }
        if shared.device.read_only() {
            return Err(Errno::EACCES);
        }
        let mut fs = shared.fs.write();
        if fs.needs_recovery() {
            log!(
                Error,
                "Epitaph ext4: {} was mounted without journal recovery; \
                 unmount it and mount it again to write",
                shared.device.name
            );
            return Err(Errno::EINVAL);
        }
        if !fs.writable() {
            let blamed = shared.found.blamed.clone();
            fs.replace(mount_to_write(&shared.device, blamed)?);
        }
        shared.read_only.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn takes_owners(&self) -> bool {
        true
    }

    fn unmounted(&self) {
        self.shared.end();
    }
}

impl Bounce {
    /// Adds the writes of the buffer, which starts at block `first` of a
    /// file, to the blocks of `runs`.
    fn push_runs(
        &mut self,
        batch: &mut Batch<'_>,
        runs: &[ext4::Run],
        first: u64,
        bs: u64,
    ) -> Result<(), Errno> {
        for run in runs {
            let pos = ((run.logical - first) * bs) as usize;
            let sector = run.physical * bs / SECTOR_SIZE;
            self.push(batch, Op::Write, sector, pos, (run.len * bs) as usize)?;
        }
        Ok(())
    }
}

/// The disk is done with a direct transfer of the file's.
impl Watcher for Node {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        self.direct_over();
    }
}

/// A direct transfer between a file's blocks and `bounce`.
struct Direct {
    node: Arc<Node>,
    bounce: Submitted,
    op: Op,
    /// The file's bytes it moves, which may end inside the last sector.
    len: usize,
    done: Arc<Completion>,
    /// For a write.
    landing: Option<Arc<Landing>>,
}

/// A direct write from when it goes to the disk until it is recorded. A page
/// that the cache reads waits for those on their way to it, so the cache
/// never holds what one of them replaces.
struct Landing {
    pages: Range<u64>,
    /// The blocks that read as zeros until the filesystem has them down as
    /// written, which it does once the data is there.
    runs: Vec<ext4::Run>,
    done: Arc<Completion>,
    /// The writer holds `io` and records the blocks together with a new
    /// size.
    grows: bool,
    /// The blocks could not be marked written.
    failed: AtomicBool,
}

impl DirectIo for Direct {
    fn watch(&self, watcher: Arc<dyn Watcher>) -> bool {
        self.done.watch(watcher)
    }

    fn finish(
        self: Box<Self>,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        let moved = self.done.wait();
        if self.op == Op::Read {
            moved?;
            return match self.len {
                0 => Ok(0),
                len => self.bounce.read(len, sink),
            };
        }
        self.node.shared.data_writes.fetch_add(1, Ordering::AcqRel);
        moved?;
        if let Some(landing) = &self.landing {
            self.node.land();
            if landing.failed.load(Ordering::Acquire) {
                return Err(Errno::EIO);
            }
        }
        Ok(self.len)
    }
}

impl Drop for Direct {
    fn drop(&mut self) {
        let _ = self.done.wait();
        if self.landing.is_some() {
            self.node.land();
        }
        // The completion lets go of the node first, so that its last
        // reference never goes in an interrupt handler.
        self.done.settle();
    }
}

/// Whether pages whose writeback came to `err` are dirty again, as a later
/// try may do better: with more room on the disk or in memory, or by a caller
/// that is not killed.
fn stays_dirty(err: Errno) -> bool {
    matches!(err, Errno::ENOSPC | Errno::ENOMEM | Errno::EINTR)
}

/// Whether a writeback of several files has the disk make them durable on the
/// way, for an `fsync` beside it to wait for less.
#[derive(Clone, Copy, PartialEq)]
enum Flushes {
    BetweenPieces,
    Never,
}

/// Which of a file's changes a writeback is for.
#[derive(Clone, Copy, PartialEq)]
enum What {
    /// The data and what it takes to read it back, as `fdatasync` asks for.
    /// The time of the last write waits for the next writeback of the other
    /// kind, if nothing else changes the inode.
    Data,
    DataAndTime,
}

/// A piece of a file's writeback on its way to the disk, from
/// [`Node::start_write_back`]; [`Writeback::finish`] waits for it and
/// records what it wrote.
struct Writeback<'a> {
    node: &'a Node,
    changes: &'a Changes,
    /// The file's writeback lock, held until the data is recorded.
    _one: MutexGuard<'a, ()>,
    done: Arc<Completion>,
    /// An error sending the pages.
    result: Result<(), Errno>,
    /// How many pages it took.
    pages: usize,
    /// The pages being written.
    held: Vec<Arc<Page>>,
    runs: Vec<ext4::Run>,
    /// Where the file's data in the pages ended when they were sent, or 0
    /// without any. A write may have made the last page hold more since,
    /// which the disk need not have got.
    end: u64,
    /// Whether any block came new or unwritten.
    fresh: bool,
    what: What,
    without: Without,
}

/// The blocks of `runs` that read as zeros until they are marked written.
fn unwritten(runs: &[ext4::Run]) -> Vec<Range<u64>> {
    let unwritten = runs.iter().filter(|run| run.unwritten);
    unwritten
        .map(|run| run.logical..run.logical + run.len)
        .collect()
}

impl Writeback<'_> {
    /// Waits for the data, then marks the blocks it went to written and
    /// raises the size on disk to cover it, in the running transaction.
    /// The pages of a write the disk failed count as clean, as on Linux:
    /// the file's next `fsync` says so. The file keeps the length that it
    /// got with them. Data that replaced other data leaves the inode as it
    /// is, but for its time, and then nobody who changes the filesystem is
    /// waited for.
    fn finish(self) -> Result<(), Errno> {
        let node = self.node;
        let shared = &node.shared;
        let written = self.done.wait();
        if !self.held.is_empty() {
            shared.data_writes.fetch_add(1, Ordering::AcqRel);
        }
        drop(self.held);
        let data = self.result.and(written);
        if data.is_err() {
            log!(
                Error,
                "Epitaph ext4: writing file data to {} failed",
                shared.device.name
            );
        }
        let in_place = !self.fresh && self.end <= node.raw.lock().size;
        if in_place && !node.has_time_for(self.what) {
            return node.settle(self.changes, data, Ok(()));
        }
        let recorded = shared.change_with_room(self.without, |fs| {
            if data.is_ok() {
                fs.ranges_written(node.ino, &unwritten(&self.runs), 0, None)?;
            }
            let grows = self.end > node.raw.lock().size;
            // Until the inode has it, the time stays where `stat` finds it. A
            // time that a program set since has taken its place.
            let mtime = node.times.lock().written;
            if grows || mtime.is_some() || self.fresh {
                let size = if grows { self.end } else { 0 };
                let raw = fs.written(node.ino, 0, 0, size, mtime)?;
                node.changed(fs, raw, grows || self.fresh);
                node.times.lock().stored(mtime);
            }
            Ok(())
        });
        node.settle(self.changes, data.and(recorded), recorded)
    }
}

/// What only a file needs that is written. Of the files in memory most are only
/// read. A node makes it before the first change, and has it for good: without
/// it the file has no dirty page, no promised block and no time to store.
struct Changes {
    unsaved: SpinLock<Unsaved>,
    /// The file's dirty blocks that are holes, each with a block reserved:
    /// writeback gives them blocks, in runs as long as they allow.
    delayed: SpinLock<PageSet>,
    /// Held across a writeback of the file, so `fsync` waits for one
    /// another caller started, and a truncate does not free blocks a
    /// writeback is writing.
    writeback: Mutex<()>,
}

impl Changes {
    fn new(block_size: u64) -> Changes {
        Changes {
            unsaved: SpinLock::new(Unsaved::new(block_size)),
            delayed: SpinLock::new(PageSet::new()),
            writeback: Mutex::new(()),
        }
    }
}

/// The cached pages of a file that differ from the disk.
#[derive(Default)]
struct Unsaved {
    /// Changed since a writeback last took them.
    dirty: PageSet,
    /// On their way to the disk, in the writeback that holds the file's
    /// writeback lock. They stay in the cache until it has recorded them.
    writing: PageSet,
    /// Dirty pages that [`Inode::start_writing`] was asked for and that no
    /// writeback has taken since. A few may be clean again.
    asked: PageSet,
    /// The dirty pages that are not in `asked`, from the first call that asks
    /// for some until none is dirty. A few may be clean again.
    unasked: Option<PageSet>,
    /// On a filesystem whose blocks are smaller than a page.
    blocks: Option<Box<UnsavedBlocks>>,
}

/// The blocks of the pages of [`Unsaved`] that differ from the disk, as the
/// others may be holes.
#[derive(Default)]
struct UnsavedBlocks {
    dirty: PageSet,
    writing: PageSet,
    /// The file's blocks come and go; see [`Node::hold_stores`].
    held: bool,
}

impl Unsaved {
    fn new(block_size: u64) -> Unsaved {
        Unsaved {
            blocks: (block_size < PAGE).then(Box::default),
            ..Unsaved::default()
        }
    }

    /// Moves up to `room` dirty pages, the first of `due`, from `dirty` to
    /// `writing`, and takes them out of `due`. That is all there are when it
    /// is `None`. A page holds `per_page` blocks.
    fn take(&mut self, due: &mut Option<PageSet>, room: usize, per_page: u64) {
        if due.is_none() && self.dirty.len() <= room {
            self.writing = core::mem::take(&mut self.dirty);
            (self.asked, self.unasked) = (PageSet::new(), None);
            if let Some(blocks) = &mut self.blocks {
                blocks.writing = core::mem::take(&mut blocks.dirty);
            }
            *due = Some(PageSet::new());
            return;
        }
        let due = due.get_or_insert_with(|| self.dirty.clone());
        self.writing = PageSet::new();
        // Others may have written some of them back meanwhile.
        while self.writing.len() < room && !due.is_empty() {
            let next = due.take_first(room - self.writing.len());
            self.writing.union(&self.dirty.take_common(&next));
            self.asked.take_common(&next);
            if let Some(unasked) = &mut self.unasked {
                unasked.take_common(&next);
            }
        }
        if self.dirty.is_empty() {
            (self.asked, self.unasked) = (PageSet::new(), None);
        }
        if let Some(blocks) = &mut self.blocks {
            let mut taken = PageSet::new();
            for run in self.writing.runs(0..u64::MAX) {
                taken.insert(run.start * per_page..run.end * per_page);
            }
            blocks.writing = blocks.dirty.take_common(&taken);
        }
    }

    /// Notes the dirty pages of `pages` as asked for, and returns whether any
    /// page of the file is. Goes over those alone that became dirty since the
    /// last call that asked for them: a program may ask for a whole file over
    /// and over, and a write waits for the lock on this.
    fn ask(&mut self, pages: Range<u64>) -> bool {
        let unasked = self.unasked.get_or_insert_with(|| self.dirty.clone());
        let more = unasked.take_in(pages);
        match self.asked.is_empty() {
            true => self.asked = more,
            false => self.asked.union(&more),
        }
        !self.asked.is_empty()
    }

    fn contains(&self, index: u64) -> bool {
        self.dirty.contains(index) || self.writing.contains(index)
    }

    fn is_empty(&self) -> bool {
        self.dirty.is_empty() && self.writing.is_empty()
    }

    fn any_in(&self, range: Range<u64>) -> bool {
        [&self.dirty, &self.writing]
            .iter()
            .any(|pages| pages.runs(range.clone()).next().is_some())
    }
}

struct Node {
    shared: Arc<Shared>,
    ino: u32,
    /// The type stays with the inode for its lifetime. A walk asks about
    /// directories even when it needs nothing else from the transaction.
    directory: bool,
    /// The inode as the running transaction has it. A regular file's size
    /// there covers only data that reached the disk; `size` is the one
    /// programs see.
    raw: SpinLock<ext4::Inode>,
    /// A regular file's size, past `raw`'s while written data waits for
    /// writeback.
    size: AtomicU64,
    /// A modification time not yet in the transaction, and what programs saw
    /// of the times. Writes set it in memory and writeback stores it, as Linux
    /// keeps the inode dirty. Its lock comes before that of `raw`.
    times: SpinLock<Times<ext4::Time, time::Step>>,
    /// The second until which reads leave the access time as it is, or 0
    /// for one that has to look. Whatever changes the inode resets it.
    read_until: AtomicI64,
    /// Those of [`vfs::flags::SYNCHRONOUS`] that `raw` has, for writes to ask
    /// without its lock.
    synchrony: AtomicU32,
    /// The file is on the filesystem's list of files to write back. It may be
    /// there without this. Changes while that list is locked.
    is_listed: AtomicBool,
    pages: Pages,
    /// See [`Node::to_change`].
    changes: Once<Box<[Changes; 1]>>,
    /// The writebacks that lost data, for each `fsync` that has not told.
    lost: WriteErrors,
    waves: Waves,
    /// See [`Inode::leaving`].
    leaving: AtomicUsize,
    /// The transaction that last changed the inode, and the last that
    /// changed what reading its data needs (size and blocks), so `fsync`
    /// and `fdatasync` commit only when the file needs it.
    changed: AtomicU64,
    data_changed: AtomicU64,
    usage: FileUsage,
    reads: SpinLock<Reads>,
    /// Of a file that was mapped and not in memory.
    faults: SpinLock<Option<Box<Faults>>>,
    marks: Marks,
    /// Somebody mapped the file to run code in it.
    runs: AtomicBool,
    /// The names this directory was asked for: the inode each names, or
    /// `None` for a name it does not have.
    names: SpinLock<Names>,
    /// See [`Forgettable::was_used`].
    was_used: AtomicBool,
    known: Known,
    tag: Tag,
    /// Serializes the changes to the file's data and size, and holds them
    /// off while a direct transfer finds its blocks.
    io: RwLock<()>,
    /// Direct transfers on their way to or from the file's blocks, which
    /// no change may free meanwhile. Grows only under `io`.
    direct: AtomicUsize,
    direct_done: WaitQueue,
    /// The writes among them, and those just over whose blocks are yet to be
    /// marked written. None of these blocks is freed. One whose blocks are
    /// marked leaves under the filesystem's lock.
    landings: SpinLock<Vec<Arc<Landing>>>,
    /// Shared mappings that may store to the file.
    writable_maps: AtomicUsize,
    /// A truncate to nothing cut contents, and no writer closed the file
    /// since.
    emptied: AtomicBool,
    /// A name may be given to it though it has none, as to a new file of
    /// `O_TMPFILE`.
    linkable: AtomicBool,
    /// Whether the file has file capabilities, one of `FILE_CAPS_*`:
    /// every write asks. Changes and answers both hold the filesystem's
    /// lock.
    file_caps: AtomicU8,
    /// What is known of the access control lists, one of `ACLS_*`: every
    /// walk through a directory asks. Changes and answers both hold the
    /// filesystem's lock.
    knows_acls: AtomicU8,
    /// The lists, where `knows_acls` says that there are any.
    acls: SpinLock<Acls>,
    me: Weak<Node>,
}

/// What a directory was asked for; see [`Node::names`].
type Names = clock::Names<u32>;

impl HasPages for Node {
    fn pages(&self) -> &Pages {
        &self.pages
    }

    fn is_unsaved(&self, index: u64) -> bool {
        self.changes()
            .is_some_and(|changes| changes.unsaved.lock().contains(index))
    }

    fn may_be_unsaved(&self, index: u64) -> bool {
        self.changes().is_some_and(|changes| {
            let unsaved = changes.unsaved.try_lock();
            unsaved.is_none_or(|unsaved| unsaved.contains(index))
        })
    }

    fn leave_if_empty(&self) {
        // Held until then: who adds a name notes the file under the lock.
        let names = self.names.try_lock();
        if names.as_ref().is_some_and(|names| names.is_empty()) {
            self.pages.leave_if_empty();
        }
    }
}

impl Forgettable for Node {
    /// One whose data was lost stays until somebody has heard of it, who may
    /// still open the file.
    fn is_unused(self: &Arc<Node>) -> bool {
        Arc::strong_count(self) == 1
            && self.ino != ROOT_INO
            && !self.lost.is_untold()
            && self.raw.lock().links != 0
    }

    fn was_used(&self) -> &AtomicBool {
        &self.was_used
    }
}

impl Node {
    /// What a written file has, and one that was only read has not.
    #[inline]
    fn changes(&self) -> Option<&Changes> {
        let [changes] = &**self.changes.get()?;
        Some(changes)
    }

    /// The same for who is about to write to the file, made if it is not there.
    /// Without memory for it that fails, as late as for a page of the file, so
    /// it comes before the first step of a change that could not be taken back.
    fn to_change(&self) -> Result<&Changes, Errno> {
        if let Some(changes) = self.changes() {
            return Ok(changes);
        }
        let made = memory::patiently(|| match pause::has_memory() {
            true => asked::list(1, [Changes::new(self.shared.block_size)]),
            false => Err(Errno::ENOMEM),
        })?;
        // A list of one is a box of one.
        let made = made.try_into().map_err(|_| Errno::ENOMEM)?;
        let [changes] = &**self.changes.call_once(|| made);
        Ok(changes)
    }

    /// How many blocks the file was promised that it does not have yet.
    fn promised(&self) -> u64 {
        self.changes()
            .map_or(0, |changes| changes.delayed.lock().len() as u64)
    }

    /// Whether the file has few blocks, on the disk and in memory.
    fn is_small(&self) -> bool {
        self.raw.lock().blocks <= SMALL_FILE / 512 && self.size() <= SMALL_FILE
    }

    /// Inode `ino`, the one already in use if there is one.
    fn get(shared: &Arc<Shared>, ino: u32) -> Result<Arc<Node>, Error> {
        if let Some(node) = shared.nodes.lock().get(&ino) {
            node.was_used.store(true, Ordering::Relaxed);
            return Ok(node.clone());
        }
        let fs = shared.fs.read();
        let raw = fs.inode(ino)?;
        Ok(Node::insert(shared, &fs, raw))
    }

    /// The node of `raw`, as `fs` has it, made from it unless one is
    /// cached. Which transaction changed the inode last is not known any
    /// more, so it is taken to be the running one.
    fn insert(shared: &Arc<Shared>, fs: &Filesystem<Source>, raw: ext4::Inode) -> Arc<Node> {
        let times = match shared.nanoseconds {
            true => Times::of_known(raw.ctime),
            false => Times::of_new(),
        };
        Node::insert_with(shared, fs, raw, times)
    }

    /// [`Node::insert`] for an inode that was just made, which no program has
    /// looked at.
    fn insert_new(shared: &Arc<Shared>, fs: &Filesystem<Source>, raw: ext4::Inode) -> Arc<Node> {
        Node::insert_with(shared, fs, raw, Times::of_new())
    }

    fn insert_with(
        shared: &Arc<Shared>,
        fs: &Filesystem<Source>,
        raw: ext4::Inode,
        times: Times<ext4::Time, time::Step>,
    ) -> Arc<Node> {
        let sequence = sequence_value(fs.running_sequence());
        let _for_all = ForAll::begin();
        let mut nodes = shared.nodes.lock();
        if let Some(node) = nodes.get(&raw.ino) {
            return node.clone();
        }
        let ino = raw.ino;
        let knows_acls = match raw.may_have_xattrs() {
            true => ACLS_UNKNOWN,
            false => ACLS_NONE,
        };
        let node = Arc::new_cyclic(|me| Node {
            shared: shared.clone(),
            ino,
            directory: raw.file_type() == ext4::FileType::Directory,
            size: AtomicU64::new(raw.size),
            synchrony: AtomicU32::new(raw.flags & vfs::flags::SYNCHRONOUS),
            is_listed: AtomicBool::new(false),
            raw: SpinLock::new(raw),
            times: SpinLock::new(times),
            read_until: AtomicI64::new(0),
            pages: Pages::of_file(&shared.filled, ino.into()),
            changes: Once::new(),
            lost: WriteErrors::default(),
            waves: Waves::default(),
            leaving: AtomicUsize::new(0),
            changed: AtomicU64::new(sequence),
            data_changed: AtomicU64::new(sequence),
            usage: FileUsage::default(),
            reads: SpinLock::new(Reads::default()),
            faults: SpinLock::new(None),
            marks: Marks::default(),
            runs: AtomicBool::new(false),
            names: SpinLock::new(Names::new()),
            was_used: AtomicBool::new(false),
            known: Known::default(),
            tag: Tag::default(),
            io: RwLock::new(()),
            direct: AtomicUsize::new(0),
            direct_done: WaitQueue::new(),
            landings: SpinLock::new(Vec::new()),
            writable_maps: AtomicUsize::new(0),
            emptied: AtomicBool::new(false),
            linkable: AtomicBool::new(false),
            file_caps: AtomicU8::new(FILE_CAPS_UNKNOWN),
            knows_acls: AtomicU8::new(knows_acls),
            acls: SpinLock::new(Acls::default()),
            me: me.clone(),
        });
        nodes.insert(ino, node.clone());
        node
    }

    /// The number that `name` stands for in this directory, kept from then on.
    fn find(&self, name: &[u8]) -> Result<Option<u32>, Errno> {
        let cached = self.names.lock().get(name).copied();
        if let Some(ino) = cached {
            return Ok(ino);
        }
        // What is cached changes only with the directory.
        let fs = self.shared.fs.read();
        let ino = self.named(&fs, name)?;
        self.name(name, ino);
        Ok(ino)
    }

    /// Keeps what `name` stands for, for a caller that holds the lock of the
    /// filesystem.
    fn name(&self, name: &[u8], ino: Option<u32>) {
        let _for_all = ForAll::begin();
        let mut names = self.names.lock();
        let gone = names.insert(name, ino, MAX_NAMES);
        self.pages.note_filled();
        drop(names);
        drop(gone);
    }

    fn raw(&self) -> ext4::Inode {
        self.raw.lock().clone()
    }

    /// The attributes of the file.
    fn xattrs(&self) -> Result<Vec<ext4::Xattr>, Errno> {
        // First, as a change may free the block that the inode names.
        let fs = self.shared.fs.read();
        fs.xattrs(&self.raw()).map_err(|err| self.report(err))
    }

    /// The access control lists of the file, for a caller that holds the
    /// lock of the filesystem.
    fn acls_in(&self, fs: &Filesystem<Source>) -> Result<Acls, Errno> {
        match self.knows_acls.load(Ordering::Acquire) {
            ACLS_NONE => return Ok(Acls::default()),
            ACLS_UNKNOWN => {}
            _ => return Ok(self.acls.lock().clone()),
        }
        let mut acls = Acls::default();
        for xattr in fs.xattrs(&self.raw()).map_err(|err| self.report(err))? {
            let Some(kind) = AclKind::of_xattr(&xattr.name) else {
                continue;
            };
            let acl = Acl::from_xattr(&xattr.value)?.map(Arc::new);
            match kind {
                AclKind::Access => acls.access = acl,
                AclKind::Default => acls.default = acl,
            }
        }
        self.keep_acls(acls.clone());
        Ok(acls)
    }

    /// Keeps `acls`, which the file has, for a caller that holds the lock of
    /// the filesystem.
    fn keep_acls(&self, acls: Acls) {
        let known = match (&acls.access, &acls.default) {
            (Some(_), _) => ACLS_ACCESS,
            (None, Some(_)) => ACLS_DEFAULT,
            (None, None) => ACLS_NONE,
        };
        let old = core::mem::replace(&mut *self.acls.lock(), acls);
        self.knows_acls.store(known, Ordering::Release);
        drop(old);
    }

    /// Writes the list of `kind` in `acls` down, or removes the one that the
    /// disk has if there is none.
    fn store_acl(
        &self,
        fs: &mut Filesystem<Source>,
        kind: AclKind,
        acls: &Acls,
        now: ext4::Time,
    ) -> Result<(), Errno> {
        let name = kind.xattr();
        let stored = match acls.get(kind) {
            Some(acl) => {
                let value = acl.to_xattr(|_, id| Some(id));
                fs.set_xattr(self.ino, name, &value, ext4::XattrSet::Any, now)
            }
            None => match fs.remove_xattr(self.ino, name, now) {
                Err(Error::NotFound) => Ok(()),
                removed => removed,
            },
        };
        stored.map_err(|err| self.report(err))
    }

    /// Holds off the changes to the file. `EAGAIN` for a caller that must
    /// not wait, while somebody makes one.
    fn steady(&self) -> Result<ReadGuard<'_, ()>, Errno> {
        match sched::may_wait() {
            true => Ok(self.io.read()),
            false => self.io.try_read().ok_or(Errno::EAGAIN),
        }
    }

    /// Takes the right to change the file, as [`Node::steady`] does.
    fn changing(&self) -> Result<WriteGuard<'_, ()>, Errno> {
        match sched::may_wait() {
            true => Ok(self.io.write()),
            false => self.io.try_write().ok_or(Errno::EAGAIN),
        }
    }

    /// Takes the right to change the file and to free its blocks: once no
    /// direct transfer is on its way.
    fn alone(&self) -> WriteGuard<'_, ()> {
        let io = self.io.write();
        self.direct_done
            .wait_until(|| (self.direct.load(Ordering::Acquire) == 0).then_some(()));
        self.land();
        io
    }

    /// Marks the blocks written that direct writes have reached.
    fn land(&self) {
        let over: Vec<Arc<Landing>> = {
            let mut landings = self.landings.lock();
            let is_over = |landing: &Landing| landing.done.is_done() && !landing.grows;
            landings.retain(|landing| !is_over(landing) || !landing.runs.is_empty());
            let over = landings.iter().filter(|landing| is_over(landing));
            over.cloned().collect()
        };
        if over.is_empty() {
            return;
        }
        self.shared.data_writes.fetch_add(1, Ordering::AcqRel);
        let marked = self.shared.change(Without::Fails, |fs| {
            // Others may have done it, and freed the blocks since.
            let is_left = |landing: &&Arc<Landing>| {
                let landings = self.landings.lock();
                landing.done.succeeded() && landings.iter().any(|one| Arc::ptr_eq(one, landing))
            };
            for landing in over.iter().filter(is_left) {
                let raw = fs.ranges_written(self.ino, &unwritten(&landing.runs), 0, None)?;
                self.changed(fs, raw, true);
            }
            for landing in &over {
                self.forget_landing(landing);
            }
            Ok(())
        });
        if marked.is_err() {
            for landing in &over {
                if self.forget_landing(landing) {
                    landing.failed.store(true, Ordering::Release);
                }
            }
        }
    }

    /// Puts the write of `pages` that `batch` is about to make on the list,
    /// unless the cache holds any of them: then the write has to go through
    /// it. The caller holds `io`, has nothing left to wait for before it
    /// submits the batch, and drops it on `None`.
    fn announce_landing(
        &self,
        batch: &Batch<'_>,
        pages: Range<u64>,
        runs: Vec<ext4::Run>,
        grows: bool,
    ) -> Option<Arc<Landing>> {
        let landing = Arc::new(Landing {
            pages: pages.clone(),
            runs,
            done: batch.completion(),
            grows,
            failed: AtomicBool::new(false),
        });
        // A reader claims its page before it looks at the list, so one of
        // the two sees the other.
        self.landings.lock().push(landing.clone());
        if self.pages.holds_any(pages) {
            self.forget_landing(&landing);
            return None;
        }
        Some(landing)
    }

    /// Waits until the disk is done with the direct writes to the page
    /// `index`, which the caller has claimed in the cache, so that no more
    /// begin. `EAGAIN` for a caller that must not wait.
    fn after_landings(&self, index: u64) -> Result<(), Errno> {
        loop {
            let on_its_way = {
                let landings = self.landings.lock();
                let mut here = landings.iter().filter(|one| one.pages.contains(&index));
                here.find(|one| !one.done.is_done())
                    .map(|one| one.done.clone())
            };
            match on_its_way {
                None => return Ok(()),
                Some(_) if !sched::may_wait() => return Err(Errno::EAGAIN),
                // Whatever it came to, the disk has what there is.
                Some(done) => drop(done.wait()),
            }
        }
    }

    /// Where the file's block `index` is, if a direct write has reached it and
    /// the filesystem, which the caller has locked, still takes it for
    /// unwritten.
    fn landed(&self, index: u64) -> Option<u64> {
        let landings = self.landings.lock();
        let over = landings.iter().filter(|one| one.done.succeeded());
        let mut runs = over.flat_map(|one| &one.runs);
        runs.find(|run| (run.logical..run.logical + run.len).contains(&index))
            .map(|run| run.physical + (index - run.logical))
    }

    /// Marks the blocks written that `landing`, which is over, has reached,
    /// in the transaction that raises the size on the disk to cover `end`.
    fn record_growth(
        &self,
        landing: &Arc<Landing>,
        end: u64,
        time: ext4::Time,
    ) -> Result<(), Errno> {
        self.shared.change(Without::Waits, |fs| {
            fs.ranges_written(self.ino, &unwritten(&landing.runs), 0, None)?;
            let grows = end > self.raw.lock().size;
            let size = if grows { end } else { 0 };
            let raw = fs.written(self.ino, 0, 0, size, Some(time))?;
            let data = grows || !landing.runs.is_empty();
            self.stamped(fs, raw, data, Stamps::Both);
            // Not that of a buffered write since.
            let mut times = self.times.lock();
            if times.written.is_some_and(|written| written <= time) {
                times.written = None;
            }
            drop(times);
            self.forget_landing(landing);
            Ok(())
        })
    }

    /// Writes `buf` through the cache and back to the disk.
    fn write_through_cache(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64), Errno> {
        let written = self.write_to_pages(at, buf.len(), &mut |done, dst| {
            dst.copy_from_slice(&buf[done..done + dst.len()]);
            Ok(dst.len())
        })?;
        self.write_back()?;
        Ok(written)
    }

    /// Whether a direct write to the page `index` is on its way.
    fn is_landing(&self, index: u64) -> bool {
        let landings = self.landings.lock();
        let mut here = landings.iter().filter(|one| one.pages.contains(&index));
        here.any(|one| !one.done.is_done())
    }

    /// The direct writes on their way to a page of `pages`.
    fn landings_in(&self, pages: &PageSet) -> Vec<Arc<Completion>> {
        let landings = self.landings.lock();
        let on_their_way = landings.iter().filter(|one| !one.done.is_done());
        on_their_way
            .filter(|one| pages.runs(one.pages.clone()).next().is_some())
            .map(|one| one.done.clone())
            .collect()
    }

    fn any_landing(&self) -> bool {
        !self.landings.lock().is_empty()
    }

    /// Takes `landing` off the list, and reports whether it was there.
    fn forget_landing(&self, landing: &Arc<Landing>) -> bool {
        let mut landings = self.landings.lock();
        let at = landings.iter().position(|one| Arc::ptr_eq(one, landing));
        at.map(|at| landings.swap_remove(at)).is_some()
    }

    /// The size programs see.
    fn size(&self) -> u64 {
        let raw = self.raw.lock();
        match raw.file_type() {
            ext4::FileType::Regular => self.size.load(Ordering::Acquire),
            _ => raw.size,
        }
    }

    /// Takes `raw`, the inode as a change left it in the transaction that
    /// runs, and records that transaction as the file's latest change,
    /// and as its latest change of the data's shape with `data`.
    fn changed(&self, fs: &Filesystem<Source>, raw: ext4::Inode, data: bool) {
        let sequence = sequence_value(fs.running_sequence());
        self.changed.store(sequence, Ordering::Release);
        if data {
            self.data_changed.store(sequence, Ordering::Release);
        }
        *self.raw.lock() = raw;
        self.read_until.store(0, Ordering::Relaxed);
    }

    /// Takes `raw` as [`Node::changed`] does, from a change that set the times
    /// `what`. They become later ones if a program saw a `ctime` that is not
    /// before this one, which it may have done until the change was over.
    fn stamped(&self, fs: &mut Filesystem<Source>, raw: ext4::Inode, data: bool, what: Stamps) {
        self.changed(fs, raw, data);
        if !self.hides_change(what) {
            return;
        }
        let time = later();
        let again = ext4::Attr {
            mtime: (what == Stamps::Both).then_some(time),
            ..ext4::Attr::default()
        };
        // The change itself is made, and an inode that cannot be written now
        // stops the filesystem anyway.
        if let Ok(raw) = fs.set_attr(self.ino, again, time) {
            self.changed(fs, raw, data);
        }
    }

    /// Whether a program could miss the change that `raw` has, which set the
    /// times `what`.
    fn hides_change(&self, what: Stamps) -> bool {
        let mut times = self.times.lock();
        let raw = self.raw.lock();
        // That of a write before the change has nothing to say any more.
        if what == Stamps::Both && times.written.is_some_and(|written| written <= raw.mtime) {
            times.written = None;
        }
        let (_, ctime) = times.of((raw.mtime, raw.ctime));
        times.hides(ctime)
    }

    /// Records that the file's data changed, for the writeback to store.
    fn modified(&self) {
        let mut times = self.times.lock();
        let stored = || {
            let raw = self.raw.lock();
            (raw.mtime, raw.ctime)
        };
        let of = |(time, step)| (ext4_time_of(time), step);
        let now = || of(time::timestamp_in_step());
        let later = || of(time::later_in_step());
        if times.write(stored, time::Step::lasts, now, later) {
            self.read_until.store(0, Ordering::Relaxed);
        }
    }

    /// Whether a writeback of `what` has a time to store.
    fn has_time_for(&self, what: What) -> bool {
        what == What::DataAndTime && self.times.lock().written.is_some()
    }

    /// [`Inode::metadata`], which programs get to see if it is `to_show`.
    fn metadata_for(&self, to_show: bool) -> Metadata {
        // Blocks promised to pages count as the file's, as on Linux.
        let delayed = self.promised() * (self.shared.block_size / 512);
        let mut times = self.times.lock();
        let raw = self.raw.lock();
        let (mtime, ctime) = times.of((raw.mtime, raw.ctime));
        // Whole seconds show none of what lies between.
        if to_show && self.shared.nanoseconds {
            times.show(ctime);
        }
        drop(times);
        let mut blocks = raw.blocks + delayed;
        // Linux counts inline data as allocated storage too.
        if raw.is_inline() {
            blocks += raw.size.div_ceil(512);
        }
        let size = match raw.file_type() {
            ext4::FileType::Regular => self.size.load(Ordering::Acquire),
            _ => raw.size,
        };
        // Not the rest of a second that is gone once the inode is read again.
        let kept = |time| match self.shared.nanoseconds {
            true => timespec(time),
            false => timespec(ext4::Time { nsec: 0, ..time }),
        };
        Metadata {
            ino: u64::from(raw.ino),
            file_type: file_type(raw.file_type()),
            perm: raw.perm(),
            nlink: u32::from(raw.links),
            uid: raw.uid,
            gid: raw.gid,
            is_decided_elsewhere: false,
            may_have_acl: matches!(
                self.knows_acls.load(Ordering::Acquire),
                ACLS_UNKNOWN | ACLS_ACCESS
            ),
            rdev: Dev::new(raw.rdev.0, raw.rdev.1),
            size,
            blocks,
            atime: kept(raw.atime),
            mtime: kept(mtime),
            ctime: kept(ctime),
        }
    }

    /// The size of the largest file that the filesystem takes.
    fn max_file(&self) -> u64 {
        ext4::FILE_BLOCKS_MAX * self.shared.block_size
    }

    /// How many of `len` bytes, which are more than none, a file has room for
    /// from `offset` on.
    fn fitting(&self, offset: u64, len: usize) -> Result<usize, Errno> {
        match self.max_file().checked_sub(offset) {
            None | Some(0) => Err(Errno::EFBIG),
            Some(room) => Ok(len.min(usize::try_from(room).unwrap_or(usize::MAX))),
        }
    }

    /// The blocks of the file in page `index`.
    fn page_blocks(&self, index: u64) -> Range<u64> {
        let bs = self.shared.block_size;
        index * PAGE / bs..((index + 1) * PAGE / bs).min(self.size().div_ceil(bs))
    }

    fn file_pages(&self) -> u64 {
        self.size().div_ceil(PAGE)
    }

    fn dir(&self) -> Result<(), Errno> {
        match self.directory {
            true => Ok(()),
            false => Err(Errno::ENOTDIR),
        }
    }

    /// The node behind `inode`, which must be of the same filesystem:
    /// `EXDEV` otherwise.
    fn of<'a>(&self, inode: &'a Arc<dyn Inode>) -> Result<&'a Node, Errno> {
        let any: &dyn core::any::Any = &**inode;
        match any.downcast_ref::<Node>() {
            Some(node) if Arc::ptr_eq(&node.shared, &self.shared) => Ok(node),
            _ => Err(Errno::EXDEV),
        }
    }

    /// Marks logical blocks and the pages that hold them dirty in `changes`,
    /// which are the file's.
    fn mark_dirty(&self, changes: &Changes, range: Range<u64>) {
        let per_page = PAGE / self.shared.block_size;
        let added = {
            let mut unsaved = changes.unsaved.lock();
            if let Some(blocks) = &mut unsaved.blocks {
                blocks.dirty.insert(range.clone());
            }
            let pages = range.start / per_page..range.end.div_ceil(per_page);
            if let Some(unasked) = &mut unsaved.unasked {
                unasked.insert(pages.clone());
            }
            let added = unsaved.dirty.insert(pages);
            // Before a writeback can find them and take them off again.
            DIRTY.fetch_add(added, Ordering::Relaxed);
            added
        };
        crate::process::count_disk_write(added as u64 * PAGE, false);
        // Every file of the filesystem shares the list and its lock, and most
        // writes go to a file that is there. Looked at once the pages are dirty:
        // see `unlisted`.
        if !self.is_listed.load(Ordering::Relaxed) {
            self.listed();
        }
    }

    /// Puts the file on the filesystem's list of files to write back.
    fn listed(&self) {
        if let Some(me) = self.me.upgrade() {
            let mut listed = self.shared.dirty.lock();
            listed.entry(self.ino).or_insert(me);
            self.is_listed.store(true, Ordering::Relaxed);
        }
    }

    /// Takes the file off `listed`, that list, whatever it has to write.
    fn leave(&self, listed: &mut BTreeMap<u32, Arc<Node>>) {
        self.is_listed.store(false, Ordering::Relaxed);
        listed.remove(&self.ino);
    }

    /// Drops dirty blocks and reservations cut by a truncate or hole.
    fn forget_dirty(&self, range: Range<u64>) {
        let Some(changes) = self.changes() else {
            return;
        };
        let per_page = PAGE / self.shared.block_size;
        let gone = {
            let mut unsaved = changes.unsaved.lock();
            let mut pages = range.start / per_page..range.end.div_ceil(per_page);
            if let Some(blocks) = &mut unsaved.blocks {
                blocks.dirty.remove(range.clone());
                // A page at an edge stays dirty with another of its blocks.
                let is_dirty = |mut others: Range<u64>| others.any(|at| blocks.dirty.contains(at));
                let page_end = pages.end.saturating_mul(per_page);
                if is_dirty(pages.start * per_page..range.start) {
                    pages.start += 1;
                }
                if is_dirty(range.end..page_end) {
                    pages.end -= 1;
                }
            }
            unsaved.dirty.remove(pages)
        };
        DIRTY.fetch_sub(gone, Ordering::Relaxed);
        crate::process::count_disk_write(gone as u64 * PAGE, true);
        self.forget_delayed(range);
    }

    /// Gives back the blocks reserved for the delayed pages in `range`.
    fn forget_delayed(&self, range: Range<u64>) {
        if let Some(changes) = self.changes() {
            let gone = changes.delayed.lock().remove(range);
            self.shared.unreserve(gone as u64);
        }
    }

    /// Writes the file's dirty pages to the disk and its time to the
    /// transaction, and waits for a writeback another caller has in flight.
    /// They go at once, and not in pieces as the flusher's do: the caller waits
    /// for this file, or is a writer that is held back until it is written.
    /// Holes get blocks first, as unwritten extents in the running
    /// transaction, so a commit while the data is on its way exposes zeros
    /// at worst; once the data is written, the blocks are marked written
    /// and the size on disk grows to cover them, in whichever transaction
    /// runs then.
    fn write_back(&self) -> Result<(), Errno> {
        self.write_back_what(What::DataAndTime)
    }

    /// [`Node::write_back`] of `what`.
    fn write_back_what(&self, what: What) -> Result<(), Errno> {
        match self.start_write_back(&mut None, usize::MAX, what, Without::Waits)? {
            Some(pending) => pending.finish(),
            None => Ok(()),
        }
    }

    /// Starts writing a piece of the file back as [`Node::write_back`] does:
    /// gives the holes blocks and sends the dirty pages to the disk, without
    /// waiting for them. `None` when the file had nothing to write, and
    /// `EAGAIN` when it had for a caller that must not wait.
    ///
    /// The piece is the first `room` pages of `due`, the pages that are left
    /// to write. The first piece, for which that is `None`, makes it what is
    /// dirty. Each piece records the size and the blocks of its own pages
    /// only, once they are written, so pieces that follow each other in the
    /// file never let the size on disk pass data that is not there yet.
    fn start_write_back(
        &self,
        due: &mut Option<PageSet>,
        room: usize,
        what: What,
        without: Without,
    ) -> Result<Option<Writeback<'_>>, Errno> {
        let Some(changes) = self.changes() else {
            return Ok(None);
        };
        if !sched::may_wait() {
            let clean = changes.unsaved.lock().is_empty() && !self.has_time_for(what);
            return match clean {
                true => Ok(None),
                false => Err(Errno::EAGAIN),
            };
        }
        let one = match without {
            Without::Reclaims => changes.writeback.try_lock(),
            Without::Waits | Without::Fails => Some(changes.writeback.lock()),
        };
        let Some(one) = one else {
            super::caches::pass_over();
            return Ok(None);
        };
        let bs = self.shared.block_size;
        let indexes = {
            let mut unsaved = changes.unsaved.lock();
            unsaved.take(due, room, PAGE / bs);
            unsaved.writing.clone()
        };
        if indexes.is_empty() && !self.has_time_for(what) {
            self.unlisted();
            return Ok(None);
        }
        DIRTY.fetch_sub(indexes.len(), Ordering::Relaxed);
        WRITING.fetch_add(indexes.len(), Ordering::Relaxed);
        self.write_protect(&indexes);
        let size = self.size();
        // Runs of consecutive dirty blocks inside the file.
        let ranges: Vec<Range<u64>> = {
            let unsaved = changes.unsaved.lock();
            let blocks = unsaved.blocks.as_ref();
            let blocks = blocks.map_or(&unsaved.writing, |blocks| &blocks.writing);
            blocks.runs(0..size.div_ceil(bs)).collect()
        };
        let given = self.shared.takes_writes();
        let runs = match given.and_then(|()| self.give_blocks(&ranges, without)) {
            Ok(runs) => runs,
            Err(err) => return self.settle(changes, Err(err), Err(err)).map(|()| None),
        };
        let mut result = Ok(());
        let device = &self.shared.device;
        let mut batch = Batch::new(device).paid_by_pages();
        // A direct write that began before the cache had the page comes
        // first.
        for done in self.landings_in(&indexes) {
            let _ = done.wait();
        }
        let mut held: Vec<Arc<Page>> = Vec::with_capacity(indexes.len());
        // The page that `held` ends with.
        let mut last: Option<u64> = None;
        let mut found = Look::default();
        let mut fresh = false;
        for run in &runs {
            fresh |= run.unwritten;
            let end = ((run.logical + run.len) * bs).div_ceil(PAGE);
            for at in 0..run.len {
                sched::reschedule_if_needed();
                let offset = (run.logical + at) * bs;
                let index = offset / PAGE;
                if !indexes.contains(index) {
                    continue;
                }
                if last != Some(index) {
                    if last.map(|last| last + 1) != Some(index) {
                        found = Look::default();
                    }
                    last = None;
                    let page = match found.ready(&self.pages, index, end) {
                        Some(page) => page,
                        None => {
                            found = Look::default();
                            let Lookup::Ready(page) = self.pages.get(index) else {
                                result = Err(Errno::EIO);
                                continue;
                            };
                            page
                        }
                    };
                    held.push(page);
                    last = Some(index);
                }
                let Some(page) = held.last() else {
                    continue;
                };
                if let Err(err) = batch.page(
                    Op::Write,
                    (run.physical + at) * bs / SECTOR_SIZE,
                    page,
                    (offset % PAGE) as usize,
                    bs as usize,
                ) {
                    result = Err(err);
                }
            }
        }
        Ok(Some(Writeback {
            node: self,
            changes,
            _one: one,
            done: batch.submit(),
            result,
            pages: indexes.len(),
            held,
            runs,
            end: ranges.last().map_or(0, |last| size.min(last.end * bs)),
            fresh,
            what,
            without,
        }))
    }

    /// Ends a writeback of `changes` that came to `result`, and returns it;
    /// `recorded` is what the changes to the inode came to. What it took is
    /// clean, or dirty again when a later try may do better, with more room on
    /// the disk or in memory. Any other failure is the next `fsync`'s to tell
    /// too, and a time that the inode cannot take is given up, so nobody tries
    /// that for ever.
    fn settle(
        &self,
        changes: &Changes,
        result: Result<(), Errno>,
        recorded: Result<(), Errno>,
    ) -> Result<(), Errno> {
        let again = result.is_err_and(stays_dirty);
        {
            let mut unsaved = changes.unsaved.lock();
            let taken = core::mem::take(&mut unsaved.writing);
            WRITING.fetch_sub(taken.len(), Ordering::Relaxed);
            if again {
                let before = unsaved.dirty.len();
                unsaved.dirty.union(&taken);
                if let Some(unasked) = &mut unsaved.unasked {
                    unasked.union(&taken);
                }
                DIRTY.fetch_add(unsaved.dirty.len() - before, Ordering::Relaxed);
            }
            if let Some(blocks) = &mut unsaved.blocks {
                let taken = core::mem::take(&mut blocks.writing);
                if again {
                    blocks.dirty.union(&taken);
                }
            }
        }
        match result {
            Err(_) if !again => {
                if recorded.is_err() {
                    self.times.lock().written = None;
                }
                self.lost.record(Errno::EIO);
                self.shared.lost.record(Errno::EIO);
            }
            _ => {}
        }
        self.unlisted();
        result
    }

    /// Writes the file back and commits what `fsync`, or `fdatasync` with
    /// `datasync`, needs of it, for [`Inode::fsync_told`].
    fn sync_to_disk(&self, datasync: bool, told: &Told) -> Result<(), Errno> {
        self.shared.takes_writes()?;
        if self.raw.lock().file_type() != ext4::FileType::Regular {
            // The changes of all other files, too: the NFS server relies on it.
            return self.shared.commit(Without::Waits);
        }
        let written = self.write_back_what(match datasync {
            true => What::Data,
            false => What::DataAndTime,
        });
        self.lost.tell(told)?;
        written?;
        let changed = match datasync {
            true => &self.data_changed,
            false => &self.changed,
        };
        let sequence = sequence_of(changed.load(Ordering::Acquire));
        match self.shared.commit_through(sequence, Without::Waits)? {
            true => Ok(()),
            false => self.shared.flush_data(),
        }
    }

    /// Writes a piece of what [`Inode::start_writing`] was asked for back,
    /// and returns whether there is more.
    fn write_asked(&self) -> bool {
        let Some(changes) = self.changes() else {
            return false;
        };
        let room = self.shared.piece();
        let due = changes.unsaved.lock().asked.first_pages(room);
        // This takes them out of `asked` before anything can fail, so a file
        // that cannot be written does not come back for ever. An error is the
        // file's next `fsync`'s to tell.
        let started = self.start_write_back(&mut Some(due), room, What::Data, Without::Fails);
        if let Ok(Some(started)) = started {
            let _ = started.finish();
        }
        !changes.unsaved.lock().asked.is_empty()
    }

    /// Whether pages of the file are dirty that no writeback has taken.
    fn has_dirty(&self) -> bool {
        self.changes()
            .is_some_and(|changes| !changes.unsaved.lock().dirty.is_empty())
    }

    /// Takes the file off the list of files to write back, unless it
    /// changed meanwhile.
    fn unlisted(&self) {
        let mut listed = self.shared.dirty.lock();
        // Before the look at what is dirty, whose lock a write takes too: one
        // that comes too late for the look finds this, and puts the file on the
        // list again once this lets go of it.
        let was_listed = self.is_listed.swap(false, Ordering::Relaxed);
        if !self.has_dirty() && self.times.lock().written.is_none() {
            listed.remove(&self.ino);
        } else {
            self.is_listed.store(was_listed, Ordering::Relaxed);
        }
    }

    /// Drops every clean page no one holds or maps; returns how many.
    fn drop_clean(&self) -> usize {
        let keep = |index| self.is_unsaved(index);
        self.pages.reclaim_of(&Choice::all(), usize::MAX, &keep)
    }

    /// Unmaps up to `want` clean pages of `choice` wherever they are mapped,
    /// and returns how many.
    fn unmap_of(&self, choice: &Choice, want: usize) -> usize {
        let Some(me) = self.me.upgrade() else {
            return 0;
        };
        let unsaved = |index| self.is_unsaved(index);
        if self
            .pages
            .mapped_of(&choice.ahead(), 1, &unsaved)
            .is_empty()
        {
            return 0;
        }
        let inode: Arc<dyn Inode> = me;
        let mut locked = PageSet::new();
        process::for_each_mm(|mm| mm.with(|space| space.locked_of(&inode, &mut locked)));
        let keep = |index| locked.contains(index) || unsaved(index);
        // Holding them, no other page comes to be at their addresses.
        let pages = self.pages.mapped_of(choice, want, &keep);
        if pages.is_empty() {
            return 0;
        }
        process::for_each_mm(|mm| mm.with(|space| space.unmap_file(&inode, &pages)));
        pages.len()
    }

    /// Raises the size on the disk to the one programs see, where writeback
    /// has not: a change is about to drop the data at the end that would
    /// have, or needs the end itself.
    fn record_size(&self, fs: &mut Filesystem<Source>) -> Result<(), Error> {
        let size = self.size();
        if size > self.raw.lock().size {
            let raw = fs.written(self.ino, 0, 0, size, None)?;
            self.changed(fs, raw, true);
        }
        Ok(())
    }

    /// Maps the pages of `indexes` read-only in every shared mapping, so
    /// a store after writeback cleaned them faults and marks them dirty
    /// again.
    fn write_protect(&self, indexes: &PageSet) {
        if self.writable_maps.load(Ordering::Acquire) == 0 {
            return;
        }
        let Some(me) = self.me.upgrade() else {
            return;
        };
        let inode: Arc<dyn Inode> = me;
        process::for_each_mm(|mm| mm.with(|space| space.write_protect_file(&inode, indexes)));
    }

    /// Unmaps the pages of `range`, which have left the cache, if a program may
    /// store to them. The caller holds `io`: whoever changes the file next and
    /// then stores to it finds a page that the file has.
    fn unmap_stores(&self, range: Range<u64>) {
        if self.writable_maps.load(Ordering::Acquire) != 0 {
            self.unmap(range);
        }
    }

    /// Unmaps the pages of `range` wherever they are mapped, but for private
    /// copies.
    fn unmap(&self, range: Range<u64>) {
        if let Some(me) = self.me.upgrade() {
            let inode: Arc<dyn Inode> = me;
            process::for_each_mm(|mm| {
                mm.with(|space| space.file_punched(&inode, range.clone()));
            });
        }
    }

    /// Starts reading the pages of `range` the cache does not hold, and
    /// returns without waiting, but for direct writes on their way to the
    /// first page. Holes stay zero, and the part of a page past the end of
    /// the file too. A page whose blocks cannot be found, that there is no
    /// memory for or that a direct write is on its way to ends the range
    /// there; that is an error only for the first page. Returns what the
    /// slot of the first page holds then, which a lookup after the read could
    /// find empty, as a read that failed leaves it.
    fn load(&self, range: Range<u64>) -> Result<Lookup, Errno> {
        let range = range.start..range.end.min(self.file_pages());
        let mut slot = Lookup::Absent;
        if range.is_empty() {
            return Ok(slot);
        }
        make_room((range.end - range.start) as usize);
        let device = &self.shared.device;
        // The inode is read under the filesystem's lock: a change of both
        // comes before this read of them or after it.
        let fs = self.shared.fs.read();
        let raw = self.raw();
        let mut batch = Batch::new(device);
        let done = batch.completion();
        let block_size = u64::from(fs.block_size());
        let blocks_per_page = PAGE / block_size;
        let file_blocks = self.size().div_ceil(block_size);
        // The last mapping found: logical start, physical start, length.
        let mut run: Option<(u64, Option<u64>, u64)> = None;
        let mut row = Row::default();
        for index in range.clone() {
            // Only the first was asked for. Another that is about to go is not
            // kept for this.
            if index == range.start {
                slot = self.pages.get(index);
                if !matches!(slot, Lookup::Absent) {
                    continue;
                }
            } else if self.pages.holds(index) {
                continue;
            }
            if raw.is_inline() {
                // Inline data fits in the inode, so in page 0.
                let page = Arc::new(Page::new()?);
                let len = (raw.size as usize).min(PAGE_SIZE);
                contents::fill(&page, 0..len, |bytes| fs.read_inline(&raw, 0, bytes))
                    .map_err(|err| self.report(err))?;
                self.pages.insert(index, page);
                if index == range.start {
                    slot = self.pages.get(index);
                }
                continue;
            }
            // The disk fills the page but for holes, zeroed below.
            let page = match row.page(index, range.end) {
                Ok(page) => Arc::new(page),
                Err(err) if index == range.start => return Err(err),
                Err(_) => break,
            };
            let begun = self.pages.begin(index, &page, &done);
            let is_ours = begun.is_ok();
            if index == range.start {
                let ours = || Lookup::Loading(page.clone(), done.clone());
                slot = begun.err().unwrap_or_else(ours);
            }
            if !is_ours {
                continue;
            }
            let current = match index == range.start {
                true => self.after_landings(index),
                false if self.is_landing(index) => Err(Errno::EAGAIN),
                false => Ok(()),
            };
            if let Err(err) = current {
                self.pages.abandon(index, &done);
                batch.submit();
                return match index == range.start {
                    true => Err(err),
                    false => Ok(slot),
                };
            }
            let first = index * blocks_per_page;
            for at in 0..blocks_per_page as usize {
                let block = first + at as u64;
                let zero = || {
                    let start = at * block_size as usize;
                    contents::fill(&page, start..start + block_size as usize, |bytes| {
                        bytes.fill(0)
                    });
                };
                if block >= file_blocks {
                    zero();
                    continue;
                }
                let physical = match run {
                    Some((start, physical, len)) if (start..start + len).contains(&block) => {
                        physical.map(|physical| physical + (block - start))
                    }
                    _ => match fs.map(&raw, block) {
                        Ok(mapping) => {
                            run = Some((block, mapping.physical, mapping.len.max(1)));
                            mapping.physical
                        }
                        Err(err) => {
                            self.pages.abandon(index, &done);
                            batch.submit();
                            return match index == range.start {
                                true => Err(self.report(err)),
                                false => Ok(slot),
                            };
                        }
                    },
                };
                let Some(physical) = physical.or_else(|| self.landed(block)) else {
                    zero();
                    continue;
                };

                if let Err(err) = batch.page(
                    Op::Read,
                    physical * block_size / SECTOR_SIZE,
                    &page,
                    at * block_size as usize,
                    block_size as usize,
                ) {
                    log!(
                        Error,
                        "Epitaph ext4: inode {} maps block {physical} past the device",
                        raw.ino
                    );
                    self.pages.abandon(index, &done);
                    batch.submit();
                    return match index == range.start {
                        true => Err(err),
                        false => Ok(slot),
                    };
                }
            }
        }
        batch.submit();
        Ok(slot)
    }

    /// The page at `index`, read with the pages of `ahead` the cache does
    /// not hold if it is missing. `ENXIO` past the end of the file. A page
    /// whose read failed together with others' is read once more on its
    /// own, so a bad sector costs only the page it is in.
    fn page(&self, index: u64, ahead: Range<u64>) -> Result<Arc<Page>, Errno> {
        let mut end = ahead.end.max(index + 1);
        let mut alone = false;
        let mut held = self.pages.get(index);
        loop {
            held = match held {
                Lookup::Ready(page) => return Ok(page),
                Lookup::Loading(page, done) => match self.pages.wait(index, page, &done) {
                    Err(Errno::EIO) if !alone => {
                        (end, alone) = (index + 1, true);
                        self.pages.get(index)
                    }
                    result => return result,
                },
                Lookup::Absent if index >= self.file_pages() => return Err(Errno::ENXIO),
                Lookup::Absent => memory::patiently(|| self.load(index..end))?,
            }
        }
    }

    /// What a read of `len` bytes at `offset` finds before the end of the
    /// file, once what it reads ahead is on its way: the bytes, the pages
    /// that a miss reads, and the end of its own pages.
    #[inline]
    fn start_read(&self, offset: u64, len: usize) -> Result<(usize, Range<u64>, u64), Errno> {
        self.data()?;
        let size = self.size();
        if offset >= size || len == 0 {
            return Ok((0, 0..0, 0));
        }
        let len = len.min((size - offset) as usize);
        let (first, last) = (offset / PAGE, (offset + len as u64 - 1) / PAGE);
        let most = self.shared.device.disk.read_ahead();
        let (wanted, ahead) = self.reads.lock().plan(first, last, most);
        if let Some(ahead) = ahead {
            // A page read ahead that fails fails its own reader later.
            let _ = self.load(ahead);
        }
        Ok((len, wanted, last + 1))
    }

    /// Reads up to `len` bytes at `offset`, handing `sink` each page's
    /// piece straight from the page, with no lock held.
    fn read_pieces(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        let (len, wanted, end) = self.start_read(offset, len)?;
        let mut found = Look::default();
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let (index, within) = (at / PAGE, (at % PAGE) as usize);
            let chunk = (PAGE_SIZE - within).min(len - done);
            let page = match found.ready(&self.pages, index, end) {
                Some(page) => Ok(page),
                None => {
                    found = Look::default();
                    self.page(index, wanted.clone())
                }
            };
            let piece = page.and_then(|page| sink(contents::bytes(&page, within..within + chunk)));
            match piece {
                Ok(taken) => {
                    done += taken;
                    if taken < chunk {
                        break;
                    }
                }
                Err(Errno::ENXIO) if done > 0 => break,
                Err(err) if done == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    /// Reads as [`Node::read_pieces`] does, handing `sink` the pieces of
    /// several pages at a time.
    fn read_page_runs(
        &self,
        offset: u64,
        len: usize,
        sink: &mut RunSink<'_>,
    ) -> Result<usize, Errno> {
        let (len, wanted, end) = self.start_read(offset, len)?;
        let mut found = Look::default();
        let page = |index| match found.ready(&self.pages, index, end) {
            Some(page) => Ok(page),
            None => {
                found = Look::default();
                self.page(index, wanted.clone())
            }
        };
        pages::hand_out(offset, len, page, sink)
    }

    /// [`Node::data`] of a file that may change.
    fn changeable(&self) -> Result<(), Errno> {
        if self.raw.lock().flags & vfs::flags::IMMUTABLE != 0 {
            return Err(Errno::EPERM);
        }
        self.data()?;
        self.shared.writable()
    }

    fn data(&self) -> Result<(), Errno> {
        match self.raw.lock().file_type() {
            ext4::FileType::Regular => Ok(()),
            ext4::FileType::Directory => Err(Errno::EISDIR),
            _ => Err(Errno::EINVAL),
        }
    }

    /// The permissions and the group of a new `node` in this directory. With
    /// `grpid` the group is the directory's, set-group-ID or not, so a new
    /// directory need not pass that bit on.
    fn group_for(&self, node: &NewNode<'_>) -> (u16, u32) {
        if !self.shared.grpid.load(Ordering::Relaxed) {
            return (node.perm as u16, node.gid);
        }
        let inherited = match node.kind {
            vfs::NodeKind::Directory => S_ISGID,
            _ => 0,
        };
        ((node.perm & !inherited) as u16, self.raw.lock().gid)
    }

    /// Moves inline data out of the inode into a block of its own, so the
    /// file can grow past what the inode holds. The block goes to the disk
    /// from page 0, which has the data, while the filesystem is locked: no
    /// commit names it before.
    fn uninline(&self, without: Without) -> Result<(), Errno> {
        if !self.raw.lock().is_inline() {
            return Ok(());
        }
        self.shared.room_for_names(without)?;
        let page = match self.page(0, 0..1) {
            Err(Errno::ENXIO) => None,
            page => Some(page?),
        };
        let bs = self.shared.block_size;
        let write = |physical, _: &[u8]| {
            // Only a file with data has it written.
            let page = page.as_ref().ok_or(Error::Io)?;
            let mut batch = Batch::new(&self.shared.device).paid_by_pages();
            let sector = physical * bs / SECTOR_SIZE;
            let sent = batch.page(Op::Write, sector, page, 0, bs as usize);
            sent.and_then(|()| batch.submit().wait())
                .map_err(source_error)
        };
        let mut fs = self.shared.write_as_caller();
        fs.uninline(self.ino, now(), write)
            .map_err(|err| self.report(err))?;
        let raw = fs
            .unlinked_inode(self.ino)
            .map_err(|err| self.report(err))?;
        self.changed(&fs, raw, true);
        Ok(())
    }

    /// Where the blocks of `ranges` are if all of them hold data, so new data
    /// can take its place and the filesystem stays as it is. Nobody who changes
    /// it is waited for. That needs the whole map in the inode; `None` for a
    /// larger one. The caller keeps others from freeing the blocks, by
    /// `writeback` or `io`.
    fn written_blocks(&self, ranges: &[Range<u64>]) -> Option<Vec<ext4::Run>> {
        let shared = &self.shared;
        let is_promised = |changes: &Changes| {
            let delayed = changes.delayed.lock();
            let mut each = ranges.iter();
            each.any(|range| delayed.runs(range.clone()).next().is_some())
        };
        if !shared.fs.takes_changes() || self.changes().is_some_and(is_promised) {
            return None;
        }
        self.raw().written_runs(ranges, &shared.fs.data_blocks())
    }

    /// Where the blocks of `ranges` are, their holes given new ones, which
    /// read as zeros until they are marked written. Their delayed pages need
    /// none any more. The caller keeps others from freeing the blocks, as for
    /// [`Node::written_blocks`].
    fn give_blocks(
        &self,
        ranges: &[Range<u64>],
        without: Without,
    ) -> Result<Vec<ext4::Run>, Errno> {
        if let Some(runs) = self.written_blocks(ranges) {
            return Ok(runs);
        }
        loop {
            let (runs, goes_on) = self.shared.change_with_room(without, |fs| {
                let runs = fs.allocate_ranges(self.ino, ranges, 0);
                // The blocks it got before it failed are the file's too.
                if let Ok(raw) = fs.unlinked_inode(self.ino) {
                    *self.raw.lock() = raw;
                }
                let runs = runs?;
                let goes_on = fs.is_unfinished(self.ino);
                // Who counts what is free waits for this lock: a block is
                // either promised or taken, never both.
                if goes_on {
                    for run in &runs {
                        self.forget_delayed(run.logical..run.logical + run.len);
                    }
                } else {
                    for range in ranges {
                        self.forget_delayed(range.clone());
                    }
                }
                Ok((runs, goes_on))
            })?;
            if !goes_on {
                return Ok(runs);
            }
        }
    }

    /// Reserves a block for each hole of `range` that has none reserved yet,
    /// or fails with `ENOSPC`; writeback gives them blocks. Returns the holes
    /// it reserved for. The caller holds `io`.
    fn delay(&self, range: Range<u64>, without: Without) -> Result<PageSet, Errno> {
        // Whoever changes names would hold up a write over a file that has its
        // blocks. The caller holds `io`, without which none of them is freed.
        if self.has_blocks(range.clone()) {
            return Ok(PageSet::new());
        }
        let changes = self.to_change()?;
        self.shared.with_room(without, |fs, claimed| {
            let mut holes = PageSet::new();
            for hole in self.holes(fs, range.clone())? {
                holes.insert(hole);
            }
            if holes.is_empty() {
                return Ok(Tried::Done(holes));
            }
            let mut delayed = changes.delayed.lock();
            for run in delayed.runs(range.clone()) {
                holes.remove(run);
            }
            let reserved = self.shared.reserve(fs, holes.len() as u64, claimed)?;
            Ok(match reserved {
                Tried::Done(()) => {
                    delayed.union(&holes);
                    Tried::Done(holes)
                }
                Tried::Lacks(blocks) => Tried::Lacks(blocks),
            })
        })
    }

    /// Reserves the blocks an `fallocate` of `range` takes beside those its
    /// delayed pages have; the caller gives them back once it has run.
    fn reserve_holes(&self, range: Range<u64>) -> Result<u64, Errno> {
        self.shared.with_room(Without::Waits, |fs, claimed| {
            let blocks = self.unpromised(fs, &range)?;
            Ok(match self.shared.reserve(fs, blocks, claimed)? {
                Tried::Done(()) => Tried::Done(blocks),
                Tried::Lacks(blocks) => Tried::Lacks(blocks),
            })
        })
    }

    /// How many blocks the holes in `range` lack beside those that its delayed
    /// pages were promised.
    fn unpromised(&self, fs: &Filesystem<Source>, range: &Range<u64>) -> Result<u64, Errno> {
        let holes = self.holes(fs, range.clone())?;
        let all: u64 = holes.iter().map(|hole| hole.end - hole.start).sum();
        let delayed: u64 = self.changes().map_or(0, |changes| {
            let delayed = changes.delayed.lock();
            let runs = delayed.runs(range.clone());
            runs.map(|run| run.end - run.start).sum()
        });
        Ok(all.saturating_sub(delayed))
    }

    /// Gives back what was promised to the delayed pages of `range` whose
    /// blocks are there by now, and returns [`Node::unpromised`] of the rest.
    fn forget_filled(&self, fs: &Filesystem<Source>, range: &Range<u64>) -> Result<u64, Errno> {
        let mut from = range.start;
        for hole in self.holes(fs, range.clone())? {
            self.forget_delayed(from..hole.start);
            from = hole.end;
        }
        self.forget_delayed(from..range.end);
        self.unpromised(fs, range)
    }

    /// Whether the extents in the inode map each block of `range`. A file that
    /// has more extents than fit there may have them all the same.
    fn has_blocks(&self, range: Range<u64>) -> bool {
        let raw = self.raw.lock();
        let Some(extents) = raw.extents(&self.shared.fs.data_blocks()) else {
            return false;
        };
        let mut at = range.start;
        for run in extents.filter(|run| run.logical + run.len > range.start) {
            if run.logical <= at {
                at = run.logical + run.len;
            }
        }
        at >= range.end
    }

    /// The first block of `range` that has no data on the disk, or its end:
    /// a hole, or a block that was not written yet.
    fn written_until(&self, range: Range<u64>) -> Result<u64, Errno> {
        let raw = self.raw();
        let mut at = range.start;
        // Whoever changes names is only waited for if the map is not in the
        // inode.
        if let Some(extents) = raw.extents(&self.shared.fs.data_blocks()) {
            for run in extents.filter(|run| !run.unwritten) {
                if (run.logical..run.logical + run.len).contains(&at) {
                    at = run.logical + run.len;
                }
            }
            return Ok(at.min(range.end));
        }
        let fs = self.shared.fs.read();
        while at < range.end {
            let mapping = fs.map(&raw, at).map_err(|err| self.report(err))?;
            if mapping.physical.is_none() {
                break;
            }
            at += mapping.len.max(1);
        }
        Ok(at.min(range.end))
    }

    /// [`Inode::ready_ahead`]. A page whose blocks have data already takes no
    /// room for new ones, neither when it is written back nor in the
    /// journal.
    fn ready_stores(&self, pages: Range<u64>) -> Result<(), Errno> {
        let _changing = self.shared.start_change()?;
        self.changeable()?;
        if !may_be_dirty((pages.end - pages.start) as usize) {
            return Ok(());
        }
        let _io = self.io.write();
        self.usage.check_swap()?;
        if self.raw.lock().is_inline() {
            return Ok(());
        }
        let whole = self.size().min(self.max_file()) / PAGE;
        let held = self.pages.ready_run(pages.start..pages.end.min(whole));
        let mut end = pages.start + held.len() as u64;
        let changes = self.to_change()?;
        if let Some(run) = changes.unsaved.lock().writing.runs(pages.start..end).next() {
            end = run.start;
        }
        let per_page = PAGE / self.shared.block_size;
        let first = pages.start * per_page;
        end = self.written_until(first..end * per_page)? / per_page;
        if pages.start < end {
            self.mark_dirty(changes, first..end * per_page);
        }
        Ok(())
    }

    /// The runs of `range` that no block is mapped to.
    fn holes(&self, fs: &Filesystem<Source>, range: Range<u64>) -> Result<Vec<Range<u64>>, Errno> {
        let raw = self.raw();
        let mut holes = Vec::new();
        let mut index = range.start;
        while index < range.end {
            let (mapping, _) = fs.allocation(&raw, index).map_err(|err| self.report(err))?;
            let len = mapping.len.clamp(1, range.end - index);
            if mapping.physical.is_none() {
                holes.push(index..index + len);
            }
            index += len;
        }
        Ok(holes)
    }

    /// The filesystem lock keeps a cached answer current for the caller.
    /// The writer still checks both entries in the directory at rename.
    fn named(&self, fs: &Filesystem<Source>, name: &[u8]) -> Result<Option<u32>, Errno> {
        if let Some(ino) = self.names.lock().get(name).copied() {
            return Ok(ino);
        }
        Ok(fs
            .lookup(&self.raw(), name)
            .map_err(|err| self.report(err))?
            .map(|entry| entry.ino))
    }

    /// Writes back the file `old_name` of this directory before a rename
    /// puts it in the place of `new_name` of `target`, so a crash after the
    /// rename finds the old contents or the new, not an empty file. Programs
    /// replace files that way without an `fsync`, and Linux starts the
    /// writeback then too.
    fn write_back_source(
        &self,
        old_name: &[u8],
        target: &Node,
        new_name: &[u8],
    ) -> Result<(), Errno> {
        let source = {
            let fs = self.shared.fs.read();
            match (self.named(&fs, old_name)?, target.named(&fs, new_name)?) {
                (Some(source), Some(_)) => source,
                _ => return Ok(()),
            }
        };
        let node = self.shared.nodes.lock().get(&source).cloned();
        if let Some(node) = node {
            // An error is the file's next `fsync`'s to tell.
            let _ = node.write_back();
        }
        Ok(())
    }

    /// Hands `visit` each run of the file's `len` bytes from `offset` on:
    /// where it starts in them, the sector of the disk it is at, or `None`
    /// for a hole or unwritten blocks, and its length. Stops, and returns
    /// `false`, once `visit` does.
    fn each_run(
        &self,
        offset: u64,
        len: usize,
        mut visit: impl FnMut(usize, Option<u64>, usize) -> Result<bool, Errno>,
    ) -> Result<bool, Errno> {
        let bs = self.shared.block_size;
        let fs = self.shared.fs.read();
        let raw = self.raw();
        let (mut at, end) = (offset, offset + len as u64);
        while at < end {
            let index = at / bs;
            let run = fs.map(&raw, index).map_err(|err| self.report(err))?;
            let (block, len) = match run.physical {
                // Block by block, as a direct write may have reached some.
                None if self.any_landing() => (self.landed(index), 1),
                block => (block, run.len),
            };
            let piece = (index + len).saturating_mul(bs).min(end) - at;
            let sector = block.map(|block| (block * bs + at % bs) / SECTOR_SIZE);
            if !visit((at - offset) as usize, sector, piece as usize)? {
                return Ok(false);
            }
            at += piece;
        }
        Ok(true)
    }

    /// Sends `batch`, which moves `len` bytes of the file through `bounce`,
    /// to the disk. The caller holds `io`.
    fn send_direct(&self, batch: Batch<'_>, bounce: Bounce, op: Op, len: usize) -> Box<Direct> {
        let node = self.me.upgrade().expect("a node in use has an owner");
        self.direct.fetch_add(1, Ordering::AcqRel);
        if op == Op::Write {
            crate::process::count_disk_write(len as u64, false);
        }
        let (done, bounce) = batch.submit_buffer(bounce);
        if !done.watch(node.clone()) {
            node.direct_over();
        }
        Box::new(Direct {
            node,
            bounce,
            op,
            len,
            done,
            landing: None,
        })
    }

    /// Sends the whole pages in `bounce` to the file's blocks at `offset`,
    /// giving it those it lacks, unless the cache holds any of them. The
    /// caller holds `io` and may wait.
    fn send_to_holes(
        &self,
        mut bounce: Bounce,
        offset: u64,
    ) -> Result<Option<Box<dyn DirectIo>>, Errno> {
        let len = bounce.capacity();
        let pages = offset / PAGE..(offset + len as u64) / PAGE;
        let bs = self.shared.block_size;
        let blocks = offset / bs..(offset + len as u64) / bs;
        // The reservation makes sure the blocks do not come out of what
        // delayed pages were promised.
        let reserved = self.delay(blocks.clone(), Without::Waits)?;
        let runs = self.give_blocks(core::slice::from_ref(&blocks), Without::Waits);
        self.forget_reserved(&reserved, blocks.start);
        let mut runs = runs?;
        let mut batch = Batch::new(&self.shared.device);
        bounce.push_runs(&mut batch, &runs, blocks.start, bs)?;
        runs.retain(|run| run.unwritten);
        Ok(self.send_write(batch, bounce, pages, runs, len))
    }

    /// Sends a write of `len` bytes to `pages` as [`Node::send_direct`] does,
    /// of which the blocks of `runs` are to be marked written, unless the
    /// cache holds any of the pages.
    fn send_write(
        &self,
        batch: Batch<'_>,
        bounce: Bounce,
        pages: Range<u64>,
        runs: Vec<ext4::Run>,
        len: usize,
    ) -> Option<Box<dyn DirectIo>> {
        // Without memory the way through the cache says so.
        self.to_change().ok()?;
        let landing = self.announce_landing(&batch, pages, runs, false)?;
        // Not once it is over, as the filesystem may be frozen by then.
        self.modified();
        self.listed();
        let mut direct = self.send_direct(batch, bounce, Op::Write, len);
        direct.landing = Some(landing);
        Some(direct)
    }

    /// Writes `len` bytes that `fill` makes to the file's pages.
    fn write_to_pages(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<(usize, u64)> {
        self.changeable()?;
        if !sched::may_wait() && (self.raw.lock().is_inline() || self.shared.throttles()) {
            return Err(Errno::EAGAIN);
        }
        self.shared.throttle(self, len.div_ceil(PAGE_SIZE));
        let _io = self.changing()?;
        self.usage.check_swap()?;
        let offset = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => self.size(),
        };
        if len == 0 {
            return Ok((0, offset));
        }
        let len = self.fitting(offset, len)?;
        let end = offset + len as u64;
        let changes = self.to_change()?;
        self.uninline(Without::Waits)?;
        let old_size = self.size();
        let _held = self.hold_stores(changes, old_size..end);
        if offset > old_size {
            self.zero_in_page(old_size, offset.min(old_size.next_multiple_of(PAGE)))?;
        }
        let (first, last) = (offset / PAGE, (end - 1) / PAGE);
        let bs = self.shared.block_size;
        let reserved = self.delay(offset / bs..end.div_ceil(bs), Without::Waits)?;
        // The pages are held until they are dirty, so reclaim cannot drop
        // them in between, and filled before the size covers them, so a
        // reader never sees a page this write has not reached.
        let mut pages = PageList::with_capacity((last + 1 - first) as usize);
        let mut found = Look::default();
        let mut written = 0;
        let mut row = Row::default();
        let result = (|| {
            for index in first..=last {
                let start = index * PAGE;
                let from = offset.max(start);
                let to = end.min(start + PAGE);
                let (at, want) = ((from - offset) as usize, (to - from) as usize);
                let ready = found.ready(&self.pages, index, last + 1);
                if want == PAGE_SIZE && found.is_empty(index) {
                    // A page the write covers whole is filled before it
                    // enters the cache, with no zeroes first.
                    let fresh = memory::patiently(|| row.page(index, last + 1))?;
                    let fresh = Arc::new(fresh);
                    let whole = 0..PAGE_SIZE;
                    if contents::fill(&fresh, whole.clone(), |bytes| fill(at, bytes))? < PAGE_SIZE {
                        return Ok(());
                    }
                    let page = if self.pages.insert(index, fresh.clone()) {
                        fresh
                    } else {
                        let cached = self.pages.get_or_zero(index)?;
                        contents::fill(&cached, whole.clone(), |bytes| {
                            bytes.copy_from_slice(contents::bytes(&fresh, whole))
                        });
                        cached
                    };
                    pages.push(page);
                    written = at + want;
                    continue;
                }
                let page = if let Some(page) = ready {
                    page
                } else if want == PAGE_SIZE || start >= old_size {
                    memory::patiently(|| self.pages.get_or_zero(index))?
                } else {
                    self.page(index, index..last + 1)?
                };
                let start = (from - start) as usize;
                let filled =
                    contents::fill(&page, start..start + want, |bytes| fill(at, bytes))?.min(want);
                pages.push(page);
                written = at + filled;
                if filled < want {
                    return Ok(());
                }
            }
            Ok(())
        })();
        let end = offset + written as u64;
        // Pages past what the write reached keep no reservation it made.
        let reached = if written == 0 {
            offset / bs
        } else {
            end.div_ceil(bs)
        };
        self.forget_reserved(&reserved, reached);
        if written == 0 {
            result?;
            return Err(Errno::EFAULT);
        }
        // The size first: a writeback leaves out dirty pages past it.
        self.size.fetch_max(end, Ordering::AcqRel);
        self.modified();
        self.mark_dirty(changes, offset / bs..reached);
        Ok((written, end))
    }

    /// Starts a direct write to blocks that the file has, or to whole pages
    /// of holes. `None` for one that has to go another way.
    fn write_to_blocks(
        &self,
        offset: u64,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]) -> vfs::Result<()>,
    ) -> vfs::Result<Option<Box<dyn DirectIo>>> {
        self.changeable()?;
        let Some(end) = offset.checked_add(len as u64) else {
            return Err(Errno::EFBIG);
        };
        if len == 0 || end > self.size() {
            return Ok(None);
        }
        // Before the lock, as it may fault on a mapping of this very file.
        let mut bounce = Bounce::new(len)?;
        fill(bounce.bytes_mut())?;
        let _io = self.steady()?;
        self.usage.check_swap()?;
        let raw = self.raw();
        let replaces = !raw.is_inline() && end <= raw.size.min(self.size());
        let pages = offset / PAGE..end.div_ceil(PAGE);
        if !replaces || self.pages.holds_any(pages.clone()) {
            return Ok(None);
        }
        let mut batch = Batch::new(&self.shared.device);
        let written_before = self.each_run(offset, len, |pos, sector, len| {
            let Some(sector) = sector else {
                return Ok(false);
            };
            bounce.push(&mut batch, Op::Write, sector, pos, len)?;
            Ok(true)
        })?;
        if written_before {
            return Ok(self.send_write(batch, bounce, pages, Vec::new(), len));
        }
        drop(batch);
        let is_whole = offset.is_multiple_of(PAGE) && end.is_multiple_of(PAGE);
        match is_whole && sched::may_wait() {
            true => self.send_to_holes(bounce, offset),
            false => Ok(None),
        }
    }

    /// Whether direct transfers are on their way, or writes among them that
    /// ended have blocks to be marked written.
    fn has_direct(&self) -> bool {
        self.direct.load(Ordering::Acquire) != 0 || !self.landings.lock().is_empty()
    }

    /// Counts one direct transfer as over.
    fn direct_over(&self) {
        if self.direct.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.direct_done.wake_all();
        }
    }

    /// Gives back the reservations of the pages of `reserved` from `first`
    /// on, delayed pages that no write dirtied.
    fn forget_reserved(&self, reserved: &PageSet, first: u64) {
        for run in reserved.runs(first..u64::MAX) {
            self.forget_delayed(run);
        }
    }

    /// Zeroes file bytes `start..end`, which lie in one page, in the page
    /// cache, reading the page first if the disk has it. A page the
    /// change dirties is written back like any other.
    fn zero_in_page(&self, start: u64, end: u64) -> Result<(), Errno> {
        let index = start / PAGE;
        if start >= end || index >= self.file_pages() {
            return Ok(());
        }
        let changes = self.to_change()?;
        let page = self.page(index, index..index + 1)?;
        let within = (start % PAGE) as usize;
        let len = (end - start) as usize;
        contents::fill(&page, within..within + len, |bytes| bytes.fill(0));
        let bs = self.shared.block_size;
        for block in start / bs..end.min(self.size()).div_ceil(bs) {
            let mapped = {
                let fs = self.shared.fs.read();
                self.holes(&fs, block..block + 1)?.is_empty()
            };
            if mapped || changes.delayed.lock().contains(block) {
                self.mark_dirty(changes, block..block + 1);
            }
        }
        Ok(())
    }

    /// Whether all of page `index` is dirty, and may take more stores.
    fn takes_stores(&self, unsaved: &Unsaved, index: u64) -> bool {
        let is_whole = |blocks: &UnsavedBlocks| {
            !blocks.held && self.page_blocks(index).all(|at| blocks.dirty.contains(at))
        };
        unsaved.dirty.contains(index) && unsaved.blocks.as_deref().is_none_or(is_whole)
    }

    /// Holds off stores through mappings to the pages that the file bytes
    /// `start..end` begin and end in, whose blocks are about to come or go
    /// while the pages stay. A store marks the blocks dirty that its page has
    /// at the time, so the next one has to ask again. The caller holds `io`,
    /// which that one waits for.
    fn hold_stores<'a>(&'a self, changes: &'a Changes, bytes: Range<u64>) -> Option<Held<'a>> {
        if self.shared.block_size == PAGE || bytes.is_empty() {
            return None;
        }
        let mut edges = PageSet::new();
        for at in [bytes.start, bytes.end] {
            if !at.is_multiple_of(PAGE) {
                edges.insert(at / PAGE..at / PAGE + 1);
            }
        }
        // Before the mappings: a fault asks under the lock of its own.
        changes.unsaved.lock().blocks.as_mut()?.held = true;
        self.write_protect(&edges);
        Some(Held(changes))
    }

    /// The pages that file bytes `range` begin and end inside of.
    fn edge_pages(&self, range: &Range<u64>) -> Result<Vec<Arc<Page>>, Errno> {
        [range.start, range.end]
            .into_iter()
            .filter(|at| !range.is_empty() && !at.is_multiple_of(PAGE))
            .map(|at| at / PAGE)
            .filter(|&index| index < self.file_pages())
            .map(|index| self.page(index, index..index + 1))
            .collect()
    }

    /// Zeroes file bytes `start..end` in the cache: whole pages leave it,
    /// with their dirty marks, and the partial pages at the edges are
    /// zeroed where they overlap.
    fn zero_range(&self, start: u64, end: u64) -> Result<(), Errno> {
        if start >= end {
            return Ok(());
        }
        let first_whole = start.div_ceil(PAGE);
        let end_whole = end / PAGE;
        if first_whole < end_whole {
            self.pages.remove(first_whole..end_whole);
            let per_page = PAGE / self.shared.block_size;
            self.forget_dirty(first_whole * per_page..end_whole * per_page);
        }
        let head_end = end.min(start.next_multiple_of(PAGE));
        if !start.is_multiple_of(PAGE) || head_end < PAGE * first_whole {
            self.zero_in_page(start, head_end)?;
        }
        if !end.is_multiple_of(PAGE) && end / PAGE >= first_whole {
            self.zero_in_page((end / PAGE * PAGE).max(start), end)?;
        }
        Ok(())
    }

    /// Changes the size: the pages past a smaller one leave the cache and
    /// their blocks are freed, and the bytes of the last page past the
    /// size are zeroed, so they read as zeros if the file grows again.
    /// The zeros reach the disk before a larger size enters the running
    /// transaction, so they do after a crash too. The caller holds `io`.
    fn truncate(&self, size: u64, now: ext4::Time) -> Result<(), Errno> {
        if size > self.max_file() {
            return Err(Errno::EFBIG);
        }
        let old = self.size();
        let inline = self.raw.lock().is_inline();
        if inline {
            let truncated = {
                let mut fs = self.shared.fs.write();
                fs.truncate(self.ino, size, now)
                    .map(|raw| self.stamped(&mut fs, raw, true, Stamps::Both))
            };
            match truncated {
                Ok(()) => {
                    self.size.store(size, Ordering::Release);
                    self.pages.remove(0..1);
                    return Ok(());
                }
                Err(Error::FileTooBig) => self.uninline(Without::Waits)?,
                Err(err) => return Err(self.report(err)),
            }
        }
        // To cut a file to nothing changes no page. One that was only read stays
        // so meanwhile: whoever writes to it waits for `io`.
        let changes = match size {
            0 => self.changes(),
            _ => Some(self.to_change()?),
        };
        let _held = changes.and_then(|changes| self.hold_stores(changes, old..size));
        if size > old {
            self.zero_in_page(old, old.next_multiple_of(PAGE))?;
            self.write_back()?;
        }
        // A writeback in flight may be writing the blocks this frees.
        let _writeback = changes.map(|changes| changes.writeback.lock());
        pause::come_to(pause::Point::Cut);
        let cut = size.div_ceil(PAGE)..u64::MAX;
        if size < old {
            self.zero_in_page(size, size.next_multiple_of(PAGE))?;
            self.size.store(size, Ordering::Release);
            self.pages.remove(cut.clone());
            self.unmap_stores(cut.clone());
            self.forget_dirty(size.div_ceil(self.shared.block_size)..u64::MAX);
        }
        // More blocks than fit into one transaction go in several. The new size
        // is in the first.
        while self.cut_blocks(old, size, now)? {
            // A reader that saw the old size may be reading blocks that the
            // commit gives to others.
            self.pages.remove(cut.clone());
            self.shared.next_step();
        }
        if size < old {
            // The same reader may have read more since.
            self.pages.remove(cut);
        }
        self.size.store(size, Ordering::Release);
        self.times.lock().written = None;
        Ok(())
    }

    /// Gives the file the `size` on the disk, where it had `old`, and frees
    /// blocks past it. Returns whether some are left for the next transaction.
    fn cut_blocks(&self, old: u64, size: u64, now: ext4::Time) -> Result<bool, Errno> {
        let mut fs = self.shared.fs.write();
        match fs.truncate_from(self.ino, old, size, now) {
            Ok(raw) => {
                // A same-length notification usually changes only times.
                // Still truncate to drop KEEP_SIZE extents past EOF, and
                // compare the on-disk size too: cached writes may have
                // grown the file without recording the new size yet.
                let data = {
                    let before = self.raw.lock();
                    size != old || raw.size != before.size || raw.blocks != before.blocks
                };
                self.stamped(&mut fs, raw, data, Stamps::Both);
                Ok(fs.is_unfinished(self.ino))
            }
            Err(err) => {
                // Some blocks may be gone.
                self.shared.refresh(&mut fs, self.ino);
                Err(self.report(err))
            }
        }
    }
}

/// Lets stores through mappings go on; see [`Node::hold_stores`].
struct Held<'a>(&'a Changes);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        if let Some(blocks) = &mut self.0.unsaved.lock().blocks {
            blocks.held = false;
        }
    }
}

fn timespec(time: ext4::Time) -> Timespec {
    Timespec {
        tv_sec: time.sec,
        tv_nsec: i64::from(time.nsec),
    }
}

fn file_type(kind: ext4::FileType) -> FileType {
    match kind {
        ext4::FileType::Regular => FileType::Regular,
        ext4::FileType::Directory => FileType::Directory,
        ext4::FileType::Symlink => FileType::Symlink,
        ext4::FileType::CharDevice => FileType::CharDevice,
        ext4::FileType::BlockDevice => FileType::BlockDevice,
        ext4::FileType::Fifo => FileType::Fifo,
        ext4::FileType::Socket => FileType::Socket,
    }
}

/// The times that a change of an inode sets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stamps {
    /// `ctime` alone.
    Changed,
    /// `mtime` too.
    Both,
}

/// What `fallocate` does with its range.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    /// Gives it blocks where it has none.
    Fill,
    Zero,
    /// Zeroes it and takes its blocks.
    Punch,
}

impl Inode for Node {
    fn open(&self, _cred: &Cred) -> vfs::Result<Option<Arc<dyn FileOps>>> {
        self.shared.is_up()?;
        Ok(None)
    }

    fn block_size(&self) -> u32 {
        self.shared.block_size as u32
    }

    fn usage(&self) -> Option<&FileUsage> {
        Some(&self.usage)
    }

    fn leaving(&self) -> Option<&AtomicUsize> {
        Some(&self.leaving)
    }

    fn tag(&self) -> Option<&Tag> {
        Some(&self.tag)
    }

    fn filesystem(&self) -> Option<Dev> {
        Some(self.shared.device.dev)
    }

    fn known(&self) -> Option<&Known> {
        self.directory.then_some(&self.known)
    }

    fn file_flags(&self) -> Option<u32> {
        let raw = self.raw.lock();
        matches!(
            raw.file_type(),
            ext4::FileType::Regular | ext4::FileType::Directory
        )
        .then_some(raw.flags & ext4::VISIBLE_FLAGS)
    }

    fn set_file_flags(&self, flags: u32) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.shared.writable()?;
        let _io = self.alone();
        let mut fs = self.shared.fs.write();
        let (old, takes_dax) = {
            let raw = self.raw.lock();
            (raw.flags, raw.takes_dax())
        };
        let only_of_directories = match self.directory {
            true => 0,
            false => vfs::flags::DIRSYNC,
        };
        let refused = !ext4::CHANGEABLE_FLAGS | only_of_directories;
        if flags & refused & !old != 0 || flags & vfs::flags::DAX != 0 && !takes_dax {
            return Err(Errno::EOPNOTSUPP);
        }
        let changes = (old ^ flags) & ext4::CHANGEABLE_FLAGS != 0;
        if changes && old & flags & vfs::flags::IMMUTABLE != 0 {
            return Err(Errno::EPERM);
        }
        let raw = fs
            .set_flags(self.ino, flags, now())
            .map_err(|err| self.report(err))?;
        let synchrony = raw.flags & vfs::flags::SYNCHRONOUS;
        self.stamped(&mut fs, raw, false, Stamps::Changed);
        self.synchrony.store(synchrony, Ordering::Relaxed);
        drop(fs);
        self.shared.after_change();
        Ok(())
    }

    fn awaits_access(&self, times: AccessTimes) -> bool {
        match self.read_until.load(Ordering::Relaxed) {
            i64::MAX => false,
            until => times == AccessTimes::Strict || time::seconds() >= until,
        }
    }

    fn accessed(&self, how: AccessTimes) {
        const DAY: i64 = 86400;
        let now = now();
        {
            // A change comes before both locks, or resets the answer.
            let times = self.times.lock();
            let raw = self.raw.lock();
            let (mtime, ctime) = times.of((raw.mtime, raw.ctime));
            let until = if raw.flags & (vfs::flags::IMMUTABLE | vfs::flags::NOATIME) != 0
                || !matches!(
                    raw.file_type(),
                    ext4::FileType::Regular | ext4::FileType::Directory | ext4::FileType::Symlink
                ) {
                i64::MAX
            } else if raw.atime > mtime.max(ctime) {
                raw.atime.sec.saturating_add(DAY)
            } else {
                0
            };
            self.read_until.store(until, Ordering::Relaxed);
            let is_kept = match how {
                AccessTimes::Relative => now.sec < until,
                AccessTimes::Strict => until == i64::MAX,
            };
            // Many reads may come in one step of the clock.
            if is_kept || raw.atime == now {
                return;
            }
        }
        let Some(_changing) = self.shared.try_change() else {
            return;
        };
        {
            let mut fs = self.shared.fs.write();
            let Ok(raw) = fs.accessed(self.ino, now) else {
                return;
            };
            self.changed(&fs, raw, false);
        }
        self.shared.after_change();
    }

    fn statx_fields(&self, mask: u32, stat: &mut abi::Statx) {
        let raw = self.raw.lock();
        const ATTRS: u32 = flags::STATX_ATTR_FLAGS
            | flags::COMPRESSED
            | flags::STATX_ATTR_ENCRYPTED
            | flags::STATX_ATTR_VERITY;
        stat.stx_attributes_mask |= u64::from(ATTRS);
        stat.stx_attributes |= u64::from(raw.flags & ATTRS);
        if mask & flags::STATX_BTIME != 0 {
            if let Some(birth) = raw.crtime {
                let time = timespec(birth);
                stat.stx_mask |= flags::STATX_BTIME;
                stat.stx_btime.tv_sec = time.tv_sec;
                stat.stx_btime.tv_nsec = time.tv_nsec as u32;
            }
        }
        if mask & flags::STATX_DIOALIGN != 0 && raw.file_type() == ext4::FileType::Regular {
            stat.stx_mask |= flags::STATX_DIOALIGN;
            if !raw.is_inline() {
                stat.stx_dio_mem_align = SECTOR_SIZE as u32;
                stat.stx_dio_offset_align = self.shared.device.disk.logical();
            }
        }
    }

    fn metadata(&self) -> Metadata {
        self.metadata_for(false)
    }

    fn metadata_to_show(&self) -> Metadata {
        self.metadata_for(true)
    }

    fn setattr(&self, attr: &SetAttr) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.shared.writable()?;
        if self.raw.lock().flags & vfs::flags::IMMUTABLE != 0 {
            return Err(Errno::EPERM);
        }
        let rights = self.known().filter(|_| attr.changes_rights());
        let _rights = rights.map(Known::changing_rights);
        let now = now();
        if let Some(size) = attr.size {
            self.data()?;
            let _io = self.alone();
            if size <= self.size() {
                self.usage.check_swap()?;
            }
            let had_contents = self.size() > 0;
            self.truncate(size, now)?;
            if size == 0 && had_contents {
                self.emptied.store(true, Ordering::Release);
            }
        }
        let time = |set: Option<TimeSet>| {
            set.map(|set| match set {
                TimeSet::Now => now,
                TimeSet::At(at) => ext4_time(at),
            })
        };
        let change = ext4::Attr {
            perm: attr.perm.map(|perm| perm as u16),
            uid: attr.uid,
            gid: attr.gid,
            atime: time(attr.atime),
            mtime: time(attr.mtime),
        };
        if attr.size.is_none() || change != ext4::Attr::default() {
            let mut fs = self.shared.fs.write();
            if let Some(perm) = attr.perm {
                let mut acls = self.acls_in(&fs)?;
                if acls.access.is_some() {
                    acls.set_perm(perm);
                    self.store_acl(&mut fs, AclKind::Access, &acls, now)?;
                    self.keep_acls(acls);
                }
            }
            let raw = fs
                .set_attr(self.ino, change, now)
                .map_err(|err| self.report(err))?;
            let what = match attr.mtime {
                Some(TimeSet::Now) => Stamps::Both,
                _ => Stamps::Changed,
            };
            self.stamped(&mut fs, raw, false, what);
            if change.mtime.is_some() {
                self.times.lock().written = None;
            }
        }
        self.shared.after_change();
        Ok(())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> vfs::Result<usize> {
        self.shared.is_up()?;
        let mut done = 0;
        self.read_pieces(offset, buf.len(), &mut |piece| {
            buf[done..done + piece.len()].copy_from_slice(piece);
            done += piece.len();
            Ok(piece.len())
        })
    }

    fn read_to(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        self.shared.is_up()?;
        self.read_pieces(offset, len, sink)
    }

    fn read_runs(&self, offset: u64, len: usize, sink: &mut RunSink<'_>) -> vfs::Result<usize> {
        self.read_page_runs(offset, len, sink)
    }

    fn next_data(&self, from: u64) -> vfs::Result<Option<Range<u64>>> {
        self.data()?;
        // The inode is read under the filesystem's lock: a writeback records the
        // blocks in it before their pages count as clean.
        let fs = self.shared.fs.read();
        let raw = self.raw();
        let size = self.size();
        if from >= size {
            return Ok(None);
        }
        if raw.is_inline() {
            return Ok(Some(from..size));
        }
        let bs = self.shared.block_size;
        let blocks = size.div_ceil(bs);
        let mut index = from / bs;
        while index < blocks {
            let mapping = fs.map(&raw, index).map_err(|err| self.report(err))?;
            let run = index..index + mapping.len.clamp(1, blocks - index);
            let data = match mapping.physical {
                Some(_) => Some(run.clone()),
                // Dirty pages count as data in holes and unwritten extents.
                None => self.changes().and_then(|changes| {
                    let unsaved = changes.unsaved.lock();
                    match &unsaved.blocks {
                        Some(blocks) => [&blocks.dirty, &blocks.writing],
                        None => [&unsaved.dirty, &unsaved.writing],
                    }
                    .into_iter()
                    .filter_map(|set| set.runs(run.clone()).next())
                    .min_by_key(|range| range.start)
                }),
            };
            if let Some(data) = data {
                return Ok(Some(from.max(data.start * bs)..size.min(data.end * bs)));
            }
            index = run.end;
        }
        Ok(None)
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> vfs::Result<(usize, u64)> {
        self.write_from(at, buf.len(), &mut |done, dst| {
            dst.copy_from_slice(&buf[done..done + dst.len()]);
            Ok(dst.len())
        })
    }

    fn write_from(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<(usize, u64)> {
        let _changing = self.shared.start_change()?;
        self.write_to_pages(at, len, fill)
    }

    fn may_not_wait(&self) -> bool {
        true
    }

    fn direct_alignment(&self) -> Option<u64> {
        self.data().ok()?;
        Some(u64::from(self.shared.device.disk.logical()))
    }

    /// Reads sectors straight from the file's blocks, after any change the
    /// cache holds has reached them; holes and unwritten blocks read as
    /// zeros. A truncate waits until the disk is done with the blocks.
    fn start_direct_read(&self, offset: u64, len: usize) -> vfs::Result<Box<dyn DirectIo>> {
        self.shared.is_up()?;
        self.data()?;
        let _io = self.steady()?;
        let mut want = (len as u64).min(self.size().saturating_sub(offset)) as usize;
        let device = &self.shared.device;
        let mut bounce = Bounce::new(want.next_multiple_of(device.disk.logical() as usize))?;
        let mut batch = Batch::new(device);
        if self.raw().is_inline() {
            let mut at = 0;
            want = self.read_pieces(offset, want, &mut |piece| {
                at += bounce.put(at, piece);
                Ok(piece.len())
            })?;
        } else if want > 0 {
            let first = offset / PAGE;
            let last = (offset + want as u64).div_ceil(PAGE);
            let is_unsaved = |changes: &Changes| changes.unsaved.lock().any_in(first..last);
            if !sched::may_wait() && self.changes().is_some_and(is_unsaved) {
                return Err(Errno::EAGAIN);
            }
            // Waits for writeback in flight too.
            if sched::may_wait() {
                self.write_back_what(What::Data)?;
            }
            self.each_run(offset, bounce.capacity(), |pos, sector, len| {
                match sector {
                    Some(sector) => bounce.push(&mut batch, Op::Read, sector, pos, len)?,
                    None => bounce.zero(pos, len),
                }
                Ok(true)
            })?;
        }
        Ok(self.send_direct(batch, bounce, Op::Read, want))
    }

    /// Writes sectors straight to the file's blocks, when its size stays and
    /// the cache holds none of the pages. Holes and unwritten blocks take
    /// whole pages, from a caller that may wait.
    fn start_direct_write(
        &self,
        offset: u64,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]) -> vfs::Result<()>,
    ) -> vfs::Result<Option<Box<dyn DirectIo>>> {
        let _changing = self.shared.start_change()?;
        self.write_to_blocks(offset, len, fill)
    }

    /// Writes whole pages straight to the file's blocks, unless that is
    /// what [`Inode::start_direct_write`] does: holes get blocks
    /// as unwritten extents first, marked written once the data is on
    /// them, so a commit in between exposes zeros. A write that is not of
    /// whole pages, or that meets pages the cache holds, goes through the
    /// cache and is written back before it returns.
    fn write_direct(&self, at: WriteAt, buf: &[u8]) -> vfs::Result<(usize, u64)> {
        let _changing = self.shared.start_change()?;
        self.changeable()?;
        if let WriteAt::Offset(offset) = at {
            let mut fill = |dst: &mut [u8]| {
                dst.copy_from_slice(buf);
                Ok(())
            };
            if let Some(started) = self.write_to_blocks(offset, buf.len(), &mut fill)? {
                let written = started.finish(&mut |_| Ok(0))?;
                return Ok((written, offset + written as u64));
            }
        }
        if !sched::may_wait() {
            return Err(Errno::EAGAIN);
        }
        let io = self.io.write();
        self.usage.check_swap()?;
        let offset = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => self.size(),
        };
        if buf.is_empty() {
            return Ok((0, offset));
        }
        let buf = &buf[..self.fitting(offset, buf.len())?];
        let end = offset + buf.len() as u64;
        let changes = self.to_change()?;
        self.uninline(Without::Waits)?;
        let (first, last) = (offset / PAGE, end.div_ceil(PAGE));
        if !offset.is_multiple_of(PAGE)
            || !end.is_multiple_of(PAGE)
            || self.pages.holds_any(first..last)
        {
            drop(io);
            return self.write_through_cache(at, buf);
        }
        let old_size = self.size();
        let _held = self.hold_stores(changes, old_size..end);
        if offset > old_size {
            // As in `truncate`, zeros go before the size covers them.
            self.zero_in_page(old_size, old_size.next_multiple_of(PAGE))?;
            self.write_back()?;
        }
        let mut bounce = Bounce::new(buf.len())?;
        bounce.put(0, buf);
        // The reservation makes sure the blocks do not come out of what
        // delayed pages were promised.
        let bs = self.shared.block_size;
        let blocks = offset / bs..end / bs;
        let reserved = self.delay(blocks.clone(), Without::Waits)?;
        // No truncate frees the blocks meanwhile: it needs `io`.
        let runs = self.give_blocks(core::slice::from_ref(&blocks), Without::Waits);
        self.forget_reserved(&reserved, blocks.start);
        let runs = runs?;
        let mut batch = Batch::new(&self.shared.device);
        bounce.push_runs(&mut batch, &runs, blocks.start, bs)?;
        let fresh: Vec<ext4::Run> = runs.into_iter().filter(|run| run.unwritten).collect();
        let Some(landing) = self.announce_landing(&batch, first..last, fresh, true) else {
            drop(batch);
            drop(io);
            return self.write_through_cache(at, buf);
        };
        crate::process::count_disk_write(buf.len() as u64, false);
        let (done, _buffer) = batch.submit_buffer(bounce);
        let written = done.wait();
        self.shared.data_writes.fetch_add(1, Ordering::AcqRel);
        let time = now();
        let recorded = written.and_then(|()| self.record_growth(&landing, end, time));
        self.forget_landing(&landing);
        recorded?;
        self.size.fetch_max(end, Ordering::AcqRel);
        self.shared.after_change();
        Ok((buf.len(), end))
    }

    fn arrival(&self, offset: u64, watcher: &Arc<dyn Watcher>) -> Arrival {
        match self.pages.get(offset / PAGE) {
            Lookup::Ready(_) => Arrival::Here,
            Lookup::Loading(_, done) if done.watch(watcher.clone()) => Arrival::Coming,
            Lookup::Loading(..) => Arrival::Here,
            Lookup::Absent => Arrival::Unknown,
        }
    }

    fn with_page(
        &self,
        index: u64,
        _create: bool,
        visit: &mut dyn FnMut(Option<&Page>),
    ) -> vfs::Result<()> {
        self.data()?;
        if index >= self.file_pages() {
            return Err(Errno::ENXIO);
        }
        self.pages.with_mappable(index, |page| match page {
            Some(page) => {
                visit(Some(page));
                Ok(())
            }
            None => Err(Errno::EAGAIN),
        })
    }

    fn reads_on(&self, mapped: &Range<u64>) -> bool {
        self.marks.any_in(mapped)
    }

    fn read_on(&self, mapped: &Range<u64>) {
        let holds = |index| self.pages.holds(index);
        let most = self.shared.device.disk.read_ahead();
        let next = {
            let mut faults = self.faults.lock();
            let faults = faults.get_or_insert_default();
            faults.read_on(&self.marks, mapped, holds, most)
        };
        if let Some(next) = next {
            // A page that cannot be read fails its own reader.
            let _ = self.load(next);
        }
    }

    fn will_run(&self) {
        self.runs.store(true, Ordering::Relaxed);
    }

    fn load_page(&self, index: u64, nearby: Nearby) -> vfs::Result<()> {
        self.data()?;
        if index >= self.file_pages() {
            return Err(Errno::ENXIO);
        }
        self.pages.stand_by(index);
        if matches!(self.pages.get(index), Lookup::Absent) {
            let runs = self.runs.load(Ordering::Relaxed);
            let most = self.shared.device.disk.read_ahead();
            let (first, all) = {
                let mut faults = self.faults.lock();
                let faults = faults.get_or_insert_default();
                faults.plan(&self.marks, index, nearby, runs, most)
            };
            // In requests of their own, so that this fault waits for few.
            // A page that cannot be read fails its own reader.
            for range in [first.clone(), first.end..all.end, all.start..first.start] {
                let _ = self.load(range);
            }
        }
        self.page(index, index..index + 1).map(drop)
    }

    fn with_pages(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) -> vfs::Result<()> {
        self.data()?;
        let range = range.start..range.end.min(self.file_pages());
        self.pages.each_ready(range, visit);
        Ok(())
    }

    fn map_writable(&self) -> vfs::Result<()> {
        self.shared.is_up()?;
        self.writable_maps.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn unmap_writable(&self) {
        self.writable_maps.fetch_sub(1, Ordering::AcqRel);
    }

    /// Starts writing back a file that was emptied and written again.
    /// Programs replace a file's contents that way without an `fsync`, and
    /// the next commit, which may be another file's, makes the empty file
    /// durable: the sooner the new contents follow, the fewer crashes find
    /// it empty. Linux starts the writeback at the same point.
    fn writer_closed(&self) {
        if self.emptied.swap(false, Ordering::AcqRel) {
            self.shared.write_back_soon(self.ino);
        }
    }

    fn tracks_writes(&self) -> bool {
        true
    }

    fn page_writable(&self, index: u64) -> bool {
        self.changes()
            .is_some_and(|changes| self.takes_stores(&changes.unsaved.lock(), index))
    }

    fn page_stored(&self, index: u64) -> bool {
        if self.changeable().is_err() {
            return false;
        }
        let Some(changes) = self.changes() else {
            return false;
        };
        // The writeback that takes the page takes the time after it.
        let unsaved = changes.unsaved.lock();
        let takes = self.takes_stores(&unsaved, index);
        if takes {
            self.modified();
        }
        takes
    }

    fn page_mkwrite(&self, index: u64) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.changeable()?;
        self.shared.throttle(self, 1);
        let _io = self.io.write();
        self.usage.check_swap()?;
        if index >= self.file_pages() {
            return Err(Errno::ENXIO);
        }
        // A file may be longer that came with the disk. The writeback has no
        // blocks for what lies there.
        if self.size().min((index + 1) * PAGE) > self.max_file() {
            return Err(Errno::EFBIG);
        }
        let changes = self.to_change()?;
        // The fault waits for memory itself, and holds nothing then.
        self.uninline(Without::Fails)?;
        let page = self.page(index, index..index + 1)?;
        let blocks = self.page_blocks(index);
        self.delay(blocks.clone(), Without::Fails)?;
        self.modified();
        self.mark_dirty(changes, blocks);
        drop(page);
        Ok(())
    }

    fn ready_ahead(&self, pages: Range<u64>) {
        let _ = self.ready_stores(pages);
    }

    fn lost(&self) -> Option<&WriteErrors> {
        Some(&self.lost)
    }

    fn synchrony(&self) -> u32 {
        self.synchrony.load(Ordering::Relaxed) | self.shared.synchrony.get()
    }

    /// Waits even for a write that must not, as on Linux: it is made by then,
    /// and only the disk is left to wait for.
    fn fsync_told(&self, datasync: bool, told: &Told) -> vfs::Result<()> {
        sched::patiently(|| self.sync_to_disk(datasync, told))
    }

    fn start_writing(&self, pages: Range<u64>) {
        let ask = |changes: &Changes| changes.unsaved.lock().ask(pages);
        if self.changes().is_some_and(ask) {
            self.shared.write_asked_soon(self.ino);
        }
    }

    /// Writes what was asked for itself, as the thread may have much else to
    /// write first. A page is among those asked for until it is among those
    /// being written, and the writeback that has it holds the lock that
    /// [`Node::start_write_back`] takes, so none is missed in between.
    fn finish_writing(&self, pages: Range<u64>, told: &Told) -> vfs::Result<()> {
        let mut due = PageSet::new();
        let is_writing = self.changes().is_some_and(|changes| {
            let unsaved = changes.unsaved.lock();
            due.union_in(&unsaved.asked, pages.clone());
            let is_writing = unsaved.writing.runs(pages).next().is_some();
            is_writing
        });
        let mut written = Ok(());
        if is_writing || !due.is_empty() {
            let mut due = Some(due);
            while written.is_ok() {
                written = self
                    .start_write_back(&mut due, self.shared.piece(), What::Data, Without::Waits)
                    .and_then(|started| started.map_or(Ok(()), Writeback::finish));
                if due.as_ref().is_none_or(PageSet::is_empty) {
                    break;
                }
            }
        }
        self.lost.tell(told).and(written)
    }

    fn fallocate(&self, mode: FallocFlags, offset: u64, len: u64) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.data()?;
        self.shared.writable()?;
        let end = offset
            .checked_add(len)
            .filter(|&end| end <= self.max_file())
            .ok_or(Errno::EFBIG)?;
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        if mode == FallocFlags::FALLOC_FL_COLLAPSE_RANGE
            || mode == FallocFlags::FALLOC_FL_INSERT_RANGE
        {
            let insert = mode == FallocFlags::FALLOC_FL_INSERT_RANGE;
            return self.shift(insert, offset, len);
        }
        let keep_size = mode.contains(FallocFlags::FALLOC_FL_KEEP_SIZE);
        let now = now();
        {
            let _io = self.alone();
            self.usage.check_swap()?;
            let changes = self.to_change()?;
            self.uninline(Without::Waits)?;
            let old_size = self.size();
            let bs = self.shared.block_size;
            let blocks = offset / bs..end.div_ceil(bs);
            let full_blocks = offset.div_ceil(bs)..end / bs;
            let whole = offset.div_ceil(PAGE)..end / PAGE;
            let change = match mode & !FallocFlags::FALLOC_FL_KEEP_SIZE {
                FallocFlags(0) => Change::Fill,
                FallocFlags::FALLOC_FL_ZERO_RANGE => Change::Zero,
                FallocFlags::FALLOC_FL_PUNCH_HOLE if keep_size => Change::Punch,
                _ => return Err(Errno::EOPNOTSUPP),
            };
            let grown = match keep_size {
                true => 0..0,
                false => old_size..end,
            };
            let _grown = self.hold_stores(changes, grown);
            let cut = match change {
                Change::Fill => 0..0,
                Change::Zero | Change::Punch => offset..end,
            };
            let _cut = self.hold_stores(changes, cut);
            if !keep_size && end > old_size {
                // As in `truncate`, zeros go before the size covers them.
                self.zero_in_page(old_size, old_size.next_multiple_of(PAGE))?;
                self.write_back()?;
            }
            // Data in the range goes from the cache only once nothing can
            // fail any more, for want of room or of an edge that reads.
            let zeroed = match change {
                Change::Fill => 0..0,
                Change::Zero | Change::Punch => offset..end.min(old_size),
            };
            let _edges = self.edge_pages(&zeroed)?;
            let reserved = Cell::new(match change {
                Change::Punch => 0,
                _ => self.reserve_holes(blocks.clone())?,
            });
            // Has the cache show zeros from block `first` of the range on.
            let drop_cached = |first: u64| {
                self.zero_range(zeroed.start.max(first * bs), zeroed.end)?;
                let full = full_blocks.start.max(first)..full_blocks.end;
                if change != Change::Fill && !full.is_empty() {
                    self.forget_dirty(full);
                }
                // A reader may have read what was there before the change. The
                // page the file ends in stays, as its zeros are yet to be
                // written.
                let first_whole = whole.start.max((first * bs).div_ceil(PAGE));
                let gone = first_whole..whole.end.min(old_size / PAGE);
                if change != Change::Fill && !gone.is_empty() {
                    self.pages.remove(gone.clone());
                    self.unmap_stores(gone);
                }
                Ok::<_, Errno>(())
            };
            // Where a punch has come to: it begins at the end.
            let punched = Cell::new(full_blocks.end);
            // A writeback in flight may be writing blocks a punch frees.
            let _writeback = changes.writeback.lock();
            let step = |fs: &mut Filesystem<Source>| {
                if end >= old_size && change != Change::Fill {
                    self.record_size(fs)?;
                }
                let raw = match change {
                    Change::Fill => fs.fallocate(self.ino, offset, len, keep_size, now),
                    Change::Punch => fs.punch(self.ino, offset, len, now),
                    Change::Zero => fs.zero(self.ino, offset, len, keep_size, now),
                };
                match raw {
                    Ok(raw) => {
                        let goes_on = fs.is_unfinished(self.ino);
                        self.stamped(fs, raw, true, Stamps::Both);
                        // The holes have their blocks, those of pages that
                        // waited for some too: nobody is to see them taken
                        // and promised at once.
                        let left = match goes_on && change != Change::Punch {
                            true => self.forget_filled(fs, &blocks).unwrap_or(0),
                            false => 0,
                        };
                        let left = left.min(reserved.get());
                        self.shared.unreserve(reserved.replace(left) - left);
                        if !goes_on && change != Change::Punch {
                            self.forget_delayed(blocks.clone());
                        }
                        if goes_on && change == Change::Punch {
                            let holes = self.holes(fs, full_blocks.start..punched.get());
                            for hole in holes.into_iter().flatten().rev() {
                                if hole.end == punched.get() {
                                    punched.set(hole.start);
                                }
                            }
                        }
                        Ok(goes_on)
                    }
                    Err(err) => {
                        // Some holes may have their blocks.
                        self.shared.refresh(fs, self.ino);
                        Err(err)
                    }
                }
            };
            // More blocks than fit into one transaction go in several.
            while self
                .shared
                .change_with_room(Without::Waits, step)
                .inspect_err(|_| self.shared.unreserve(reserved.take()))?
            {
                // Before the commit gives the blocks to others.
                if change == Change::Punch {
                    drop_cached(punched.get())?;
                }
            }
            drop_cached(0)?;
            if !keep_size {
                self.size.fetch_max(end, Ordering::AcqRel);
            }
        }
        self.shared.after_change();
        Ok(())
    }

    fn will_need(&self, range: Range<u64>) {
        // A page that cannot be read fails its reader later.
        let _ = self.load(range);
    }

    fn wont_need(&self, range: Range<u64>) {
        let keep = |index| self.is_unsaved(index);
        self.pages.let_go(range, &keep);
    }

    fn cached(&self, range: Range<u64>) -> vfs::Result<Cached> {
        let count = |pages: &PageSet| {
            let runs = pages.runs(range.clone());
            runs.map(|run| run.end - run.start).sum::<u64>()
        };
        let (dirty, writing) = self.changes().map_or((0, 0), |changes| {
            let unsaved = changes.unsaved.lock();
            (count(&unsaved.dirty), count(&unsaved.writing))
        });
        let mut pages = 0;
        self.with_pages(range, &mut |_, _| pages += 1)?;
        Ok(Cached {
            pages,
            dirty,
            writing,
        })
    }

    fn handle(&self) -> Option<Handle> {
        let mut bytes = self.ino.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&self.raw.lock().generation.to_ne_bytes());
        Some(Handle {
            kind: INO32_GENERATION,
            bytes,
        })
    }

    fn above(&self) -> vfs::Result<Arc<dyn Inode>> {
        self.dir()?;
        // Never cached: a rename of this directory would have to change it.
        let find = || {
            let fs = self.shared.fs.read();
            let entry = fs
                .lookup(&self.raw(), b"..")
                .map_err(|err| self.report(err))?;
            Ok(entry.ok_or(Errno::ENOENT)?.ino)
        };
        loop {
            let ino = find()?;
            let node = Node::get(&self.shared, ino);
            if find()? == ino {
                return Ok(node.map_err(|err| self.shared.report_inode(ino, err))?);
            }
        }
    }

    fn read_name(&self, name: &[u8]) -> vfs::Result<()> {
        self.dir()?;
        self.find(name).map(drop)
    }

    fn lookup(&self, name: &[u8]) -> vfs::Result<Arc<dyn Inode>> {
        self.dir()?;
        loop {
            let ino = self.find(name)?;
            let found = ino.ok_or(Errno::ENOENT)?;
            let node = Node::get(&self.shared, found);
            // Without the name the number may be free, or another file's.
            if self.names.lock().get(name) == Some(&ino) {
                return Ok(node.map_err(|err| self.shared.report_inode(found, err))?);
            }
        }
    }

    fn create(&self, name: &[u8], node: NewNode<'_>) -> vfs::Result<Arc<dyn Inode>> {
        let _changing = self.shared.start_change()?;
        self.dir()?;
        self.shared.writable()?;
        let _changing = self.known.changing(name);
        let kind = match node.kind {
            vfs::NodeKind::Regular => ext4::NodeKind::Regular,
            vfs::NodeKind::Directory => ext4::NodeKind::Directory,
            vfs::NodeKind::Symlink { target } => ext4::NodeKind::Symlink(target),
            vfs::NodeKind::CharDevice(dev) => ext4::NodeKind::CharDevice(dev.major, dev.minor),
            vfs::NodeKind::BlockDevice(dev) => ext4::NodeKind::BlockDevice(dev.major, dev.minor),
            vfs::NodeKind::Fifo => ext4::NodeKind::Fifo,
            vfs::NodeKind::Socket => ext4::NodeKind::Socket,
        };
        let (perm, gid) = self.group_for(&node);
        let new = ext4::NewNode {
            kind,
            perm,
            uid: node.uid,
            gid,
            xattrs: &stored_acls(&node.acls),
        };
        self.shared.room_for_names(Without::Waits)?;
        let child = self.shared.change_names(|fs| {
            let made = fs
                .create(self.ino, name, new, now())
                .map_err(|err| self.report(err))?;
            self.stamped(fs, made.dir, false, Stamps::Both);
            self.name(name, Some(made.inode.ino));
            let child = Node::insert_new(&self.shared, fs, made.inode);
            child.keep_acls(node.acls.clone());
            Ok(child)
        })?;
        self.shared.after_change();
        Ok(child)
    }

    fn unnamed(&self, node: NewNode<'_>, linkable: bool) -> vfs::Result<Arc<dyn Inode>> {
        let _changing = self.shared.start_change()?;
        self.dir()?;
        self.shared.writable()?;
        self.shared.room_for_names(Without::Waits)?;
        let (perm, gid) = self.group_for(&node);
        let new = ext4::NewNode {
            kind: ext4::NodeKind::Regular,
            perm,
            uid: node.uid,
            gid,
            xattrs: &stored_acls(&node.acls),
        };
        let file = self.shared.change_names(|fs| {
            let raw = fs
                .create_unnamed(self.ino, new, now())
                .map_err(|err| self.report(err))?;
            let file = Node::insert_new(&self.shared, fs, raw);
            file.keep_acls(node.acls.clone());
            file.linkable.store(linkable, Ordering::Relaxed);
            self.shared.orphans.lock().insert(file.ino);
            Ok(file)
        })?;
        self.shared.after_change();
        Ok(file)
    }

    fn link(&self, name: &[u8], inode: &Arc<dyn Inode>) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.dir()?;
        self.shared.writable()?;
        let _changing = self.known.changing(name);
        let target = self.of(inode)?;
        self.shared.room_for_names(Without::Waits)?;
        {
            let mut fs = self.shared.write_as_caller();
            let first = target.raw.lock().links == 0;
            if first && !target.linkable.load(Ordering::Relaxed) {
                return Err(Errno::ENOENT);
            }
            let linked = fs
                .link(self.ino, name, target.ino, now())
                .map_err(|err| self.report(err))?;
            target.stamped(&mut fs, linked.inode, false, Stamps::Changed);
            if first {
                target.linkable.store(false, Ordering::Relaxed);
                self.shared.orphans.lock().remove(&target.ino);
            }
            self.stamped(&mut fs, linked.dir, false, Stamps::Both);
            self.name(name, Some(target.ino));
        }
        self.shared.after_change();
        Ok(())
    }

    fn unlink(&self, name: &[u8]) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.dir()?;
        self.shared.writable()?;
        let _changing = self.known.changing(name);
        {
            let mut fs = self.shared.fs.write();
            let gone = fs
                .unlink(self.ino, name, now())
                .map_err(|err| self.report(err))?;
            let (ino, links) = (gone.inode.ino, gone.inode.links);
            self.stamped(&mut fs, gone.dir, false, Stamps::Both);
            self.shared.changed(&mut fs, gone.inode);
            self.name(name, None);
            if links == 0 {
                self.shared.unlinked(&mut fs, ino)?;
            }
        }
        self.shared.after_change();
        Ok(())
    }

    fn rmdir(&self, name: &[u8]) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.dir()?;
        self.shared.writable()?;
        let _changing = self.known.changing(name);
        {
            let mut fs = self.shared.fs.write();
            let gone = fs
                .rmdir(self.ino, name, now())
                .map_err(|err| self.report(err))?;
            let ino = gone.inode.ino;
            self.stamped(&mut fs, gone.dir, false, Stamps::Both);
            self.shared.changed(&mut fs, gone.inode);
            self.name(name, None);
            self.shared.unlinked(&mut fs, ino)?;
        }
        self.shared.after_change();
        Ok(())
    }

    fn rename(
        &self,
        old_name: &[u8],
        new_dir: &Arc<dyn Inode>,
        new_name: &[u8],
        mode: RenameMode,
    ) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.dir()?;
        self.shared.writable()?;
        let target = self.of(new_dir)?;
        target.dir()?;
        let _changing = [
            self.known.changing(old_name),
            target.known.changing(new_name),
        ];
        let how = match mode {
            RenameMode::Replace => ext4::Rename::Replace,
            RenameMode::NoReplace => ext4::Rename::NoReplace,
            RenameMode::Exchange => ext4::Rename::Exchange,
            RenameMode::Whiteout { replace, uid, gid } => {
                ext4::Rename::Whiteout { replace, uid, gid }
            }
        };
        self.shared.room_for_names(Without::Waits)?;
        if !mode.spares_target() && mode != RenameMode::Exchange {
            self.write_back_source(old_name, target, new_name)?;
        }
        self.shared.change_names(|fs| {
            let renamed = fs
                .rename(self.ino, old_name, target.ino, new_name, how, now())
                .map_err(|err| self.report(err))?;
            // Nothing changed if both names were of one file.
            let Some(renamed) = renamed else {
                return Ok(());
            };
            self.name(old_name, renamed.left);
            target.name(new_name, Some(renamed.moved.ino));
            self.stamped(fs, renamed.from, false, Stamps::Both);
            if let Some(to) = renamed.to {
                target.stamped(fs, to, false, Stamps::Both);
            }
            self.shared.changed(fs, renamed.moved);
            if let Some(other) = renamed.other {
                let (ino, links) = (other.ino, other.links);
                self.shared.changed(fs, other);
                if links == 0 {
                    self.shared.unlinked(fs, ino)?;
                }
            }
            Ok(())
        })?;
        self.shared.after_change();
        Ok(())
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> vfs::Result<()> {
        self.readdir_from(&mut Listing::default(), cookie, emit)
    }

    fn readdir_from(
        &self,
        listing: &mut Listing,
        cookie: u64,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> vfs::Result<()> {
        // What the inode says holds only while nothing changes the disk.
        let fs = self.shared.fs.read();
        let raw = self.raw();
        fs.read_dir_after(&raw, cookie, &listing.after, &mut |entry| {
            emit(DirEntry {
                ino: u64::from(entry.ino),
                file_type: Some(file_type(entry.file_type)),
                name: entry.name,
                next: entry.next,
            })
        })
        .map_err(|err| self.report(err))
    }

    fn listing_end(&self) -> Option<u64> {
        let fs = self.shared.fs.read();
        fs.lists_by_hash(&self.raw()).then_some(LISTING_END)
    }

    fn readlink(&self) -> vfs::Result<Vec<u8>> {
        let raw = self.raw.lock();
        if raw.file_type() != ext4::FileType::Symlink {
            return Err(Errno::EINVAL);
        }
        if let Some(target) = raw
            .fast_symlink(self.shared.block_size)
            .map_err(|err| self.report(err))?
        {
            // The heap is asked only once the lock is let go.
            let mut short = [0; ext4::BLOCK_LEN];
            let len = target.len();
            short[..len].copy_from_slice(target);
            drop(raw);
            return Ok(short[..len].to_vec());
        }
        let copy = raw.clone();
        drop(raw);
        self.shared
            .fs
            .read()
            .read_link(&copy)
            .map_err(|err| self.report(err))
    }

    fn privileged(&self) -> bool {
        if self.raw.lock().perm() & (S_ISUID | S_ISGID) != 0 {
            return true;
        }
        match self.file_caps.load(Ordering::Acquire) {
            FILE_CAPS_UNKNOWN => {
                let fs = self.shared.fs.read();
                let raw = self.raw();
                let xattrs = fs.xattrs(&raw).unwrap_or_default();
                let has = xattrs.iter().any(|xattr| xattr.name == FILE_CAPS_XATTR);
                let known = if has { FILE_CAPS_SOME } else { FILE_CAPS_NONE };
                self.file_caps.store(known, Ordering::Release);
                has
            }
            known => known == FILE_CAPS_SOME,
        }
    }

    fn acl(&self, kind: AclKind) -> vfs::Result<Option<Arc<Acl>>> {
        if self.knows_acls.load(Ordering::Acquire) == ACLS_NONE {
            return Ok(None);
        }
        let fs = self.shared.fs.read();
        Ok(self.acls_in(&fs)?.get(kind).cloned())
    }

    fn set_acl(
        &self,
        kind: AclKind,
        acl: Option<Arc<Acl>>,
        keeps_group_id: bool,
    ) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.shared.writable()?;
        let _rights = self.known().map(Known::changing_rights);
        // As on Linux, the bit stays when a list goes away.
        let drops_group_id = kind == AclKind::Access && acl.is_some() && !keeps_group_id;
        {
            let mut fs = self.shared.write_as_caller();
            let now = now();
            let mut acls = self.acls_in(&fs)?;
            let old = self.raw().perm();
            let mut perm = acls.set(kind, acl, old);
            if drops_group_id {
                perm &= !S_ISGID;
            }
            self.store_acl(&mut fs, kind, &acls, now)?;
            self.keep_acls(acls);
            if perm != old {
                let change = ext4::Attr {
                    perm: Some(perm as u16),
                    ..ext4::Attr::default()
                };
                fs.set_attr(self.ino, change, now)
                    .map_err(|err| self.report(err))?;
            }
            self.shared.refresh(&mut fs, self.ino);
        }
        self.shared.after_change();
        Ok(())
    }

    fn getxattr(&self, name: &[u8]) -> vfs::Result<Vec<u8>> {
        let xattrs = self.xattrs()?;
        xattrs
            .into_iter()
            .find(|xattr| xattr.name == name)
            .map(|xattr| xattr.value)
            .ok_or(Errno::ENODATA)
    }

    fn listxattr(&self) -> vfs::Result<Vec<u8>> {
        let xattrs = self.xattrs()?;
        let mut names = Vec::new();
        for xattr in xattrs {
            names.extend_from_slice(&xattr.name);
            names.push(0);
        }
        Ok(names)
    }

    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.shared.writable()?;
        let how = match flags {
            0 => ext4::XattrSet::Any,
            XATTR_CREATE => ext4::XattrSet::Create,
            XATTR_REPLACE => ext4::XattrSet::Replace,
            _ => return Err(Errno::EINVAL),
        };
        {
            let mut fs = self.shared.write_as_caller();
            self.file_caps.store(FILE_CAPS_UNKNOWN, Ordering::Release);
            match fs.set_xattr(self.ino, name, value, how, now()) {
                Ok(()) => {}
                Err(Error::NotFound) => return Err(Errno::ENODATA),
                Err(Error::NameTooLong) => return Err(Errno::ERANGE),
                Err(err) => return Err(self.report(err)),
            }
            self.shared.refresh(&mut fs, self.ino);
        }
        self.shared.after_change();
        Ok(())
    }

    fn removexattr(&self, name: &[u8]) -> vfs::Result<()> {
        let _changing = self.shared.start_change()?;
        self.shared.writable()?;
        {
            let mut fs = self.shared.fs.write();
            self.file_caps.store(FILE_CAPS_UNKNOWN, Ordering::Release);
            match fs.remove_xattr(self.ino, name, now()) {
                Ok(()) => {}
                Err(Error::NotFound) => return Err(Errno::ENODATA),
                Err(err) => return Err(self.report(err)),
            }
            self.shared.refresh(&mut fs, self.ino);
        }
        self.shared.after_change();
        Ok(())
    }
}
