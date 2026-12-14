//! ext4 on a block device: the `ext4` crate behind the VFS's inodes.
//!
//! Metadata comes through the block device's page cache, which the crate
//! borrows pages of without copying. File data has a page cache of its own
//! per inode: a missing page is read straight from the disk blocks the
//! extent tree names into the page that `read`, `mmap` and `execve` then
//! share. Sequential reads grow a read-ahead window up to 1 MiB and keep
//! the next window in flight; a fault reads the aligned 128 KiB around the
//! page it needs.
//!
//! A read-write mount writes through the crate's journal. Every change to
//! metadata goes into the crate's running transaction under the
//! filesystem's lock. A `write` copies into the file's pages, gives the
//! blocks they cover room on the disk at once and marks the pages dirty;
//! nothing reaches the disk until a commit. A commit writes every dirty
//! page to its blocks first, then the transaction through the journal:
//! ordered mode, so metadata never names a block whose data did not reach
//! the disk. Writers hold [`Shared::changes`] for reading from the moment
//! they change metadata until their pages are dirty, and a commit holds it
//! for writing, so it never sees one half done.
//!
//! A commit happens on `fsync`, `sync`, `syncfs` and unmount, every 5 s
//! from a flusher thread of the mount, when the transaction nears what the
//! journal holds, and when dirty pages pass a fifth of memory, which the
//! writer that passes the mark does itself and so is held back. A shared
//! writable mapping maps a clean page read-only; its first store faults
//! and marks the page dirty, and writeback maps it read-only again before
//! it writes it.
//!
//! Under memory pressure, clean pages no one maps go first, a clock over
//! each file's pages and the device's.
//!
//! An inode whose last link goes while it is open moves to the orphan
//! list; the flusher frees it once nothing holds it, and a mount after a
//! crash frees what the list holds.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::{Deref, Range},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use abi::{Errno, Timespec};
use ext4::{BlockSource, Error, Filesystem, Options};
use vfs::{
    Dev, DirEntry, FileSystem, FileType, FsStats, Inode, Metadata, NewNode, Page, RenameMode,
    SetAttr, TimeSet, WriteAt, PAGE_SIZE, XATTR_CREATE, XATTR_REPLACE,
};

use crate::{
    block::{
        cache::page_address,
        pages::{Lookup, Pages},
        Batch, BlockDevice, Op, Segment, SECTOR_SIZE,
    },
    kprintln, process, sched,
    sync::{IrqSpinLock, Mutex, RwLock},
    time,
};

const PAGE: u64 = PAGE_SIZE as u64;
const EXT4_SUPER_MAGIC: i64 = 0xef53;
/// The first read-ahead window of a sequential reader, and the largest,
/// in pages.
const WINDOW_FIRST: u64 = 32;
const WINDOW_MAX: u64 = 256;
/// The aligned cluster of pages a fault reads.
const FAULT_CLUSTER: u64 = 32;
/// How long a change waits in memory before the flusher commits it, as
/// Linux's default `commit=` does.
const COMMIT_INTERVAL: Duration = Duration::from_secs(5);
/// The largest file a 4 KiB-block filesystem addresses: 2^32 blocks.
const MAX_FILE: u64 = PAGE << 32;
const FALLOC_FL_KEEP_SIZE: u32 = 0x1;
const FALLOC_FL_PUNCH_HOLE: u32 = 0x2;
const FALLOC_FL_ZERO_RANGE: u32 = 0x10;

/// File pages changed since the disk had them, across every mount.
static DIRTY: AtomicUsize = AtomicUsize::new(0);
/// Every mounted filesystem, for `sync` and reclaim.
static MOUNTED: IrqSpinLock<Vec<Weak<Shared>>> = IrqSpinLock::new(Vec::new());
/// One mount at a time, so a device mounted twice at once is one
/// filesystem.
static MOUNTING: Mutex<()> = Mutex::new(());

/// The filesystem's bytes, from the device's page cache.
pub struct Source {
    device: Arc<BlockDevice>,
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
        // SAFETY: the range lies inside the page, which the Arc keeps alive.
        // The crate reads only under the filesystem's lock, which every
        // write of metadata holds exclusively.
        unsafe { core::slice::from_raw_parts(self.page.as_ptr().add(self.start), self.len) }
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
            .map_err(|_| Error::Io)?;
        Ok(Bytes { page, start, len })
    }
}

impl ext4::BlockDevice for Source {
    fn write(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error> {
        self.device
            .cache
            .write_many(&self.device, blocks)
            .map_err(|_| Error::Io)
    }

    fn flush(&self) -> Result<(), Error> {
        self.device.flush().map_err(|_| Error::Io)
    }

    fn discard(&self, start: u64, len: u64) {
        // A writable mount has 4 KiB blocks.
        if self.device.disk.features.discard {
            let _ = self.device.erase(
                Op::Discard,
                start * PAGE / SECTOR_SIZE,
                len * PAGE / SECTOR_SIZE,
            );
        }
    }
}

/// The errno a crate error becomes: damaged metadata is `EUCLEAN`, as
/// Linux reports it.
fn errno(err: Error) -> Errno {
    match err {
        Error::Io => Errno::EIO,
        Error::Corrupt(_) | Error::Checksum(_) => Errno::EUCLEAN,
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
        kprintln!("Epitaph {err}");
    }
    errno(err)
}

fn now() -> ext4::Time {
    let now = time::realtime();
    ext4::Time {
        sec: now.as_secs() as i64,
        nsec: now.subsec_nanos(),
    }
}

fn ext4_time(time: Timespec) -> ext4::Time {
    ext4::Time {
        sec: time.tv_sec,
        nsec: time.tv_nsec as u32,
    }
}

struct Shared {
    fs: RwLock<Filesystem<Source>>,
    device: Arc<BlockDevice>,
    /// Every inode read so far, with its pages, so a second lookup hands
    /// out the same one and a file read again comes from memory. Only
    /// `drop_caches`, reclaim and the freeing of unlinked inodes let them
    /// go. They hold the filesystem in turn; the last unmount empties it.
    nodes: IrqSpinLock<BTreeMap<u32, Arc<Node>>>,
    /// The device name `mount` was given, for `/proc/mounts`.
    source: String,
    read_only: AtomicBool,
    /// Held to read by a change that must reach a commit whole, such as a
    /// write between giving its pages room and marking them dirty; a
    /// commit holds it to write.
    changes: RwLock<()>,
    /// One commit at a time.
    committing: Mutex<()>,
    /// The files with dirty pages.
    dirty: IrqSpinLock<BTreeMap<u32, Arc<Node>>>,
    /// The inodes on the orphan list: unlinked while something held them.
    orphans: IrqSpinLock<BTreeSet<u32>>,
    /// Wakes the flusher before its interval ends.
    kick: AtomicBool,
    flusher: sched::WaitQueue,
    stop: AtomicBool,
    /// The mounts of it in the tree.
    mounts: AtomicUsize,
}

impl Shared {
    fn writable(&self) -> Result<(), Errno> {
        match self.read_only.load(Ordering::Relaxed) {
            true => Err(Errno::EROFS),
            false => Ok(()),
        }
    }

    fn kick(&self) {
        self.kick.store(true, Ordering::Release);
        self.flusher.wake_all();
    }

    /// Writes every dirty page, then commits the transaction through the
    /// journal, after freeing the unlinked inodes nothing holds any more.
    fn commit(&self) -> Result<(), Errno> {
        if self.read_only.load(Ordering::Relaxed) {
            return Ok(());
        }
        let _one = self.committing.lock();
        self.reap();
        let _changes = self.changes.write();
        let written = self.write_back();
        let mut fs = self.fs.write();
        if !fs.writable() {
            return written.map(drop);
        }
        // A commit flushes the disk after the data; with nothing to
        // commit, the data still needs a flush of its own to be durable.
        let flushed = match written {
            Ok(true) if fs.pending_blocks() == 0 => self.device.flush(),
            Ok(_) => Ok(()),
            Err(err) => Err(err),
        };
        let committed = fs.commit().map_err(report);
        flushed.and(committed)
    }

    /// Commits when the transaction nears what the journal holds. Called
    /// with no lock held, after a change.
    fn after_change(&self) {
        let full = {
            let fs = self.fs.read();
            fs.pending_blocks() > fs.transaction_limit()
        };
        if full {
            let _ = self.commit();
        }
    }

    /// Holds back a writer while dirty pages pass a fifth of the memory
    /// they could take, free memory and themselves, by having it write
    /// them, and wakes the flusher past a tenth. Dirty pages cannot be
    /// dropped for room, so memory that programs hold does not count.
    fn throttle(&self) {
        let free = (crate::mm::stats().free_bytes / PAGE) as usize;
        let dirty = DIRTY.load(Ordering::Relaxed);
        let dirtyable = free + dirty;
        if dirty > dirtyable / 5 {
            let _ = self.commit();
        } else if dirty > dirtyable / 10 {
            self.kick();
        }
        make_room();
    }

    /// Writes the dirty pages of every file to their blocks and waits for
    /// the disk; returns whether it wrote any. The caller holds `changes`
    /// for writing.
    fn write_back(&self) -> Result<bool, Errno> {
        let nodes: Vec<Arc<Node>> = core::mem::take(&mut *self.dirty.lock())
            .into_values()
            .collect();
        if nodes.is_empty() {
            return Ok(false);
        }
        let fs = self.fs.read();
        let mut batch = Batch::new(&self.device);
        let mut held = Vec::new();
        let mut cleaned = 0;
        let mut result = Ok(());
        for node in &nodes {
            let indexes = core::mem::take(&mut *node.dirty.lock());
            if indexes.is_empty() {
                continue;
            }
            cleaned += indexes.len();
            node.write_protect(&indexes);
            let raw = node.raw();
            let pages = raw.size.div_ceil(PAGE);
            for index in indexes {
                if index >= pages {
                    continue;
                }
                let Lookup::Ready(page) = node.pages.get(index) else {
                    continue;
                };
                let physical = match fs.map(&raw, index) {
                    Ok(mapping) => mapping.physical,
                    Err(err) => {
                        result = Err(report(err));
                        continue;
                    }
                };
                let Some(physical) = physical else {
                    continue;
                };
                let segment = Segment {
                    phys: page_address(&page, 0),
                    len: PAGE as u32,
                };
                if let Err(err) = batch.write(physical * PAGE / SECTOR_SIZE, segment) {
                    result = Err(err);
                    continue;
                }
                held.push(page);
            }
        }
        drop(fs);
        DIRTY.fetch_sub(cleaned, Ordering::Relaxed);
        let any = !held.is_empty();
        let written = batch.submit().wait();
        drop(held);
        if written.is_err() {
            kprintln!(
                "Epitaph ext4: writing file data to {} failed",
                self.device.name
            );
        }
        result.and(written).map(|()| any)
    }

    /// Frees the orphans that nothing holds any more.
    fn reap(&self) {
        let doomed: Vec<Arc<Node>> = {
            let mut orphans = self.orphans.lock();
            if orphans.is_empty() {
                return;
            }
            let mut nodes = self.nodes.lock();
            let mut dirty = self.dirty.lock();
            let doomed: Vec<u32> = orphans
                .iter()
                .copied()
                .filter(|ino| {
                    nodes.get(ino).is_some_and(|node| {
                        let holders = 1 + usize::from(dirty.contains_key(ino));
                        node.raw.lock().links == 0 && Arc::strong_count(node) == holders
                    })
                })
                .collect();
            for ino in &doomed {
                orphans.remove(ino);
            }
            doomed
                .iter()
                .filter_map(|ino| {
                    dirty.remove(ino);
                    nodes.remove(ino)
                })
                .collect()
        };
        if doomed.is_empty() {
            return;
        }
        let mut fs = self.fs.write();
        for node in doomed {
            node.forget_dirty();
            if let Err(err) = fs.release(node.ino, now()) {
                kprintln!("Epitaph ext4: freeing inode {} failed: {err}", node.ino);
            }
        }
    }

    /// The inode `ino` lost its last link: frees it at once if nothing
    /// holds it, else puts it on the orphan list for the flusher to free
    /// once nothing does.
    fn unlinked(&self, fs: &mut Filesystem<Source>, ino: u32) -> Result<(), Errno> {
        let in_use = {
            let nodes = self.nodes.lock();
            nodes.get(&ino).is_some_and(|node| {
                let holders = 1 + usize::from(self.dirty.lock().contains_key(&ino));
                Arc::strong_count(node) > holders
            })
        };
        if in_use {
            // The next commit frees it if nothing holds it by then.
            fs.orphan(ino).map_err(report)?;
            self.orphans.lock().insert(ino);
            return Ok(());
        }
        if let Some(node) = self.nodes.lock().remove(&ino) {
            self.dirty.lock().remove(&ino);
            node.forget_dirty();
        }
        fs.release(ino, now()).map_err(report)
    }

    /// Takes the newest copy of inode `ino` into its node, if one is
    /// cached.
    fn refresh(&self, fs: &Filesystem<Source>, ino: u32) {
        let node = self.nodes.lock().get(&ino).cloned();
        if let Some(node) = node {
            if let Ok(raw) = fs.unlinked_inode(ino) {
                *node.raw.lock() = raw;
            }
        }
    }

    /// Drops up to `want` clean pages no one holds or maps, of files
    /// first, then of the device. Takes no lock it would wait for and
    /// allocates nothing; see [`reclaim`].
    fn reclaim(&self, want: usize) -> usize {
        let Some(nodes) = self.nodes.try_lock() else {
            return 0;
        };
        let mut dropped = 0;
        for node in nodes.values() {
            if dropped >= want {
                return dropped;
            }
            dropped += node.pages.reclaim(want - dropped, &|index| {
                node.dirty
                    .try_lock()
                    .is_none_or(|dirty| dirty.contains(&index))
            });
        }
        drop(nodes);
        dropped + self.device.cache.reclaim(want.saturating_sub(dropped))
    }

    /// Stops the flusher, writes everything out, frees every unlinked
    /// inode and marks the disk cleanly unmounted.
    fn shut_down(&self) {
        self.stop.store(true, Ordering::Release);
        self.flusher.wake_all();
        if !self.read_only.load(Ordering::Relaxed) {
            if let Err(err) = self.commit() {
                kprintln!(
                    "Epitaph ext4: final commit of {} failed: {err:?}",
                    self.device.name
                );
            }
            let mut fs = self.fs.write();
            if let Err(err) = fs.unmount() {
                kprintln!(
                    "Epitaph ext4: unmounting {} failed: {err}",
                    self.device.name
                );
            }
        }
        self.read_only.store(true, Ordering::Relaxed);
        // The nodes hold the filesystem; letting them go breaks the cycle.
        let nodes = core::mem::take(&mut *self.nodes.lock());
        drop(nodes);
    }
}

/// Runs the flusher of `shared`: a commit every [`COMMIT_INTERVAL`] that
/// something changed, and whenever a writer kicks it.
fn flusher(shared: Arc<Shared>) {
    loop {
        let deadline = time::now() + COMMIT_INTERVAL;
        shared.flusher.wait_until_deadline(Some(deadline), || {
            (shared.kick.swap(false, Ordering::AcqRel) || shared.stop.load(Ordering::Acquire))
                .then_some(())
        });
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        if shared.read_only.load(Ordering::Relaxed) {
            continue;
        }
        if let Err(err) = shared.commit() {
            kprintln!(
                "Epitaph ext4: commit on {} failed: {err:?}",
                shared.device.name
            );
        }
    }
}

/// Frees memory when it runs low, so a cache page can be had: drops
/// clean pages no one maps until a sixteenth of memory is free.
fn make_room() {
    let stats = crate::mm::stats();
    if stats.free_bytes > stats.total_bytes / 32 {
        return;
    }
    let want = ((stats.total_bytes / 16).saturating_sub(stats.free_bytes) / PAGE) as usize;
    reclaim(want.max(256));
}

/// Drops up to about `want` clean cache pages no one maps, from every
/// mounted filesystem. Never waits for a lock, so it may run where an
/// allocation failed. Returns how many it dropped.
pub fn reclaim(want: usize) -> usize {
    let Some(mounted) = MOUNTED.try_lock() else {
        return 0;
    };
    let mut dropped = 0;
    for shared in mounted.iter().filter_map(|shared| shared.upgrade()) {
        if dropped >= want {
            break;
        }
        dropped += shared.reclaim(want - dropped);
    }
    dropped
}

/// Commits every mounted filesystem, as `sync` asks.
pub fn sync_all() {
    let mounted: Vec<Arc<Shared>> = MOUNTED.lock().iter().filter_map(Weak::upgrade).collect();
    for shared in mounted {
        let _ = shared.commit();
    }
}

pub struct Ext4Fs {
    shared: Arc<Shared>,
    root: Arc<Node>,
}

/// Mounts the ext4 filesystem on `device`. A read-write mount needs a
/// writable disk (`EROFS`) and 4 KiB blocks (`EINVAL`), replays the
/// journal and frees what the orphan list holds. A read-only mount of a
/// writable disk that needs recovery replays the journal too, as Linux
/// does; on a read-only disk it reads what is there. The same device
/// mounted again is the same filesystem. A filesystem that does not fit
/// its device, or uses a feature the crate does not have, fails with
/// `EINVAL` and says why.
pub fn mount(
    device: Arc<BlockDevice>,
    source: String,
    read_only: bool,
) -> Result<Arc<Ext4Fs>, Errno> {
    let _one = MOUNTING.lock();
    let existing = {
        let mut mounted = MOUNTED.lock();
        mounted.retain(|shared| shared.strong_count() > 0);
        mounted.iter().filter_map(Weak::upgrade).find(|shared| {
            Arc::ptr_eq(&shared.device, &device) && shared.mounts.load(Ordering::Relaxed) > 0
        })
    };
    if let Some(shared) = existing {
        if shared.read_only.load(Ordering::Relaxed) != read_only {
            return Err(Errno::EBUSY);
        }
        shared.mounts.fetch_add(1, Ordering::Relaxed);
        let root = Node::get(&shared, 2)?;
        return Ok(Arc::new(Ext4Fs { shared, root }));
    }
    if !read_only && device.read_only() {
        return Err(Errno::EROFS);
    }
    let source_of = || Source {
        device: device.clone(),
    };
    let opened = Filesystem::open(source_of(), Options { read_only: true }).map_err(report)?;
    let stats = opened.stats();
    let bytes = stats.blocks.checked_mul(u64::from(stats.block_size));
    if bytes.is_none_or(|bytes| bytes > device.bytes()) {
        kprintln!(
            "Epitaph ext4: {} blocks of {} bytes do not fit {}",
            stats.blocks,
            stats.block_size,
            device.name
        );
        return Err(Errno::EINVAL);
    }
    let fs = if !read_only || (opened.needs_recovery() && !device.read_only()) {
        if stats.block_size != PAGE_SIZE as u32 && !read_only {
            kprintln!(
                "Epitaph ext4: {} has {}-byte blocks; only 4096-byte blocks mount read-write",
                device.name,
                stats.block_size
            );
            return Err(Errno::EINVAL);
        }
        drop(opened);
        let mut fs = Filesystem::mount(source_of(), now()).map_err(report)?;
        if read_only {
            fs.unmount().map_err(report)?;
        }
        fs
    } else {
        if opened.needs_recovery() {
            kprintln!(
                "Epitaph ext4: {} needs journal recovery; reading it as it is on disk",
                device.name
            );
        }
        opened
    };
    let shared = Arc::new(Shared {
        fs: RwLock::new(fs),
        device,
        nodes: IrqSpinLock::new(BTreeMap::new()),
        source,
        read_only: AtomicBool::new(read_only),
        changes: RwLock::new(()),
        committing: Mutex::new(()),
        dirty: IrqSpinLock::new(BTreeMap::new()),
        orphans: IrqSpinLock::new(BTreeSet::new()),
        kick: AtomicBool::new(false),
        flusher: sched::WaitQueue::new(),
        stop: AtomicBool::new(false),
        mounts: AtomicUsize::new(1),
    });
    let root = Node::get(&shared, 2)?;
    if root.raw().file_type() != ext4::FileType::Directory {
        kprintln!("Epitaph ext4: the root is not a directory");
        return Err(Errno::EUCLEAN);
    }
    let thread = shared.clone();
    if sched::spawn("ext4-flush", move || flusher(thread)).is_err() {
        return Err(Errno::ENOMEM);
    }
    MOUNTED.lock().push(Arc::downgrade(&shared));
    Ok(Arc::new(Ext4Fs { shared, root }))
}

impl FileSystem for Ext4Fs {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn dev(&self) -> Dev {
        self.shared.device.dev
    }

    fn name(&self) -> &'static str {
        "ext4"
    }

    fn source(&self) -> Option<String> {
        Some(self.shared.source.clone())
    }

    fn read_only(&self) -> bool {
        self.shared.read_only.load(Ordering::Relaxed)
    }

    fn stats(&self) -> Option<FsStats> {
        let stats = self.shared.fs.read().stats();
        let half = |at: usize| u64::from_le_bytes(stats.uuid[at..at + 8].try_into().unwrap());
        let fsid = half(0) ^ half(8);
        Some(FsStats {
            magic: EXT4_SUPER_MAGIC,
            block_size: u64::from(stats.block_size),
            blocks: stats.blocks,
            free_blocks: stats.free_blocks,
            available_blocks: stats.free_blocks.saturating_sub(stats.reserved_blocks),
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
            let (unused, used): (Vec<_>, Vec<_>) = all.into_values().partition(|node| {
                Arc::strong_count(node) == 1 && node.ino != 2 && node.raw.lock().links != 0
            });
            nodes.extend(used.iter().map(|node| (node.ino, node.clone())));
            (unused, used)
        };
        let dropped = unused.iter().map(|node| node.pages.len()).sum::<usize>();
        drop(unused);
        dropped + used.iter().map(|node| node.drop_clean()).sum::<usize>()
    }

    fn sync(&self) -> vfs::Result<()> {
        self.shared.commit()
    }

    fn remount(&self, read_only: bool) -> vfs::Result<()> {
        let shared = &self.shared;
        if read_only == shared.read_only.load(Ordering::Relaxed) {
            return Ok(());
        }
        if read_only {
            shared.commit()?;
            let mut fs = shared.fs.write();
            shared.read_only.store(true, Ordering::Relaxed);
            if fs.writable() {
                fs.unmount().map_err(report)?;
            }
            return Ok(());
        }
        if shared.device.read_only() {
            return Err(Errno::EROFS);
        }
        let mut fs = shared.fs.write();
        if !fs.writable() {
            if fs.block_size() != PAGE_SIZE as u32 {
                return Err(Errno::EINVAL);
            }
            *fs = Filesystem::mount(
                Source {
                    device: shared.device.clone(),
                },
                now(),
            )
            .map_err(report)?;
        }
        shared.read_only.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn unmounted(&self) {
        if self.shared.mounts.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.shared.shut_down();
        }
    }
}

/// Where a sequential reader of a file is, to size its read-ahead.
#[derive(Default)]
struct Readahead {
    /// The page after the last one read.
    next: u64,
    /// The pages the next read-ahead takes; 0 before a sequential run.
    window: u64,
    /// The end of what read-ahead has started.
    frontier: u64,
}

struct Node {
    shared: Arc<Shared>,
    ino: u32,
    /// The inode as the running transaction has it.
    raw: IrqSpinLock<ext4::Inode>,
    pages: Pages,
    /// Pages changed since the disk had them.
    dirty: IrqSpinLock<BTreeSet<u64>>,
    readahead: IrqSpinLock<Readahead>,
    /// The names this directory was asked for: the inode each names, or
    /// `None` for a name it does not have.
    names: IrqSpinLock<BTreeMap<Vec<u8>, Option<u32>>>,
    /// Serializes the changes to the file's data and size.
    io: Mutex<()>,
    /// Shared mappings that may store to the file.
    writable_maps: AtomicUsize,
    me: Weak<Node>,
}

impl Node {
    /// Inode `ino`, the one already in use if there is one.
    fn get(shared: &Arc<Shared>, ino: u32) -> Result<Arc<Node>, Errno> {
        if let Some(node) = shared.nodes.lock().get(&ino) {
            return Ok(node.clone());
        }
        let raw = shared.fs.read().inode(ino).map_err(report)?;
        Ok(Node::insert(shared, raw))
    }

    /// The node of `raw`, made from it unless one is cached.
    fn insert(shared: &Arc<Shared>, raw: ext4::Inode) -> Arc<Node> {
        let mut nodes = shared.nodes.lock();
        if let Some(node) = nodes.get(&raw.ino) {
            return node.clone();
        }
        let ino = raw.ino;
        let node = Arc::new_cyclic(|me| Node {
            shared: shared.clone(),
            ino,
            raw: IrqSpinLock::new(raw),
            pages: Pages::new(),
            dirty: IrqSpinLock::new(BTreeSet::new()),
            readahead: IrqSpinLock::new(Readahead::default()),
            names: IrqSpinLock::new(BTreeMap::new()),
            io: Mutex::new(()),
            writable_maps: AtomicUsize::new(0),
            me: me.clone(),
        });
        nodes.insert(ino, node.clone());
        node
    }

    fn raw(&self) -> ext4::Inode {
        self.raw.lock().clone()
    }

    fn size(&self) -> u64 {
        self.raw.lock().size
    }

    fn file_pages(&self) -> u64 {
        self.size().div_ceil(PAGE)
    }

    fn is_dir(&self) -> bool {
        self.raw.lock().file_type() == ext4::FileType::Directory
    }

    fn dir(&self) -> Result<(), Errno> {
        match self.is_dir() {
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

    /// Counts page `index` as changed since the disk had it.
    fn mark_dirty(&self, index: u64) {
        if self.dirty.lock().insert(index) {
            DIRTY.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(me) = self.me.upgrade() {
            self.shared.dirty.lock().entry(self.ino).or_insert(me);
        }
    }

    /// Forgets the dirty pages from `first` on, which a truncate cut.
    fn forget_dirty_from(&self, first: u64) {
        let mut dirty = self.dirty.lock();
        let gone = dirty.split_off(&first);
        DIRTY.fetch_sub(gone.len(), Ordering::Relaxed);
    }

    fn forget_dirty(&self) {
        self.forget_dirty_from(0);
    }

    /// Drops every clean page no one holds or maps; returns how many.
    fn drop_clean(&self) -> usize {
        let keep = |index| self.dirty.lock().contains(&index);
        self.pages.reclaim(usize::MAX, &keep)
    }

    /// Maps the pages of `indexes` read-only in every shared mapping, so
    /// a store after writeback cleaned them faults and marks them dirty
    /// again.
    fn write_protect(&self, indexes: &BTreeSet<u64>) {
        if self.writable_maps.load(Ordering::Acquire) == 0 {
            return;
        }
        let Some(me) = self.me.upgrade() else {
            return;
        };
        let inode: Arc<dyn Inode> = me;
        process::for_each_mm(|mm| mm.with(|space| space.write_protect_file(&inode, indexes)));
    }

    /// Starts reading the pages of `range` the cache does not hold, and
    /// returns without waiting. Holes stay zero, and the part of a page
    /// past the end of the file too. A page whose blocks cannot be found
    /// ends the range there; that is an error only for the first page.
    fn load(&self, range: Range<u64>) -> Result<(), Errno> {
        let range = range.start..range.end.min(self.file_pages());
        if range.is_empty() {
            return Ok(());
        }
        make_room();
        let raw = self.raw();
        let device = &self.shared.device;
        let fs = self.shared.fs.read();
        let mut batch = Batch::new(device);
        let done = batch.completion();
        let block_size = u64::from(fs.block_size());
        let blocks_per_page = PAGE / block_size;
        let file_blocks = raw.size.div_ceil(block_size);
        // The last mapping found: logical start, physical start, length.
        let mut run: Option<(u64, Option<u64>, u64)> = None;
        for index in range.clone() {
            if !matches!(self.pages.get(index), Lookup::Absent) {
                continue;
            }
            if raw.is_inline() {
                // Inline data fits in the inode, so in page 0.
                let page = Arc::new(Page::new()?);
                let len = (raw.size as usize).min(PAGE_SIZE);
                // SAFETY: the page is new and no one else sees it yet.
                let bytes = unsafe { core::slice::from_raw_parts_mut(page.as_ptr(), len) };
                fs.read_inline(&raw, 0, bytes).map_err(report)?;
                self.pages.insert(index, page);
                continue;
            }
            // The disk fills the page but for holes, zeroed below.
            let page = Arc::new(Page::uninit()?);
            if !self.pages.begin(index, &page, &done) {
                continue;
            }
            let first = index * blocks_per_page;
            for at in 0..blocks_per_page as usize {
                let block = first + at as u64;
                let zero = || {
                    // SAFETY: the block lies inside the page, which only
                    // this load writes until it is ready.
                    unsafe {
                        core::ptr::write_bytes(
                            page.as_ptr().add(at * block_size as usize),
                            0,
                            block_size as usize,
                        )
                    }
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
                                true => Err(report(err)),
                                false => Ok(()),
                            };
                        }
                    },
                };
                let Some(physical) = physical else {
                    zero();
                    continue;
                };
                let segment = Segment {
                    phys: page_address(&page, at * block_size as usize),
                    len: block_size as u32,
                };
                if let Err(err) = batch.read(physical * block_size / SECTOR_SIZE, segment) {
                    kprintln!(
                        "Epitaph ext4: inode {} maps block {physical} past the device",
                        raw.ino
                    );
                    self.pages.abandon(index, &done);
                    batch.submit();
                    return match index == range.start {
                        true => Err(err),
                        false => Ok(()),
                    };
                }
            }
        }
        batch.submit();
        Ok(())
    }

    /// The page at `index`, read with the pages of `ahead` the cache does
    /// not hold if it is missing. `ENXIO` past the end of the file.
    fn page(&self, index: u64, ahead: Range<u64>) -> Result<Arc<Page>, Errno> {
        loop {
            match self.pages.get(index) {
                Lookup::Ready(page) => return Ok(page),
                Lookup::Loading(page, done) => return self.pages.wait(index, page, &done),
                Lookup::Absent if index >= self.file_pages() => return Err(Errno::ENXIO),
                Lookup::Absent => self.load(index..ahead.end.max(index + 1))?,
            }
        }
    }

    /// The read-ahead for a read of pages `first..=last`: the range to read
    /// and wait for, and the range to start reading without waiting.
    fn plan(&self, first: u64, last: u64) -> (Range<u64>, Option<Range<u64>>) {
        let mut ra = self.readahead.lock();
        let sequential = first == ra.next || (first == 0 && ra.next == 0);
        ra.next = last + 1;
        if !sequential {
            ra.window = 0;
            ra.frontier = 0;
            return (first..last + 1, None);
        }
        if ra.window == 0 {
            ra.window = WINDOW_FIRST.max(last + 1 - first);
            ra.frontier = first + ra.window;
            return (first..ra.frontier, None);
        }
        // Keep a window in flight beyond the pages this read needs.
        if ra.frontier < last + 1 + ra.window {
            let start = ra.frontier.max(last + 1);
            ra.frontier = start + ra.window;
            let ahead = start..ra.frontier;
            ra.window = (ra.window * 2).min(WINDOW_MAX);
            return (first..last + 1, Some(ahead));
        }
        (first..last + 1, None)
    }

    /// Reads up to `len` bytes at `offset`, handing `sink` each page's
    /// piece straight from the page, with no lock held.
    fn read_pieces(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        self.data()?;
        let size = self.size();
        if offset >= size || len == 0 {
            return Ok(0);
        }
        let len = len.min((size - offset) as usize);
        let (first, last) = (offset / PAGE, (offset + len as u64 - 1) / PAGE);
        let (wanted, ahead) = self.plan(first, last);
        if let Some(ahead) = ahead {
            // A page read ahead that fails fails its own reader later.
            let _ = self.load(ahead);
        }
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let (index, within) = (at / PAGE, (at % PAGE) as usize);
            let chunk = (PAGE_SIZE - within).min(len - done);
            let piece = self.page(index, wanted.clone()).and_then(|page| {
                // SAFETY: the range lies inside the page, which the Arc
                // keeps alive. A writer may store into it meanwhile; the
                // reader sees the old bytes or the new, as on Linux.
                let piece =
                    unsafe { core::slice::from_raw_parts(page.as_ptr().add(within), chunk) };
                sink(piece)
            });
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

    fn data(&self) -> Result<(), Errno> {
        match self.raw.lock().file_type() {
            ext4::FileType::Regular => Ok(()),
            ext4::FileType::Directory => Err(Errno::EISDIR),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Moves inline data out of the inode into a block of its own, so the
    /// file can grow past what the inode holds. The data goes to page 0,
    /// dirty, which the next commit writes before the metadata that names
    /// its block. The caller holds `changes` for reading.
    fn uninline(&self) -> Result<(), Errno> {
        if !self.raw.lock().is_inline() {
            return Ok(());
        }
        let mut fs = self.shared.fs.write();
        if let Some((_, bytes)) = fs.uninline(self.ino, now()).map_err(report)? {
            self.pages.remove(0..1);
            let page = Arc::new(Page::new()?);
            // SAFETY: the page is new and no one else sees it yet.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), page.as_ptr(), PAGE_SIZE);
            }
            self.pages.insert(0, page);
            self.mark_dirty(0);
        }
        *self.raw.lock() = fs.unlinked_inode(self.ino).map_err(report)?;
        Ok(())
    }

    /// Zeroes file bytes `start..end`, which lie in one page, in the page
    /// cache, reading the page first if the disk has it. A page the
    /// change dirties is written back like any other.
    fn zero_in_page(&self, start: u64, end: u64) -> Result<(), Errno> {
        let index = start / PAGE;
        if start >= end || index >= self.file_pages() {
            return Ok(());
        }
        let page = self.page(index, index..index + 1)?;
        // SAFETY: the range lies inside the page, which the Arc keeps alive.
        unsafe {
            core::ptr::write_bytes(
                page.as_ptr().add((start % PAGE) as usize),
                0,
                (end - start) as usize,
            );
        }
        let raw = self.raw();
        let mapped = self
            .shared
            .fs
            .read()
            .map(&raw, index)
            .map_err(report)?
            .physical
            .is_some();
        if mapped {
            self.mark_dirty(index);
        }
        Ok(())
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
            let mut dirty = self.dirty.lock();
            let doomed: Vec<u64> = dirty.range(first_whole..end_whole).copied().collect();
            for index in &doomed {
                dirty.remove(index);
            }
            DIRTY.fetch_sub(doomed.len(), Ordering::Relaxed);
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
    /// The caller holds `io`.
    fn truncate(&self, size: u64, now: ext4::Time) -> Result<(), Errno> {
        if size > MAX_FILE {
            return Err(Errno::EFBIG);
        }
        let _changes = self.shared.changes.read();
        let old = self.size();
        let inline = self.raw.lock().is_inline();
        if inline {
            let truncated = self.shared.fs.write().truncate(self.ino, size, now);
            match truncated {
                Ok(raw) => {
                    *self.raw.lock() = raw;
                    self.pages.remove(0..1);
                    return Ok(());
                }
                Err(Error::FileTooBig) => self.uninline()?,
                Err(err) => return Err(report(err)),
            }
        }
        let edge = old.min(size);
        if !edge.is_multiple_of(PAGE) && edge < old {
            self.zero_in_page(edge, edge.next_multiple_of(PAGE))?;
        }
        if size < old {
            let first = size.div_ceil(PAGE);
            self.pages.remove(first..u64::MAX);
            self.forget_dirty_from(first);
        }
        let raw = self
            .shared
            .fs
            .write()
            .truncate(self.ino, size, now)
            .map_err(report)?;
        *self.raw.lock() = raw;
        Ok(())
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

impl Inode for Node {
    fn metadata(&self) -> Metadata {
        let raw = self.raw.lock();
        let mut blocks = raw.blocks;
        // Linux counts inline data as allocated storage too.
        if raw.is_inline() {
            blocks += raw.size.div_ceil(512);
        }
        Metadata {
            ino: u64::from(raw.ino),
            file_type: file_type(raw.file_type()),
            perm: raw.perm(),
            nlink: u32::from(raw.links),
            uid: raw.uid,
            gid: raw.gid,
            rdev: Dev::new(raw.rdev.0, raw.rdev.1),
            size: raw.size,
            blocks,
            atime: timespec(raw.atime),
            mtime: timespec(raw.mtime),
            ctime: timespec(raw.ctime),
        }
    }

    fn setattr(&self, attr: &SetAttr) -> vfs::Result<()> {
        self.shared.writable()?;
        let now = now();
        if let Some(size) = attr.size {
            self.data()?;
            let _io = self.io.lock();
            self.truncate(size, now)?;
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
            let raw = self
                .shared
                .fs
                .write()
                .set_attr(self.ino, change, now)
                .map_err(report)?;
            *self.raw.lock() = raw;
        }
        self.shared.after_change();
        Ok(())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> vfs::Result<usize> {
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
        self.read_pieces(offset, len, sink)
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> vfs::Result<(usize, u64)> {
        self.data()?;
        self.shared.writable()?;
        self.shared.throttle();
        let io = self.io.lock();
        let offset = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => self.size(),
        };
        if buf.is_empty() {
            return Ok((0, offset));
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .filter(|&end| end <= MAX_FILE)
            .ok_or(Errno::EFBIG)?;
        {
            let _changes = self.shared.changes.read();
            self.uninline()?;
            let old_size = self.size();
            let (first, last) = (offset / PAGE, (end - 1) / PAGE);
            // The pages go into the cache before the size covers them, so
            // a reader never reads a block given room but not yet written.
            let mut pages = Vec::with_capacity((last + 1 - first) as usize);
            for index in first..=last {
                let start = index * PAGE;
                let whole = offset <= start && start + PAGE <= end;
                let page = if whole || start >= old_size {
                    self.pages.get_or_zero(index)?
                } else {
                    self.page(index, index..last + 1)?
                };
                pages.push(page);
            }
            let now = now();
            {
                let mut fs = self.shared.fs.write();
                fs.allocate(self.ino, first, last + 1 - first, end.max(old_size))
                    .map_err(report)?;
                let change = ext4::Attr {
                    mtime: Some(now),
                    ..Default::default()
                };
                *self.raw.lock() = fs.set_attr(self.ino, change, now).map_err(report)?;
            }
            for (page, index) in pages.iter().zip(first..) {
                let start = index * PAGE;
                let from = offset.max(start);
                let to = end.min(start + PAGE);
                let bytes = &buf[(from - offset) as usize..(to - offset) as usize];
                // SAFETY: the range lies inside the page, which the Arc
                // keeps alive. Readers see the old bytes or the new.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        page.as_ptr().add((from - start) as usize),
                        bytes.len(),
                    );
                }
                self.mark_dirty(index);
            }
        }
        drop(io);
        self.shared.after_change();
        Ok((buf.len(), end))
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
        self.pages.with_ready(index, |page| match page {
            Some(page) => {
                visit(Some(page));
                Ok(())
            }
            None => Err(Errno::EAGAIN),
        })
    }

    fn load_page(&self, index: u64) -> vfs::Result<()> {
        self.data()?;
        if index >= self.file_pages() {
            return Err(Errno::ENXIO);
        }
        let start = index & !(FAULT_CLUSTER - 1);
        self.page(index, start..start + FAULT_CLUSTER).map(drop)
    }

    fn with_pages(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) -> vfs::Result<()> {
        self.data()?;
        let range = range.start..range.end.min(self.file_pages());
        self.pages.each_ready(range, visit);
        Ok(())
    }

    fn map_writable(&self) -> vfs::Result<()> {
        self.writable_maps.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn unmap_writable(&self) {
        self.writable_maps.fetch_sub(1, Ordering::AcqRel);
    }

    fn tracks_writes(&self) -> bool {
        true
    }

    fn page_writable(&self, index: u64) -> bool {
        self.dirty.lock().contains(&index)
    }

    fn page_mkwrite(&self, index: u64) -> vfs::Result<()> {
        self.data()?;
        self.shared.writable()?;
        self.shared.throttle();
        {
            let _io = self.io.lock();
            let _changes = self.shared.changes.read();
            if index >= self.file_pages() {
                return Err(Errno::ENXIO);
            }
            self.uninline()?;
            let page = self.page(index, index..index + 1)?;
            let now = now();
            {
                let mut fs = self.shared.fs.write();
                let size = self.size();
                fs.allocate(self.ino, index, 1, size).map_err(report)?;
                let change = ext4::Attr {
                    mtime: Some(now),
                    ..Default::default()
                };
                *self.raw.lock() = fs.set_attr(self.ino, change, now).map_err(report)?;
            }
            self.mark_dirty(index);
            drop(page);
        }
        self.shared.after_change();
        Ok(())
    }

    fn fsync(&self, _datasync: bool) -> vfs::Result<()> {
        self.shared.commit()
    }

    fn fallocate(&self, mode: u32, offset: u64, len: u64) -> vfs::Result<()> {
        self.data()?;
        self.shared.writable()?;
        let end = offset
            .checked_add(len)
            .filter(|&end| end <= MAX_FILE)
            .ok_or(Errno::EFBIG)?;
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let keep_size = mode & FALLOC_FL_KEEP_SIZE != 0;
        let now = now();
        {
            let _io = self.io.lock();
            let _changes = self.shared.changes.read();
            self.uninline()?;
            let raw = match mode & !FALLOC_FL_KEEP_SIZE {
                0 => self
                    .shared
                    .fs
                    .write()
                    .fallocate(self.ino, offset, len, keep_size, now),
                FALLOC_FL_PUNCH_HOLE if keep_size => {
                    self.zero_range(offset, end.min(self.size()))?;
                    self.shared.fs.write().punch(self.ino, offset, len, now)
                }
                FALLOC_FL_ZERO_RANGE => {
                    self.zero_range(offset, end.min(self.size()))?;
                    let mut fs = self.shared.fs.write();
                    // Whole blocks become unwritten, which read as zeros.
                    let first = offset.next_multiple_of(PAGE);
                    let last = end / PAGE * PAGE;
                    if first < last {
                        fs.punch(self.ino, first, last - first, now)
                            .map_err(report)?;
                    }
                    fs.fallocate(self.ino, offset, len, keep_size, now)
                }
                _ => return Err(Errno::EOPNOTSUPP),
            };
            *self.raw.lock() = raw.map_err(report)?;
        }
        self.shared.after_change();
        Ok(())
    }

    fn lookup(&self, name: &[u8]) -> vfs::Result<Arc<dyn Inode>> {
        self.dir()?;
        let cached = self.names.lock().get(name).copied();
        let ino = match cached {
            Some(ino) => ino,
            None => {
                let raw = self.raw();
                let ino = self
                    .shared
                    .fs
                    .read()
                    .lookup(&raw, name)
                    .map_err(report)?
                    .map(|entry| entry.ino);
                self.names.lock().insert(name.to_vec(), ino);
                ino
            }
        };
        let ino = ino.ok_or(Errno::ENOENT)?;
        Ok(Node::get(&self.shared, ino)?)
    }

    fn create(&self, name: &[u8], node: NewNode<'_>) -> vfs::Result<Arc<dyn Inode>> {
        self.dir()?;
        self.shared.writable()?;
        let kind = match node.kind {
            vfs::NodeKind::Regular => ext4::NodeKind::Regular,
            vfs::NodeKind::Directory => ext4::NodeKind::Directory,
            vfs::NodeKind::Symlink { target } => ext4::NodeKind::Symlink(target),
            vfs::NodeKind::CharDevice(dev) => ext4::NodeKind::CharDevice(dev.major, dev.minor),
            vfs::NodeKind::BlockDevice(dev) => ext4::NodeKind::BlockDevice(dev.major, dev.minor),
            vfs::NodeKind::Fifo => ext4::NodeKind::Fifo,
            vfs::NodeKind::Socket => ext4::NodeKind::Socket,
        };
        let new = ext4::NewNode {
            kind,
            perm: node.perm as u16,
            uid: node.uid,
            gid: node.gid,
        };
        let raw = {
            let mut fs = self.shared.fs.write();
            let raw = fs.create(self.ino, name, new, now()).map_err(report)?;
            self.shared.refresh(&fs, self.ino);
            raw
        };
        self.names.lock().insert(name.to_vec(), Some(raw.ino));
        let child = Node::insert(&self.shared, raw);
        self.shared.after_change();
        Ok(child)
    }

    fn link(&self, name: &[u8], inode: &Arc<dyn Inode>) -> vfs::Result<()> {
        self.dir()?;
        self.shared.writable()?;
        let target = self.of(inode)?;
        {
            let mut fs = self.shared.fs.write();
            let raw = fs.link(self.ino, name, target.ino, now()).map_err(report)?;
            *target.raw.lock() = raw;
            self.shared.refresh(&fs, self.ino);
        }
        self.names.lock().insert(name.to_vec(), Some(target.ino));
        self.shared.after_change();
        Ok(())
    }

    fn unlink(&self, name: &[u8]) -> vfs::Result<()> {
        self.dir()?;
        self.shared.writable()?;
        {
            let mut fs = self.shared.fs.write();
            let child = fs.unlink(self.ino, name, now()).map_err(report)?;
            self.shared.refresh(&fs, self.ino);
            self.shared.refresh(&fs, child.ino);
            self.names.lock().insert(name.to_vec(), None);
            if child.links == 0 {
                self.shared.unlinked(&mut fs, child.ino)?;
            }
        }
        self.shared.after_change();
        Ok(())
    }

    fn rmdir(&self, name: &[u8]) -> vfs::Result<()> {
        self.dir()?;
        self.shared.writable()?;
        {
            let mut fs = self.shared.fs.write();
            let child = fs.rmdir(self.ino, name, now()).map_err(report)?;
            self.shared.refresh(&fs, self.ino);
            self.shared.refresh(&fs, child.ino);
            self.names.lock().insert(name.to_vec(), None);
            self.shared.unlinked(&mut fs, child.ino)?;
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
        self.dir()?;
        self.shared.writable()?;
        let target = self.of(new_dir)?;
        target.dir()?;
        let how = match mode {
            RenameMode::Replace => ext4::Rename::Replace,
            RenameMode::NoReplace => ext4::Rename::NoReplace,
            RenameMode::Exchange => ext4::Rename::Exchange,
        };
        {
            let mut fs = self.shared.fs.write();
            let moved = fs
                .lookup(&self.raw(), old_name)
                .map_err(report)?
                .ok_or(Errno::ENOENT)?
                .ino;
            let other = fs
                .lookup(&target.raw(), new_name)
                .map_err(report)?
                .map(|entry| entry.ino);
            let replaced = fs
                .rename(self.ino, old_name, target.ino, new_name, how, now())
                .map_err(report)?;
            for ino in [Some(self.ino), Some(target.ino), Some(moved), other]
                .into_iter()
                .flatten()
            {
                self.shared.refresh(&fs, ino);
            }
            let left = match mode {
                RenameMode::Exchange => other,
                _ => None,
            };
            if other != Some(moved) {
                self.names.lock().insert(old_name.to_vec(), left);
                target.names.lock().insert(new_name.to_vec(), Some(moved));
            }
            if let Some(victim) = replaced.filter(|victim| victim.links == 0) {
                self.shared.unlinked(&mut fs, victim.ino)?;
            }
        }
        self.shared.after_change();
        Ok(())
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> vfs::Result<()> {
        let raw = self.raw();
        self.shared
            .fs
            .read()
            .read_dir(&raw, cookie, &mut |entry| {
                emit(DirEntry {
                    ino: u64::from(entry.ino),
                    file_type: file_type(entry.file_type),
                    name: entry.name,
                    next: entry.next,
                })
            })
            .map_err(report)
    }

    fn readlink(&self) -> vfs::Result<Vec<u8>> {
        let raw = self.raw();
        if raw.file_type() != ext4::FileType::Symlink {
            return Err(Errno::EINVAL);
        }
        self.shared.fs.read().read_link(&raw).map_err(report)
    }

    fn getxattr(&self, name: &[u8]) -> vfs::Result<Vec<u8>> {
        let raw = self.raw();
        let xattrs = self.shared.fs.read().xattrs(&raw).map_err(report)?;
        xattrs
            .into_iter()
            .find(|xattr| xattr.name == name)
            .map(|xattr| xattr.value)
            .ok_or(Errno::ENODATA)
    }

    fn listxattr(&self) -> vfs::Result<Vec<u8>> {
        let raw = self.raw();
        let xattrs = self.shared.fs.read().xattrs(&raw).map_err(report)?;
        let mut names = Vec::new();
        for xattr in xattrs {
            names.extend_from_slice(&xattr.name);
            names.push(0);
        }
        Ok(names)
    }

    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> vfs::Result<()> {
        self.shared.writable()?;
        let how = match flags {
            0 => ext4::XattrSet::Any,
            XATTR_CREATE => ext4::XattrSet::Create,
            XATTR_REPLACE => ext4::XattrSet::Replace,
            _ => return Err(Errno::EINVAL),
        };
        {
            let mut fs = self.shared.fs.write();
            match fs.set_xattr(self.ino, name, value, how, now()) {
                Ok(()) => {}
                Err(Error::NotFound) => return Err(Errno::ENODATA),
                Err(Error::NameTooLong) => return Err(Errno::ERANGE),
                Err(err) => return Err(report(err)),
            }
            self.shared.refresh(&fs, self.ino);
        }
        self.shared.after_change();
        Ok(())
    }

    fn removexattr(&self, name: &[u8]) -> vfs::Result<()> {
        self.shared.writable()?;
        {
            let mut fs = self.shared.fs.write();
            match fs.remove_xattr(self.ino, name, now()) {
                Ok(()) => {}
                Err(Error::NotFound) => return Err(Errno::ENODATA),
                Err(err) => return Err(report(err)),
            }
            self.shared.refresh(&fs, self.ino);
        }
        self.shared.after_change();
        Ok(())
    }
}
