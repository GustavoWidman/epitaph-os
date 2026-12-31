//! Cairn on a block device: the `cairn` crate behind the VFS's inodes.
//!
//! The crate keeps the tree of a volume in memory, of which all trees
//! together get a quarter at most, and has no locks, so every
//! change takes the volume's lock and none waits for the disk under it. A
//! checkpoint has the volume twice for a moment, and writes and flushes in
//! between. Only who needs what it is about to set free waits for that with
//! the lock. Who writes data waits before that for the disk to catch
//! up. Reading takes the lock shared, for as long as it takes
//! to find where the blocks are. What programs use again comes from the
//! names, inodes and pages that are kept outside of it.
//!
//! A `write` copies into the file's pages, marks them dirty and sets the
//! size and time in memory. Each page that has no blocks yet is promised
//! one, so a write fails with `ENOSPC` at once when the volume is full.
//! Writeback hands the dirty pages to the crate, which gives them new blocks
//! and sends them to the disk, or keeps small writes for the log. The pages
//! stay until the disk has the data. A read checks each page against the
//! checksum that the volume has of it before anybody sees the page.
//!
//! `fsync` writes back its own file, then sends the changes of all files so
//! far to the log under the volume's lock, and flushes the disk without it.
//! Those who ask meanwhile wait for one flush together. The flusher thread
//! writes every dirty file back and does the same every 5 s, and takes a
//! checkpoint when the last is 30 s old. When the volume holds much in memory
//! or in the log, another thread takes one, while programs go on with their
//! changes. Only at further limits do they wait for it, those that write much
//! data before the others.
//!
//! The first write or flush that the disk fails stops all writing, as only a
//! mount can tell what the disk has. What is in memory can still be read.
//!
//! An object whose last name goes while it is open becomes an orphan; the
//! flusher frees it once nothing holds it, and a mount for writing frees
//! those that a crash left.
//!
//! The order of the locks: `at_work`, a file's `io`, `walking`, a file's
//! `writeback`, `committing`, the volume, then the spinlocks. `trimming` comes
//! before the volume, and nobody takes it with another lock held.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::Bound,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use cairn::{Error, Promise, Volume};
use vfs::{
    dirty::Due, Dev, FileSystem, FsStats, Handle, Inode, LastWrites, NameLock, TrimRange,
    WriteErrors, PAGE_SIZE,
};

use super::{
    caches::{
        dirty_for_disks, dirty_thresholds, make_room, ForMemory, Inodes, Share, DIRTY_PERIODS,
    },
    clock::{self, Clock, Clocked, Forgettable, HasPages, Pieces, Table},
    mounts::{self, Found, Mount, Mounts, OnDisk},
};
use crate::{
    block::{filled::Filled, pages::Pages, BlockDevice, BlockFile},
    cgroup::memory::{Account, Choice, ForAll},
    log, sched,
    sync::{Mutex, RwLock, SpinLock, SpinLockGuard},
    time::{self, Instant},
};

mod disk;
mod file;
mod node;
pub mod rest;
pub mod resume;
mod shutdown;
mod trim;
mod volume;

#[cfg(feature = "ktest")]
pub(crate) use disk::CHECKPOINTS_LACK_MEMORY;
use disk::{Disk, Writes};
use node::{Node, Stamps};
use volume::{Shelf, Writer};

const PAGE: u64 = PAGE_SIZE as u64;
/// `f_type` of `statfs`, "CAIR".
const MAGIC: i64 = 0x4341_4952;
/// Files whose writeback is in flight at once.
const WRITEBACK_WAVE: usize = 64;
/// How long a change waits in memory before the flusher makes it durable, as
/// on ext4.
const COMMIT_INTERVAL: Duration = Duration::from_secs(5);
/// How old a checkpoint gets while there are changes.
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);
/// How many bytes of data a checkpoint may send to their blocks while nobody
/// else can commit. More go before it.
const MOST_AT_ONCE: usize = 1 << 20;
/// How often what came meanwhile goes before a checkpoint too.
const ROUNDS: usize = 4;
/// How long closing the filesystem waits for whoever holds an unlinked
/// inode to let go of it: the kernel holds one for a moment while it writes
/// files back or reclaims memory, a program for as long as it likes.
const ORPHAN_WAIT: Duration = Duration::from_secs(1);
/// How long an unmount waits for the memory that writing files back takes, as
/// what they have is lost after it.
const MEMORY_WAIT: Duration = Duration::from_secs(30);
/// With this many blocks free and nothing promised, a change of names need
/// not ask for room first.
const PLENTY: u64 = 4096;
/// `FILEID_INO64_GEN`: a handle of an inode number of 64 bits and its
/// generation. Cairn gives no number twice, so the generation is zero.
const INO64_GENERATION: i32 = 0x81;

/// Every mounted volume, for `sync` and reclaim.
static MOUNTED: SpinLock<Vec<Weak<Shared>>> = SpinLock::new(Vec::new());
/// One mount at a time, so a device mounted twice at once is one volume.
static MOUNTING: Mutex<()> = Mutex::new(());

fn errno(err: Error) -> Errno {
    match err {
        Error::Io => Errno::EIO,
        Error::Full => Errno::ENOSPC,
        Error::Corrupt => Errno::EUCLEAN,
        Error::Version | Error::Features(_) | Error::Short(_) => Errno::EINVAL,
        Error::Missing => Errno::ENOENT,
        Error::Exists => Errno::EEXIST,
        Error::Invalid => Errno::EINVAL,
        Error::TooLarge => Errno::EFBIG,
        Error::Memory => Errno::ENOMEM,
        Error::NotEmpty => Errno::ENOTEMPTY,
        // Whoever can get this one reads the leaf and tries again.
        Error::Absent(_) => Errno::EIO,
    }
}

/// The errno a crate error becomes. One that says the disk is damaged or out
/// of reach goes to the console too.
fn report(err: Error) -> Errno {
    if matches!(err, Error::Io | Error::Corrupt | Error::Absent(_)) {
        log!(Error, "Epitaph cairn: {err:?}");
    }
    errno(err)
}

/// Nanoseconds since 1970.
fn now() -> i64 {
    since_1970(time::timestamp())
}

/// A time after every one that a file has; see [`time::later_timestamp`].
fn later() -> i64 {
    since_1970(time::later_timestamp())
}

fn since_1970(time: Duration) -> i64 {
    i64::try_from(time.as_nanos()).unwrap_or(i64::MAX)
}

struct Shared {
    volume: Shelf,
    writes: Arc<Writes>,
    device: Arc<BlockDevice>,
    uuid: [u8; 16],
    /// Every inode read so far, with its pages, so a second lookup hands
    /// out the same one and a file read again comes from memory. Only
    /// `drop_caches`, reclaim and the freeing of unlinked inodes let them
    /// go. They hold the filesystem in turn; the last unmount empties it.
    nodes: SpinLock<BTreeMap<u64, Arc<Node>>>,
    /// The file that left `nodes` and still has pages. Only a reclaim finds
    /// it, so that memory which is about to be free is not taken for memory
    /// that cannot go. There is one at most, as whoever has a file leave has
    /// the volume to change it until the file is gone. Its lock comes after
    /// that of `nodes`.
    leaving: SpinLock<Option<Arc<Node>>>,
    /// Those of `nodes` that have something that can go without them.
    filled: Arc<Filled>,
    clock: Clock,
    /// The device name `mount` was given, for `/proc/mounts`.
    source: Vec<u8>,
    read_only: AtomicBool,
    synchrony: vfs::Synchrony,
    /// The writebacks of any file that lost data, for `syncfs`.
    lost: WriteErrors,
    /// Whether it is about to become read-only. It takes no change any more,
    /// but commits and writebacks go on until the last checkpoint is done.
    closing: AtomicBool,
    /// The filesystem is shut down: reads and changes fail with `EIO`.
    is_down: AtomicBool,
    /// Held by who writes several files back, for as long as it holds their
    /// nodes. After a walk over the dirty files, no other keeps one from being
    /// freed that lost its last name and its last user before.
    walking: Mutex<()>,
    /// One flush or checkpoint at a time, which those who wait for it share.
    committing: Mutex<()>,
    /// One step of a trim at a time.
    trimming: Mutex<()>,
    /// The last generation of the volume that is on stable storage.
    durable: AtomicU64,
    /// When the last checkpoint was, as [`time::now`] says it.
    saved: SpinLock<Instant>,
    /// The files with dirty pages, writeback in flight, or times that the
    /// volume does not have yet.
    dirty: SpinLock<BTreeMap<u64, Arc<Node>>>,
    /// The orphans that something held when they lost their last name, or
    /// that have no name yet.
    orphans: SpinLock<BTreeSet<u64>>,
    /// How many files are becoming shorter, which takes several changes for a
    /// large one. The volume does not become read-only between two of them.
    truncating: AtomicUsize,
    /// Wakes the flusher before its interval ends.
    kick: AtomicBool,
    /// Files the flusher writes back at once, without a commit.
    soon: SpinLock<BTreeSet<u64>>,
    /// Has the flusher write everything back, without a commit, as memory is
    /// short.
    for_memory: ForMemory,
    flusher: sched::WaitQueue,
    /// Whether a change left the volume with so much that it needs a
    /// checkpoint, and where the thread waits that takes it.
    is_heavy: AtomicBool,
    /// Whether a commit comes before each part of a writeback or of a direct
    /// write.
    #[cfg(feature = "ktest")]
    commits_between: AtomicBool,
    /// Whether a reclaim comes while a file leaves, and how many pages those
    /// dropped.
    #[cfg(feature = "ktest")]
    reclaims_between: AtomicBool,
    #[cfg(feature = "ktest")]
    dropped_between: AtomicUsize,
    saver: sched::WaitQueue,
    /// Whether the disk has everything and is to stay as it is, for another
    /// kernel. The two threads look at it, each with `at_work` for as long as it
    /// may use the disk. No program runs meanwhile.
    is_at_rest: AtomicBool,
    at_work: RwLock<()>,
    stop: AtomicBool,
    /// The mounts of it in the tree.
    mounts: Mounts<Shared>,
    name_lock: NameLock,
}

impl Shared {
    /// Whether a write or a change failed, after which the volume could keep
    /// nothing more.
    fn has_failed(&self) -> bool {
        self.writes.failed() || self.volume.has_failed()
    }

    fn writable(&self) -> Result<(), Errno> {
        self.is_up()?;
        // In this order: one that is closing no more is read-only already.
        let is_closed =
            self.closing.load(Ordering::Acquire) || self.read_only.load(Ordering::Relaxed);
        match is_closed || self.has_failed() {
            true => Err(Errno::EROFS),
            false => Ok(()),
        }
    }

    fn kick(&self) {
        self.kick.store(true, Ordering::Release);
        self.flusher.wake_all();
    }

    /// The volume for a change, at the present time: `EROFS` if it takes
    /// none. Every change of names, attributes and sizes goes through here,
    /// as only a look under the lock is worth something. Who makes the volume
    /// read-only says so first and takes the last checkpoint under the lock
    /// then, so a change is in that checkpoint or fails here.
    ///
    /// The data that a write leaves in the page cache does not come here. The
    /// file is open for writing then, and with one of these no filesystem
    /// becomes read-only.
    fn to_change(&self) -> Result<Writer<'_>, Errno> {
        let volume = self.volume.write_anyway();
        self.writable()?;
        Ok(volume)
    }

    /// The volume for the next part of a change that began with
    /// [`to_change`](Self::to_change). Who makes the volume read-only waits for
    /// [`truncating`](Self::truncating), but not for ever.
    fn to_go_on(&self) -> Result<Writer<'_>, Errno> {
        let volume = self.volume.write_anyway();
        match self.read_only.load(Ordering::Relaxed) || self.has_failed() {
            true => Err(Errno::EROFS),
            false => Ok(volume),
        }
    }

    /// Makes the changes up to the generation `wanted` durable, or all, unless
    /// a flush that ran while this one waited has done so. Frees the orphans
    /// nothing holds first.
    fn commit(&self, wanted: Option<u64>) -> Result<(), Errno> {
        let is_done = || {
            self.read_only.load(Ordering::Relaxed)
                || wanted.is_some_and(|wanted| wanted <= self.durable.load(Ordering::Acquire))
        };
        if is_done() {
            return Ok(());
        }
        if self.writes.failed() {
            return Err(Errno::EIO);
        }
        self.save_if_possible(|| self.volume.holds_too_much())?;
        self.shrink_orphans();
        let _one = self.committing.lock();
        if is_done() {
            return Ok(());
        }
        self.reap();
        self.make_durable(self.volume.write_anyway())
    }

    /// Takes a checkpoint if `is_time` says so, and still does when all has
    /// gone to the disk that can go there while others use the volume.
    fn save_if(&self, is_time: impl Fn() -> bool) -> Result<(), Errno> {
        if !is_time() {
            return Ok(());
        }
        self.send_unsent()?;
        // Commits wait for the flushes of a checkpoint, which take a disk long
        // that has much in its cache.
        self.writes.flush()?;
        self.shrink_orphans();
        let _one = self.committing.lock();
        if !is_time() {
            return Ok(());
        }
        self.reap();
        let saving = {
            let mut volume = self.volume.write_anyway();
            if volume.is_saved() {
                return Ok(());
            }
            volume.begin_checkpoint().map_err(report)?
        };
        // The volume says below if that fails.
        let _ = saving.write(&mut Disk(self.writes.clone()));
        let mut volume = self.volume.write_anyway();
        volume.end_checkpoint(&saving).map_err(report)?;
        self.saved_now(&volume);
        Ok(())
    }

    /// [`save_if`](Self::save_if) for who commits after it. Without memory the
    /// checkpoint is left to the next one that asks, as the log makes changes
    /// durable too.
    fn save_if_possible(&self, is_time: impl Fn() -> bool) -> Result<(), Errno> {
        match self.save_if(is_time) {
            Err(Errno::ENOMEM) => Ok(()),
            result => result,
        }
    }

    /// Has the log take all changes of `volume` and flushes it, without the
    /// lock. The caller holds `committing`.
    fn make_durable(&self, mut volume: Writer<'_>) -> Result<(), Errno> {
        volume.log().map_err(report)?;
        let generation = volume.generation();
        drop(volume);
        if generation > self.durable.load(Ordering::Acquire) {
            self.writes.flush()?;
            self.durable.fetch_max(generation, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Sends the data that waits for a checkpoint to its blocks, but for a
    /// little, so that the checkpoint does not keep others from the volume
    /// for as long as the disk needs for that. The volume is free between two
    /// parts and while the disk is behind, and others may commit.
    fn send_unsent(&self) -> Result<(), Errno> {
        for _ in 0..ROUNDS {
            if self.volume.unsent() <= MOST_AT_ONCE {
                break;
            }
            {
                let _one = self.committing.lock();
                let volume = self.volume.write_anyway();
                if volume.needs_log() {
                    self.make_durable(volume)?;
                }
            }
            let durable = self.durable.load(Ordering::Acquire);
            let mut next = Some(0);
            while let Some(block) = next {
                self.writes.throttle_scattered();
                let mut volume = self.volume.write_anyway();
                next = volume
                    .write_back(durable, block, MOST_AT_ONCE)
                    .map_err(report)?;
            }
        }
        Ok(())
    }

    /// A checkpoint made everything durable.
    fn saved_now(&self, volume: &Volume<Disk>) {
        self.durable
            .fetch_max(volume.generation(), Ordering::AcqRel);
        *self.saved.lock() = time::now();
    }

    /// Makes everything written so far durable: `sync`, `syncfs` and the
    /// flusher. Takes a checkpoint if the last is old.
    fn sync(&self) -> Result<(), Errno> {
        self.is_up()?;
        if self.read_only.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.write_back_all().and(self.save_and_commit())
    }

    /// Commits, with a checkpoint if the last one is old.
    fn save_and_commit(&self) -> Result<(), Errno> {
        let is_old = || {
            let age = time::now().saturating_duration_since(*self.saved.lock());
            age >= CHECKPOINT_INTERVAL
        };
        self.save_if_possible(is_old)?;
        self.commit(None)
    }

    /// Writes everything out and takes a checkpoint, once nothing changes the
    /// volume any more but a writeback or a commit on its way. Waits a while
    /// for who keeps unlinked inodes or truncates a large file, and leaves
    /// those for the next mount, or with `wait_for_all` fails with `EBUSY`. A
    /// file that cannot be written back keeps nothing else from the disk; its
    /// error comes at the end. One that lacks memory for that has longer to find
    /// some, unless the volume stays mounted and it can be written back later.
    /// Without memory for a checkpoint the log has all changes, and the next
    /// mount takes them from there.
    fn close(&self, wait_for_all: bool) -> Result<(), Errno> {
        let began = time::now();
        let mut written = Ok(());
        loop {
            let last = self.write_back_all();
            let lacks_memory = last == Err(Errno::ENOMEM);
            if !lacks_memory {
                written = written.and(last);
            }
            self.send_unsent()?;
            self.shrink_orphans();
            {
                let _one = self.committing.lock();
                self.reap();
                let patience = match lacks_memory && !wait_for_all {
                    true => MEMORY_WAIT,
                    false => ORPHAN_WAIT,
                };
                let over = time::now().saturating_duration_since(began) >= patience;
                // One who changes the volume still may leave an orphan.
                let mut volume = self.volume.write_anyway();
                let is_idle = !lacks_memory
                    && self.orphans.lock().is_empty()
                    && self.truncating.load(Ordering::Acquire) == 0;
                if is_idle || (over && !wait_for_all) {
                    let saved = match volume.is_saved() {
                        true => Ok(()),
                        false => volume.checkpoint(),
                    };
                    if saved == Err(Error::Memory) {
                        self.make_durable(volume)?;
                    } else {
                        saved.map_err(report)?;
                        self.saved_now(&volume);
                        drop(volume);
                        // Nobody waits for the second superblock otherwise.
                        self.writes.flush()?;
                    }
                    return written.and(last);
                }
                if over {
                    return Err(match lacks_memory {
                        true => Errno::ENOMEM,
                        false => Errno::EBUSY,
                    });
                }
            }
            // Each look for memory is a reclaim.
            sched::sleep(Duration::from_millis(if lacks_memory { 10 } else { 1 }));
        }
    }

    /// Writes back every file with dirty pages or times, and waits for the
    /// writebacks others have in flight.
    fn write_back_all(&self) -> Result<(), Errno> {
        self.write_back_files(|dirty| dirty.keys().copied().collect())
    }

    /// Writes every file back that has pages charged to `account` or below it,
    /// or any.
    fn write_back_of(&self, account: Option<&Account>) {
        if self.writable().is_err() {
            return;
        }
        // An error is the file's next `fsync`'s to tell.
        let _ = self.write_back_files(|dirty| {
            let mine = dirty.iter().filter(|(_, node)| node.has_pages_of(account));
            mine.map(|(&id, _)| id).collect()
        });
    }

    /// Has the flusher write the file `id` back now.
    fn write_back_soon(&self, id: u64) {
        self.soon.lock().insert(id);
        self.flusher.wake_all();
    }

    /// Writes back the files that `pick` takes of those that have to be, in the
    /// order of their numbers.
    ///
    /// The files go in waves, each file's data sent before the wave waits
    /// for any, so their writes reach the disk together. A wave holds its
    /// files' writeback locks, taken in that order like every other holder of
    /// more than one. The disk is flushed after each piece of the data, so that
    /// an `fsync` beside it does not wait for all.
    fn write_back_files(
        &self,
        pick: impl FnOnce(&BTreeMap<u64, Arc<Node>>) -> Vec<u64>,
    ) -> Result<(), Errno> {
        let ids = {
            let _walking = self.walking.lock();
            pick(&self.dirty.lock())
        };
        let mut result = Ok(());
        for wave in ids.chunks(WRITEBACK_WAVE) {
            {
                let _walking = self.walking.lock();
                // One that is not listed any more is written.
                let nodes: Vec<Arc<Node>> = {
                    let dirty = self.dirty.lock();
                    wave.iter()
                        .filter_map(|id| dirty.get(id).cloned())
                        .collect()
                };
                let mut pending = Vec::with_capacity(nodes.len());
                for node in &nodes {
                    pending.extend(node.start_write_back(true));
                }
                for started in pending {
                    if let Err(err) = started.finish() {
                        result = Err(err);
                    }
                }
            }
            self.after_data();
        }
        result
    }

    /// Has a checkpoint taken when the volume holds much, and waits for one
    /// when it holds too much, if the caller may wait. Called after a change,
    /// with no lock held that comes after a file's `writeback`.
    fn after_change(&self) {
        self.relieve(|| self.volume.holds_too_much());
    }

    /// [`after_change`](Self::after_change) for who writes data back.
    fn after_data(&self) {
        #[cfg(feature = "ktest")]
        if self.commits_between.load(Ordering::Acquire) {
            let _ = self.commit(None);
        }
        self.relieve(|| self.volume.holds_too_much_data());
    }

    fn relieve(&self, must_wait: impl Fn() -> bool) {
        if !self.volume.holds_much() {
            return;
        }
        self.is_heavy.store(true, Ordering::Release);
        self.saver.wake_all();
        if sched::may_wait() {
            // An error is the next `fsync`'s to tell.
            let _ = self.save_if(must_wait);
        }
    }

    /// Holds back a writer of `node` while there are more dirty pages than
    /// may wait for the disk, by having it write its own back, and wakes the
    /// flusher before that.
    fn throttle(&self, node: &Node, pages: usize) {
        let (dirty, limits) = (dirty_for_disks(), dirty_thresholds());
        if dirty > limits.most && sched::may_wait() {
            let _ = node.write_back();
            self.after_data();
            self.kick();
        } else if dirty > limits.background {
            self.kick();
        }
        make_room(pages);
    }

    /// Whether [`Shared::throttle`] would hold a writer back.
    fn throttles(&self) -> bool {
        dirty_for_disks() > dirty_thresholds().most
    }

    /// Makes sure that there is room for a change of names or attributes
    /// besides what pages were promised, or fails with `ENOSPC`. The volume
    /// looks once more when the change is made.
    fn room_for_names(&self) -> Result<(), Errno> {
        if self.volume.promised() == Promise::default() && self.volume.available() >= PLENTY {
            return Ok(());
        }
        self.hold_room(Promise::default())
    }

    /// Promises room for `more`, or fails with `ENOSPC`.
    fn hold_room(&self, more: Promise) -> Result<(), Errno> {
        self.with_room(|volume| {
            Ok(match self.volume.promise(volume, more) {
                true => Ok(()),
                false => Err(more),
            })
        })
    }

    /// What `attempt` makes, or tells the room that it lacks. Promises are for
    /// the worst case, and what is stored takes much less. So when room runs
    /// out, everything is written back, the orphans that nothing holds go, and
    /// the volume takes a checkpoint if that frees more, before this fails
    /// with `ENOSPC`. The last attempt has the volume that made the room, as
    /// others would take it in between, a trim among them. The caller may hold
    /// the `io` lock of a file and nothing that comes after it.
    fn with_room<T>(
        &self,
        attempt: impl Fn(&Volume<Disk>) -> cairn::Result<Result<T, Promise>>,
    ) -> Result<T, Errno> {
        let first = self.volume.look(&attempt)?;
        if let Ok(done) = first {
            return Ok(done);
        }
        if !sched::may_wait() {
            return Err(Errno::EAGAIN);
        }
        // An error is the file's next `fsync`'s to tell.
        let _ = self.write_back_all();
        {
            let _one = self.committing.lock();
            self.reap();
        }
        let second = self.volume.look(&attempt)?;
        let more = match second {
            Ok(done) => return Ok(done),
            Err(more) => more,
        };
        let mut volume = self.to_change()?;
        let all = volume.promised.and(more);
        if !volume.make_room(all).map_err(report)? {
            return Err(Errno::ENOSPC);
        }
        let last = volume.look(&attempt).map_err(report)?;
        last.map_err(|_| Errno::ENOSPC)
    }

    /// Frees the large ones among the orphans that nothing holds any more,
    /// but for what [`reap`](Self::reap) frees at once. Others can have the
    /// volume between two parts and while the disk reads the leaves for one.
    fn shrink_orphans(&self) {
        if self.orphans.lock().is_empty() {
            return;
        }
        let unused = {
            let orphans = self.orphans.lock();
            let nodes = self.nodes.lock();
            unused_orphans(&orphans, &nodes, &self.dirty.lock())
        };
        for id in unused {
            // Whoever else frees it at the same time may be done with it. An
            // error comes again when `reap` frees the rest.
            while self.volume.read().is_large(id) {
                let shrunk = self
                    .volume
                    .look(|volume| volume.need_to_shrink(id))
                    .and_then(|()| self.volume.write_anyway().shrink(id).map_err(report));
                if !matches!(shrunk, Ok(true)) {
                    break;
                }
            }
        }
    }

    /// Frees the orphans that nothing holds any more. One that the volume has
    /// no room to free stays for the next time.
    fn reap(&self) {
        if self.orphans.lock().is_empty() {
            return;
        }
        // From here on nobody reads an inode from the volume, so one that
        // leaves the list below does not come back before it is freed.
        let mut volume = self.volume.write_anyway();
        let mut next = self.orphans.lock().first().copied();
        while let Some(id) = next {
            let behind = (Bound::Excluded(id), Bound::Unbounded);
            next = self.orphans.lock().range(behind).next().copied();
            let Some(node) = self.take_orphan(id) else {
                continue;
            };
            self.emptied(&node);
            match volume.release(node.id) {
                Ok(()) => {}
                // It waits for the room that others leave.
                Err(Error::Full) => {
                    self.orphans.lock().insert(node.id);
                    self.list_again(&node);
                }
                Err(err) => log!(
                    Error,
                    "Epitaph cairn: freeing inode {} failed: {err:?}",
                    node.id
                ),
            }
        }
    }

    /// Whether somebody uses the inode `id`, which is about to lose its last
    /// name. If not, its node leaves the list, so that nobody finds it any
    /// more. The caller holds the lock of the volume to change it.
    fn take_unused(&self, id: u64) -> (bool, Option<Arc<Node>>) {
        let mut nodes = self.nodes.lock();
        let in_use = nodes.get(&id).is_some_and(|node| {
            let holders = 1 + usize::from(self.dirty.lock().contains_key(&id));
            Arc::strong_count(node) > holders
        });
        let unused = if in_use { None } else { nodes.remove(&id) };
        self.leaves(nodes, unused.as_ref());
        (in_use, unused)
    }

    /// Takes the orphan `id` off the lists, if nothing holds it still. What
    /// waits to be written goes with it. The caller holds the lock of the
    /// volume to change it.
    fn take_orphan(&self, id: u64) -> Option<Arc<Node>> {
        let mut nodes = self.nodes.lock();
        let node = {
            let mut dirty = self.dirty.lock();
            if !is_unused_orphan(id, &nodes, &dirty) {
                return None;
            }
            dirty.remove(&id);
            nodes.remove(&id)?
        };
        node.forget_dirty(0..u64::MAX);
        self.leaves(nodes, Some(&node));
        self.orphans.lock().remove(&id);
        Some(node)
    }

    /// Puts `node`, which did not go, back in `nodes`.
    fn list_again(&self, node: &Arc<Node>) {
        let mut nodes = self.nodes.lock();
        node.pages.note_again();
        nodes.insert(node.id, node.clone());
    }

    /// `node` is not in `nodes` any more, and in [`leaving`](Self::leaving)
    /// before others see that.
    fn leaves(&self, nodes: SpinLockGuard<'_, BTreeMap<u64, Arc<Node>>>, node: Option<&Arc<Node>>) {
        if let Some(node) = node {
            *self.leaving.lock() = Some(node.clone());
        }
        drop(nodes);
        #[cfg(feature = "ktest")]
        self.reclaim_between();
    }

    /// Drops the pages of `node`, which leaves and has nothing to write.
    fn emptied(&self, node: &Arc<Node>) {
        node.forget_pages();
        self.has_left();
    }

    /// The file that leaves has no pages any more, or is in the list of files
    /// again.
    fn has_left(&self) {
        let left = self.leaving.lock().take();
        drop(left);
    }

    #[cfg(feature = "ktest")]
    fn reclaim_between(&self) {
        if self.reclaims_between.load(Ordering::Acquire) {
            let of = |node: &Arc<Node>| node.reclaim_of(&Choice::all(), usize::MAX);
            let mut dropped = 0;
            self.table().each_of(None, |node| {
                dropped += of(&node);
                true
            });
            let leaving = self.leaving.lock().clone();
            dropped += leaving.as_ref().map_or(0, of);
            self.dropped_between.fetch_add(dropped, Ordering::Relaxed);
        }
    }

    /// The inode of `node`, which [`Shared::take_unused`] took, is gone, or
    /// has `failed` to go and is as it was.
    fn taken(&self, node: Option<Arc<Node>>, failed: bool) {
        let Some(node) = node else {
            return;
        };
        if failed {
            self.list_again(&node);
            self.has_left();
            return;
        }
        let listed = self.dirty.lock().remove(&node.id);
        node.forget_dirty(0..u64::MAX);
        self.emptied(&node);
        drop(listed);
    }

    /// Takes the newest copy of inode `id` into its node, if one is cached,
    /// after a change that gave the inode its `ctime`.
    fn refresh(&self, volume: &mut Volume<Disk>, id: u64) {
        let node = self.nodes.lock().get(&id).cloned();
        if let Some(node) = node {
            node.stamped(volume, false, Stamps::Changed);
        }
    }

    /// The files in memory, for reclaim.
    fn table(&self) -> Table<'_, u64, Node> {
        Table {
            files: &self.nodes,
            filled: &self.filled,
        }
    }

    /// Drops up to `want` clean pages of `choice` that no one holds or maps,
    /// then the names that directories were asked for. Without `waits` it takes
    /// no lock it would wait for and allocates nothing; see [`reclaim`]. The
    /// lock of the volume is not for here, as it takes a spin lock to let go of
    /// it. So leaves of the tree go later, if there is not enough of the rest.
    fn reclaim(&self, choice: &Choice, want: usize, waits: bool) -> usize {
        let mut dropped = self.table().reclaim(choice, want, waits);
        if dropped < want {
            dropped += self.reclaim_leaving(choice, want - dropped, waits);
        }
        if choice.account().is_none() && dropped < want {
            let left = want - dropped;
            dropped += self.table().forget_names(left, waits, |node| &node.names);
        }
        if choice.account().is_none() && dropped < want {
            self.volume.ask(want - dropped);
        }
        dropped
    }

    /// [`Shared::reclaim`] of the file that leaves.
    fn reclaim_leaving(&self, choice: &Choice, want: usize, waits: bool) -> usize {
        match waits {
            true => {
                let leaving = self.leaving.lock().clone();
                leaving.map_or(0, |node| node.reclaim_of(choice, want))
            }
            false => {
                let leaving = self.leaving.try_lock();
                let node = leaving.as_ref().and_then(|leaving| leaving.as_ref());
                node.map_or(0, |node| node.reclaim(choice, want))
            }
        }
    }

    /// Has both threads of the volume end.
    fn stop_threads(&self) {
        self.stop.store(true, Ordering::Release);
        self.flusher.wake_all();
        self.saver.wake_all();
    }
}

/// Has every flusher look at [`DIRTY_PERIODS`] again.
pub(super) fn wake_flushers() {
    for shared in mounted() {
        shared.flusher.wake_all();
    }
}

/// Runs the flusher of `shared`: writes everything back and commits every
/// [`COMMIT_INTERVAL`], and whenever a writer kicks it. Data goes to the disk
/// more often, or not by itself, if [`DIRTY_PERIODS`] ask for that. In between
/// it writes back the files [`Shared::write_back_soon`] names.
fn flusher(shared: Arc<Shared>) {
    let since_boot = || Duration::from_nanos(time::now().as_nanos());
    let mut due = Due::new(COMMIT_INTERVAL, since_boot());
    loop {
        let longest = DIRTY_PERIODS.longest();
        let left = due.next(longest).saturating_sub(since_boot());
        let is_kicked = shared
            .flusher
            .wait_until_deadline(Some(time::now() + left), || {
                if shared.kick.swap(false, Ordering::AcqRel) || shared.stop.load(Ordering::Acquire)
                {
                    return Some(true);
                }
                let looks = !shared.soon.lock().is_empty()
                    || shared.for_memory.is_due()
                    || DIRTY_PERIODS.longest() != longest;
                looks.then_some(false)
            })
            .unwrap_or(false);
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        let at_work = shared.at_work.read();
        if shared.is_at_rest.load(Ordering::Acquire) {
            drop(at_work);
            if !shared.wait_out_rest(&shared.flusher) {
                return;
            }
            continue;
        }
        if shared.for_memory.is_due() {
            shared.write_back_of(None);
            shared.for_memory.is_done();
        }
        let soon = core::mem::take(&mut *shared.soon.lock());
        let (mut writes, mut commits) = due.take(since_boot(), longest);
        if is_kicked {
            due.done(since_boot());
            (writes, commits) = (true, true);
        }
        if shared.writable().is_err() {
            continue;
        }
        // An error of data is the file's next `fsync`'s to tell.
        let committed = match (writes, commits) {
            (true, true) => shared.sync(),
            (true, false) => {
                let _ = shared.write_back_all();
                Ok(())
            }
            (false, _) => {
                if !soon.is_empty() {
                    let _ = shared.write_back_files(|_| soon.into_iter().collect());
                }
                match commits {
                    true => shared.save_and_commit(),
                    false => Ok(()),
                }
            }
        };
        if let Err(err) = committed {
            log!(
                Error,
                "Epitaph cairn: commit on {} failed: {err:?}",
                shared.device.name
            );
        }
    }
}

/// Takes the checkpoints that [`Shared::after_change`] asks for. The flusher
/// does not, as it may have much to write back first.
fn saver(shared: Arc<Shared>) {
    // Every change calls for one while it fails, and one line says that.
    let mut has_failed = false;
    loop {
        shared.saver.wait_until(|| {
            let is_called = shared.is_heavy.swap(false, Ordering::AcqRel)
                || shared.stop.load(Ordering::Acquire);
            is_called.then_some(())
        });
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        let at_work = shared.at_work.read();
        if shared.is_at_rest.load(Ordering::Acquire) {
            drop(at_work);
            if !shared.wait_out_rest(&shared.saver) {
                return;
            }
            continue;
        }
        if shared.writable().is_err() {
            continue;
        }
        let saved = shared.save_if(|| shared.volume.holds_much());
        if let (Err(err), false) = (&saved, has_failed) {
            log!(
                Error,
                "Epitaph cairn: checkpoint on {} failed: {err:?}",
                shared.device.name
            );
        }
        has_failed = saved.is_err();
    }
}

/// How many inodes one page of memory has.
const NODES_PER_PAGE: usize = PAGE_SIZE / size_of::<Node>();

/// The mounted volumes.
fn mounted() -> Vec<Arc<Shared>> {
    MOUNTED.lock().iter().filter_map(Weak::upgrade).collect()
}

impl HasPages for Node {
    fn pages(&self) -> &Pages {
        &self.pages
    }

    fn is_unsaved(&self, index: u64) -> bool {
        self.unsaved.lock().contains(index)
    }

    fn may_be_unsaved(&self, index: u64) -> bool {
        let unsaved = self.unsaved.try_lock();
        unsaved.is_none_or(|unsaved| unsaved.contains(index))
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
    fn is_unused(self: &Arc<Node>) -> bool {
        Arc::strong_count(self) == 1 && self.id != cairn::ROOT && self.is_named()
    }

    fn was_used(&self) -> &AtomicBool {
        &self.was_used
    }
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

/// What the mounted volumes have for the clock of mapped pages.
pub(super) fn clocked() -> impl Iterator<Item = Arc<dyn Clocked>> {
    mounted()
        .into_iter()
        .map(|shared| shared as Arc<dyn Clocked>)
}

/// See [`super::ext4::sweep`].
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

/// Drops up to about `want` clean cache pages no one maps, from every mounted
/// volume. Never waits for a lock, so it may run where an allocation failed.
/// Returns how many it dropped.
pub(super) fn reclaim(choice: &Choice, want: usize) -> usize {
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

/// See [`super::caches::reclaim_of`].
pub(super) fn reclaim_of(choice: &Choice, want: usize) -> usize {
    let mut dropped = 0;
    for shared in mounted() {
        dropped += shared.reclaim(choice, want.saturating_sub(dropped), true);
    }
    dropped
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

/// See [`super::ext4::forget_idle`].
pub(super) fn forget_idle(choice: &Choice, share: &Share) -> usize {
    static FORGOTTEN: Pieces = Pieces::new();
    let forget = |shared: &Arc<Shared>| {
        let visits = share.of_known(shared.nodes.lock().len());
        shared.clock.forget(&shared.nodes, choice, visits)
    };
    FORGOTTEN.pages(mounted().iter().map(forget).sum(), NODES_PER_PAGE)
}

/// See [`super::ext4::forget_unused`].
pub(super) fn forget_unused(want: usize) -> usize {
    let want = want.saturating_mul(NODES_PER_PAGE);
    let mut forgotten = 0;
    for shared in mounted() {
        forgotten += clock::forget_any(&shared.nodes, want.saturating_sub(forgotten));
    }
    forgotten.div_ceil(NODES_PER_PAGE)
}

/// Drops about `want` pages of leaves of the trees that the disks have too,
/// and returns how many. One leaf has what it takes to find some 25 files, so
/// they go last.
pub(super) fn drop_leaves(want: usize) -> usize {
    let mut dropped = 0;
    for shared in mounted() {
        if dropped >= want {
            break;
        }
        dropped += shared.volume.try_drop_leaves(want - dropped);
    }
    dropped
}

/// See [`super::ext4::unknown`].
#[cfg(feature = "ktest")]
pub(super) fn unknown() -> usize {
    mounted()
        .iter()
        .map(|shared| shared.table().unknown())
        .sum()
}

/// See [`super::ext4::names_kept`].
#[cfg(feature = "ktest")]
pub fn names_kept() -> usize {
    let of_one = |shared: &Arc<Shared>| shared.table().names_kept(|node| &node.names);
    mounted().iter().map(of_one).sum()
}

/// About how many bytes of the trees could go when memory is short.
pub(super) fn reclaimable() -> usize {
    volume::reclaimable()
}

/// See [`volume::held_data`].
pub(super) fn held_data() -> usize {
    volume::held_data()
}

/// See [`super::caches::unmap_of`].
pub(super) fn unmap_of(choice: &Choice, want: usize) -> usize {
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
            false => shared.write_back_of(account),
        }
    }
}

/// Whether a flusher writes files back that [`write_back_of`] left to it.
pub(super) fn is_writing_for_memory() -> bool {
    mounted().iter().any(|shared| shared.for_memory.is_due())
}

/// Writes back and commits every mounted volume, as `sync` asks.
pub(super) fn sync_all() {
    for shared in mounted() {
        let _ = shared.sync();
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

    /// Stops the threads, writes everything out and takes a checkpoint.
    fn shut_down(&self) {
        self.stop_threads();
        if !self.read_only.load(Ordering::Relaxed) && !self.is_down() {
            if let Err(err) = self.close(false) {
                log!(
                    Error,
                    "Epitaph cairn: unmounting {} failed: {err:?}",
                    self.device.name
                );
            }
        }
        self.read_only.store(true, Ordering::Relaxed);
        // The nodes hold the filesystem; letting them go breaks the cycle.
        let nodes = core::mem::take(&mut *self.nodes.lock());
        let dirty = core::mem::take(&mut *self.dirty.lock());
        for node in dirty.values() {
            node.forget_dirty(0..u64::MAX);
        }
        drop((nodes, dirty));
        // The volume went to the disk past the cache of the device.
        self.device.cache.forget(0..u64::MAX);
    }
}

pub struct CairnFs {
    shared: Mount<Shared>,
    root: Arc<Node>,
}

/// The UUID and the label of the volume that `device` seems to have, by
/// either superblock. A power cut can spoil one of them.
pub(super) fn identify(device: &BlockDevice) -> Option<([u8; 16], Vec<u8>)> {
    (0..2).find_map(|slot| {
        let mut block = alloc::vec![0; cairn::BLOCK];
        device.cache.read(device, slot * PAGE, &mut block).ok()?;
        let (uuid, label) = cairn::identify(&block)?;
        Some((uuid, label.to_vec()))
    })
}

/// Those of the `orphans` that nothing holds any more.
fn unused_orphans(
    orphans: &BTreeSet<u64>,
    nodes: &BTreeMap<u64, Arc<Node>>,
    dirty: &BTreeMap<u64, Arc<Node>>,
) -> Vec<u64> {
    let all = orphans.iter().copied();
    all.filter(|&id| is_unused_orphan(id, nodes, dirty))
        .collect()
}

/// Whether nothing but the lists holds the inode `id`, which has no name.
fn is_unused_orphan(
    id: u64,
    nodes: &BTreeMap<u64, Arc<Node>>,
    dirty: &BTreeMap<u64, Arc<Node>>,
) -> bool {
    nodes.get(&id).is_some_and(|node| {
        let holders = 1 + usize::from(dirty.contains_key(&id));
        !node.is_named() && Arc::strong_count(node) == holders
    })
}

/// Mounts the volume on `device`. A read-write mount needs a writable disk
/// (`EACCES`), and frees the orphans that a crash left. A read-only mount
/// writes nothing, as the changes that only the log has are in memory once
/// it is read. The same device mounted again is the same filesystem, or a
/// new one after the last unmount of that, which it waits for. `EINVAL` for a
/// device without a volume.
pub fn mount(
    device: Arc<BlockDevice>,
    source: Vec<u8>,
    read_only: bool,
) -> Result<Arc<CairnFs>, Errno> {
    let _one = match mounts::find::<Shared>(&MOUNTING, &device, read_only)? {
        Found::Nothing(one) => one,
        Found::Mounted(shared) => {
            let root = Node::get(shared.filesystem(), cairn::ROOT)?;
            return Ok(Arc::new(CairnFs { shared, root }));
        }
    };
    if !read_only && device.read_only() {
        return Err(Errno::EACCES);
    }
    let claim = BlockFile::open(device, true)?;
    let _for_all = ForAll::begin();
    let volume = open(&claim.device, read_only)?;
    start(share(volume, claim, source, read_only))
}

/// See [`mounts::is_read_only_on`].
pub(super) fn is_read_only_on(device: &Arc<BlockDevice>) -> Option<bool> {
    mounts::is_read_only_on::<Shared>(device)
}

/// Opens the volume on `device` for [`mount`]. Its own function, so that its
/// frame does not stay on the stack under that of [`start`].
#[inline(never)]
fn open(device: &Arc<BlockDevice>, read_only: bool) -> Result<Volume<Disk>, Errno> {
    if device.disk.logical() as usize != cairn::SECTOR {
        log!(
            Error,
            "Epitaph cairn: {} has sectors of {} bytes, and the log needs {}",
            device.name,
            device.disk.logical(),
            cairn::SECTOR
        );
        return Err(Errno::EINVAL);
    }
    let disk = Disk(Writes::new(device.clone())?);
    let mut volume = Volume::mount_within(disk, volume::memory_to_mount()).map_err(|err| {
        let name = &device.name;
        match err {
            Error::Corrupt if identify(device).is_none() => {
                log!(Error, "Epitaph cairn: {name} has no volume");
                return Errno::EINVAL;
            }
            Error::Version => log!(
                Error,
                "Epitaph cairn: {name} has another version of the format than CAIRN006, so make the volume again"
            ),
            Error::Features(bits) => log!(
                Error,
                "Epitaph cairn: the volume on {name} uses features that are not known: {bits:#x}"
            ),
            Error::Short(blocks) => log!(
                Error,
                "Epitaph cairn: the volume on {name} has {} bytes, and the device only {}",
                u64::from(blocks) * PAGE,
                device.bytes()
            ),
            _ => log!(Error, "Epitaph cairn: cannot mount {name}: {err:?}"),
        }
        errno(err)
    })?;
    if !read_only {
        volume.now = now();
        volume.release_orphans().map_err(report)?;
    }
    Ok(volume)
}

/// Wraps the opened `volume` for whoever has it mounted.
#[inline(never)]
fn share(volume: Volume<Disk>, claim: BlockFile, source: Vec<u8>, read_only: bool) -> Arc<Shared> {
    Arc::new(Shared {
        writes: volume.device().0.clone(),
        uuid: volume.uuid(),
        durable: AtomicU64::new(volume.generation()),
        volume: Shelf::new(volume),
        device: claim.device.clone(),
        nodes: SpinLock::new(BTreeMap::new()),
        leaving: SpinLock::new(None),
        filled: Arc::default(),
        clock: Clock::new(),
        source,
        read_only: AtomicBool::new(read_only),
        synchrony: vfs::Synchrony::default(),
        lost: WriteErrors::default(),
        closing: AtomicBool::new(false),
        is_down: AtomicBool::new(false),
        walking: Mutex::new(()),
        committing: Mutex::new(()),
        trimming: Mutex::new(()),
        saved: SpinLock::new(time::now()),
        dirty: SpinLock::new(BTreeMap::new()),
        orphans: SpinLock::new(BTreeSet::new()),
        truncating: AtomicUsize::new(0),
        kick: AtomicBool::new(false),
        soon: SpinLock::new(BTreeSet::new()),
        for_memory: ForMemory::default(),
        flusher: sched::WaitQueue::new(),
        is_heavy: AtomicBool::new(false),
        #[cfg(feature = "ktest")]
        commits_between: AtomicBool::new(false),
        #[cfg(feature = "ktest")]
        reclaims_between: AtomicBool::new(false),
        #[cfg(feature = "ktest")]
        dropped_between: AtomicUsize::new(0),
        saver: sched::WaitQueue::new(),
        is_at_rest: AtomicBool::new(false),
        at_work: RwLock::new(()),
        stop: AtomicBool::new(false),
        mounts: Mounts::new(claim),
        name_lock: NameLock::new(),
    })
}

/// The first mount of what [`share`] made, whose threads start here.
fn start(shared: Arc<Shared>) -> Result<Arc<CairnFs>, Errno> {
    let root = Node::get(&shared, cairn::ROOT)?;
    let (first, second) = (shared.clone(), shared.clone());
    let started = sched::spawn("cairn-flush", move || flusher(first))
        .and_then(|_| sched::spawn("cairn-save", move || saver(second)));
    if started.is_err() {
        // One that runs has the device until it ends.
        shared.stop_threads();
        shared.mounts.let_go();
        let nodes = core::mem::take(&mut *shared.nodes.lock());
        drop(nodes);
        return Err(Errno::ENOMEM);
    }
    MOUNTED.lock().push(Arc::downgrade(&shared));
    let shared = Mount::first(shared);
    Ok(Arc::new(CairnFs { shared, root }))
}

/// Checks mount options. There are none.
pub fn check_options(options: &[u8]) -> vfs::Result<()> {
    match options.iter().all(|&byte| byte == b',') {
        true => Ok(()),
        false => Err(Errno::EINVAL),
    }
}

#[cfg(feature = "ktest")]
impl CairnFs {
    /// Has the volume let go of leaves of its tree once all volumes have more
    /// than `bytes`.
    pub(crate) fn limit_leaves(&self, bytes: usize) {
        self.shared.volume.limit_leaves(bytes);
    }

    /// Has everybody who may take a checkpoint find that it is time for one.
    pub(crate) fn always_holds_much(&self, always: bool) {
        self.shared.volume.always_holds_much(always);
    }

    /// Takes a checkpoint, as the threads of the volume do.
    pub(crate) fn take_checkpoint(&self) -> Result<(), Errno> {
        self.shared.save_if(|| true)
    }

    /// Takes a checkpoint with the volume, as a change does that finds no room
    /// or fills the log.
    pub(crate) fn take_checkpoint_in_a_change(&self) -> Result<(), Errno> {
        let mut volume = self.shared.to_change()?;
        volume.checkpoint().map_err(report)
    }

    /// Writes all files back, without a flush of the disk.
    pub(crate) fn write_back(&self) -> Result<(), Errno> {
        self.shared.write_back_all()
    }

    /// Whether what goes to the volume in two parts has a commit in between,
    /// as others can make one there.
    pub(crate) fn commit_between(&self, commits: bool) {
        self.shared
            .commits_between
            .store(commits, Ordering::Release);
    }

    /// Has a reclaim come while a file leaves, from now on.
    pub(crate) fn reclaim_between(&self) {
        self.shared.reclaims_between.store(true, Ordering::Release);
    }

    /// How many pages those reclaims dropped since the last call.
    pub(crate) fn dropped_between(&self) -> usize {
        self.shared.dropped_between.swap(0, Ordering::Relaxed)
    }

    /// Bytes of its leaves that are in memory, and of those that could go.
    pub(crate) fn leaves(&self) -> (usize, usize) {
        self.shared.volume.leaves()
    }
}

/// How often somebody kept a volume while the disk read leaves of its tree,
/// as others dropped them again and again.
#[cfg(feature = "ktest")]
pub(crate) fn last_resorts() -> usize {
    volume::LAST_RESORTS.load(Ordering::Relaxed)
}

impl FileSystem for CairnFs {
    fn reconfigure(&self, options: &[u8], _cred: &vfs::Cred) -> vfs::Result<()> {
        check_options(options)
    }

    fn finds_by_handle(&self, _connectable: bool) -> bool {
        true
    }

    fn keeps_acls(&self) -> bool {
        true
    }

    fn by_handle(&self, handle: &Handle) -> vfs::Result<Arc<dyn Inode>> {
        let id = match (handle.kind, handle.bytes.first_chunk()) {
            (INO64_GENERATION, Some(id)) => u64::from_ne_bytes(*id),
            _ => return Err(Errno::ESTALE),
        };
        // One without a name is there for as long as somebody has it open,
        // and then it is in the list. One that waits for its writeback alone
        // is gone.
        let nodes = self.shared.nodes.lock();
        if let Some(node) = nodes.get(&id) {
            let is_dirty = self.shared.dirty.lock().contains_key(&id);
            let holders = 1 + usize::from(is_dirty);
            return match node.is_named() || Arc::strong_count(node) > holders {
                true => Ok(node.clone()),
                false => Err(Errno::ESTALE),
            };
        }
        drop(nodes);
        let node = Node::get(self.shared.filesystem(), id).map_err(|err| match err {
            Errno::ENOENT => Errno::ESTALE,
            err => err,
        })?;
        if node.is_named() {
            return Ok(node);
        }
        // A volume mounted to read keeps the orphans of a crash, which are
        // not among those that something held. The lock is the one under
        // which those become orphans.
        let _volume = self.shared.volume.read();
        if !self.shared.orphans.lock().contains(&id) {
            self.shared.nodes.lock().remove(&id);
        }
        Err(Errno::ESTALE)
    }

    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.shared.name_lock)
    }

    fn dev(&self) -> Dev {
        self.shared.device.dev
    }

    fn name(&self) -> &'static str {
        "cairn"
    }

    fn uuid(&self) -> Option<[u8; 16]> {
        Some(self.shared.uuid)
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
        let usage = self.shared.volume.read().usage();
        let promised = self.shared.volume.promised().blocks as u64;
        let half = |at: usize| u64::from_le_bytes(self.shared.uuid[at..at + 8].try_into().unwrap());
        let fsid = half(0) ^ half(8);
        Some(FsStats {
            magic: MAGIC,
            block_size: PAGE,
            transfer_size: None,
            blocks: usage.total as u64,
            free_blocks: (usage.free as u64).saturating_sub(promised),
            available_blocks: (usage.available as u64).saturating_sub(promised),
            // The number of objects has no limit of its own.
            files: 0,
            free_files: 0,
            name_max: 255,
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
            nodes.extend(used.iter().map(|node| (node.id, node.clone())));
            (unused, used)
        };
        let dropped = unused.iter().map(|node| node.page_count()).sum::<usize>();
        drop(unused);
        let dropped = dropped + used.iter().map(|node| node.drop_clean()).sum::<usize>();
        dropped + self.shared.volume.drop_leaves()
    }

    fn sync(&self) -> vfs::Result<()> {
        self.shared.sync()
    }

    fn lost(&self) -> Option<&WriteErrors> {
        Some(&self.shared.lost)
    }

    fn may_trim(&self) -> vfs::Result<()> {
        self.shared.may_trim()
    }

    fn trim(&self, range: TrimRange) -> vfs::Result<u64> {
        self.shared.trim(range)
    }

    fn can_shut_down(&self) -> bool {
        true
    }

    fn shut_down(&self, last: LastWrites) -> vfs::Result<()> {
        self.shared.give_up(last)
    }

    fn remount(&self, read_only: bool) -> vfs::Result<()> {
        let shared = &self.shared;
        if read_only == shared.read_only.load(Ordering::Relaxed) {
            return Ok(());
        }
        if shared.is_down() {
            return Err(Errno::EROFS);
        }
        if read_only {
            shared.sync()?;
            // No change starts from here on; those on their way are out
            // once the filesystem is closed. It is read-only only then, as
            // nobody commits anything on one that is.
            shared.closing.store(true, Ordering::Relaxed);
            let closed = shared.close(true);
            if closed.is_ok() {
                shared.read_only.store(true, Ordering::Relaxed);
            }
            shared.closing.store(false, Ordering::Release);
            return closed;
        }
        if shared.device.read_only() {
            return Err(Errno::EACCES);
        }
        if shared.has_failed() {
            return Err(Errno::EROFS);
        }
        // Somebody may have a file open that a crash left halfway through a
        // truncation.
        let mut volume = shared.volume.write_anyway();
        let cut = volume.look(|volume| volume.truncations()).map_err(report)?;
        let released = volume.release_orphans();
        drop(volume);
        for id in cut {
            let node = shared.nodes.lock().get(&id).cloned();
            if let Some(node) = node {
                node.follow_size();
            }
        }
        released.map_err(report)?;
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
