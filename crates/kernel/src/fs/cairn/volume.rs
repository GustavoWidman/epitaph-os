//! The lock of a volume.
//!
//! Who changes a volume publishes how full it is as it lets go of the lock,
//! so that others can ask without it.

use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};
use core::{
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use abi::Errno;
use cairn::{Absent, Device, Error, Fetched, Promise, Volume, Wanted, MOST_LOGGED};

use super::{
    disk::{Disk, Writes},
    report, PAGE,
};
use crate::{
    cgroup::memory::ForAll,
    mm,
    sched::{self, WaitQueue},
    sync::{ReadGuard, RwLock, SpinLock, WriteGuard},
};

/// The least and the most bytes of changes that a volume holds in memory
/// before it needs a checkpoint, whatever memory there is.
const LEAST_HELD: usize = 4 << 20;
const MOST_HELD: usize = 64 << 20;

/// About how much memory the indexes of all trees take, which nothing can
/// give back while they are mounted.
static INDEXES: Count = Count::new();
/// The leaves that are in memory, and those of them that could go.
static LEAVES: Count = Count::new();
static CLEAN: Count = Count::new();
/// Pages with data that wait for a checkpoint.
static DATA: Count = Count::new();

/// Bytes of all volumes together.
struct Count(AtomicUsize);

/// What one of them has of it.
#[derive(Default)]
struct Part(AtomicUsize);

impl Count {
    const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    /// `part` is `bytes` from here on. Its caller has the volume alone.
    fn set(&self, part: &Part, bytes: usize) {
        self.0.fetch_add(bytes, Ordering::Relaxed);
        let before = part.0.swap(bytes, Ordering::Relaxed);
        self.0.fetch_sub(before, Ordering::Relaxed);
    }

    /// What all others have.
    fn without(&self, part: &Part) -> usize {
        self.get().saturating_sub(part.0.load(Ordering::Relaxed))
    }
}

/// About how much memory reclaim can have of the trees.
pub(super) fn reclaimable() -> usize {
    CLEAN.get()
}

/// How much memory the data takes that volumes hold until a checkpoint. No
/// other count has it.
pub(super) fn held_data() -> usize {
    DATA.get()
}

/// How much memory the indexes may take together. A volume whose files would
/// need more is full. The leaves may take as much, and go before they take
/// more.
fn most_memory() -> usize {
    (mm::stats().total_bytes / 4) as usize
}

/// How much the index of a volume may take that is about to be mounted. The
/// others may have grown to what [`most_memory`] says, and so may this one
/// have on this machine, when no others were there.
pub(super) fn memory_to_mount() -> usize {
    (2 * most_memory()).saturating_sub(INDEXES.get())
}

/// How many bytes of leaves go at least when there are too many of them, so
/// that not each one that comes has to look for one that goes.
const LEAST_DROPPED: usize = 1 << 20;

/// How often who needs leaves of a tree finds one absent that it has read
/// before, as others drop them, until it keeps the volume for itself.
const ROUNDS: usize = 4;
/// How often that was not enough.
pub(super) static LAST_RESORTS: AtomicUsize = AtomicUsize::new(0);
/// The most leaves that are read ahead of who needs one.
const MOST_AHEAD: usize = 16;

/// How often somebody looks for leaves beside others.
#[derive(Default)]
pub(super) struct Rounds {
    /// The first key of the furthest leaf that was absent.
    furthest: Option<(u64, u8, u64)>,
    count: usize,
}

impl Rounds {
    /// Whether to read what is `absent` and look again. Who needs a great
    /// many gets further with each round, which does not count.
    pub(super) fn go_on(&mut self, absent: &Absent) -> bool {
        if self.furthest.is_none_or(|furthest| furthest < absent.low) {
            self.furthest = Some(absent.low);
            return true;
        }
        self.count += 1;
        self.count < ROUNDS
    }
}

/// What was read last of a tree.
#[derive(Default)]
struct Ahead {
    last: Option<Wanted>,
    count: usize,
}

impl Ahead {
    /// How many leaves to read from the `first` that somebody needs, or none
    /// besides those needed if it is not behind the last.
    fn count(&mut self, first: &Wanted) -> usize {
        let last = self.last.as_ref();
        self.count = match last.is_some_and(|last| first.is_behind(last)) {
            true => (2 * self.count).clamp(2, MOST_AHEAD),
            false => 0,
        };
        self.count
    }
}

pub(super) struct Shelf {
    volume: RwLock<Volume<Disk>>,
    writes: Arc<Writes>,
    /// The first blocks of the leaves that somebody reads without the
    /// volume, and where others wait who need one of them.
    reading: SpinLock<BTreeSet<u32>>,
    read: WaitQueue,
    ahead: SpinLock<Ahead>,
    /// What this volume has of [`INDEXES`], [`LEAVES`], [`CLEAN`] and
    /// [`DATA`].
    index: Part,
    leaves: Part,
    clean: Part,
    data: Part,
    /// How many bytes of leaves somebody wants to go who could not have the
    /// volume. The next one who has it alone lets go of them.
    asked: AtomicUsize,
    /// How many bytes of leaves all volumes may have.
    most_leaves: AtomicUsize,
    available: AtomicU64,
    held: AtomicUsize,
    logged: AtomicUsize,
    unsent: AtomicUsize,
    #[cfg(feature = "ktest")]
    always_holds_much: AtomicBool,
    /// Whether the volume takes no more changes.
    failed: AtomicBool,
    /// The room promised to dirty pages that have no blocks yet, so that a
    /// write that would not find it at writeback fails at once with `ENOSPC`.
    /// It grows only while somebody has the volume to read.
    promised: SpinLock<Promise>,
}

impl Shelf {
    pub(super) fn new(volume: Volume<Disk>) -> Self {
        let shelf = Self {
            index: Part::default(),
            leaves: Part::default(),
            clean: Part::default(),
            data: Part::default(),
            asked: AtomicUsize::new(0),
            most_leaves: AtomicUsize::new(most_memory()),
            available: AtomicU64::new(volume.usage().available as u64),
            held: AtomicUsize::new(volume.held()),
            logged: AtomicUsize::new(volume.logged()),
            unsent: AtomicUsize::new(volume.unsent()),
            #[cfg(feature = "ktest")]
            always_holds_much: AtomicBool::new(false),
            failed: AtomicBool::new(volume.has_failed()),
            writes: volume.device().0.clone(),
            reading: SpinLock::new(BTreeSet::new()),
            read: WaitQueue::new(),
            ahead: SpinLock::new(Ahead::default()),
            volume: RwLock::new(volume),
            promised: SpinLock::new(Promise::default()),
        };
        shelf.count(&shelf.volume.read());
        shelf
    }

    /// Tells the others how much memory `volume` has.
    fn count(&self, volume: &Volume<Disk>) {
        INDEXES.set(&self.index, volume.index());
        LEAVES.set(&self.leaves, volume.memory());
        CLEAN.set(&self.clean, volume.clean());
        DATA.set(&self.data, volume.held_data());
    }

    /// The volume to read. What needs the tree goes through
    /// [`look`](Self::look), as not all of it is in memory.
    pub(super) fn read(&self) -> ReadGuard<'_, Volume<Disk>> {
        self.volume.read()
    }

    /// Does what only reads, together with others, and reads the leaves of
    /// the tree that it needs. `look` starts again after each time that some
    /// were not there. Fails with `EAGAIN` if the caller must not wait for
    /// them.
    pub(super) fn look<T>(
        &self,
        mut look: impl FnMut(&Volume<Disk>) -> cairn::Result<T>,
    ) -> Result<T, Errno> {
        let mut rounds = Rounds::default();
        loop {
            let looked = look(&self.volume.read());
            match looked {
                Err(Error::Absent(absent)) if rounds.go_on(&absent) => self.fetch(&absent)?,
                Err(Error::Absent(_)) => break,
                result => return result.map_err(report),
            }
        }
        self.write_at_last().look(look).map_err(report)
    }

    /// The volume for who needs leaves of the tree and got no further in
    /// [`Rounds`]. Who has it alone reads them under the lock, and nobody
    /// takes them away meanwhile.
    pub(super) fn write_at_last(&self) -> Writer<'_> {
        LAST_RESORTS.fetch_add(1, Ordering::Relaxed);
        self.write_anyway()
    }

    /// Reads the leaves of the tree that somebody found `absent`, while others
    /// use the volume. The caller does not hold it, and looks again after
    /// this. Leaves that are wanted one after the other come in growing
    /// numbers, as in a walk over many files.
    pub(super) fn fetch(&self, absent: &Absent) -> Result<(), Errno> {
        if !sched::may_wait() {
            return Err(Errno::EAGAIN);
        }
        let mut wanted = {
            let volume = self.volume.read();
            let wanted = volume.wanted(absent, 0);
            match wanted.first().map(|first| self.ahead.lock().count(first)) {
                None => return Ok(()),
                Some(0) => wanted,
                Some(count) => volume.wanted(absent, count),
            }
        };
        self.ahead.lock().last = wanted.last().cloned();
        let first = wanted[0].block();
        {
            let mut reading = self.reading.lock();
            let is_first = reading.insert(first);
            wanted
                .retain(|leaf| is_first && (leaf.block() == first || reading.insert(leaf.block())));
        }
        if wanted.is_empty() {
            // If that read fails, the caller finds out by one of its own.
            self.read
                .wait_until(|| (!self.reading.lock().contains(&first)).then_some(()));
            return Ok(());
        }
        let result = self.read_leaves(&wanted);
        {
            let mut reading = self.reading.lock();
            for leaf in &wanted {
                reading.remove(&leaf.block());
            }
        }
        self.read.wake_all();
        result
    }

    /// Reads leaves without the volume and then puts them there. Says how the
    /// first went. With little memory only that one comes.
    fn read_leaves(&self, mut wanted: &[Wanted]) -> Result<(), Errno> {
        let mut bytes = Vec::new();
        if bytes
            .try_reserve_exact(wanted.len() * Wanted::BYTES)
            .is_err()
        {
            wanted = &wanted[..1];
            bytes
                .try_reserve_exact(Wanted::BYTES)
                .map_err(|_| Errno::ENOMEM)?;
        }
        bytes.resize(wanted.len() * Wanted::BYTES, 0);
        let nodes = bytes.chunks_mut(Wanted::BYTES);
        let mut places: Vec<_> = wanted.iter().map(Wanted::block).zip(nodes).collect();
        let mut disk = Disk(self.writes.clone());
        // One that fails is no reason to go without the others.
        let are_all_read = disk.read_each(&mut places).is_ok();
        let results = wanted.iter().zip(places).map(|(leaf, (block, node))| {
            if !are_all_read {
                disk.read(block, node)?;
            }
            leaf.check(node)
        });
        let mut results: Vec<cairn::Result<Fetched>> = results.collect();
        let first = results.swap_remove(0);
        let mut volume = self.write_anyway();
        for leaf in results.into_iter().flatten() {
            volume.put(leaf);
        }
        match first {
            Ok(leaf) => volume.put(leaf),
            // A checkpoint gave its blocks to something else.
            Err(_) if !volume.wants(&wanted[0]) => {}
            Err(err) => return Err(report(err)),
        }
        Ok(())
    }

    /// The volume to write, at the present time, even while it becomes
    /// read-only: for commits, writebacks and trims. What a program changes
    /// goes through [`Shared::to_change`](super::Shared::to_change).
    pub(super) fn write_anyway(&self) -> Writer<'_> {
        let mut volume = self.volume.write();
        volume.now = super::now();
        volume.promised = self.promised();
        volume.most_memory = most_memory().saturating_sub(INDEXES.without(&self.index));
        Writer {
            shelf: self,
            volume,
            _for_all: ForAll::begin(),
        }
    }

    pub(super) fn promised(&self) -> Promise {
        *self.promised.lock()
    }

    /// Promises room for `more`, if `volume` has it beside everything that
    /// was promised before and a change of names. Returns whether it did.
    pub(super) fn promise(&self, volume: &Volume<Disk>, more: Promise) -> bool {
        let mut promised = self.promised.lock();
        let all = promised.and(more);
        let fits = volume.fits(all);
        if fits {
            *promised = all;
        }
        fits
    }

    /// Replaces a part of what was promised by another.
    pub(super) fn promise_instead(&self, old: Promise, new: Promise) {
        let mut promised = self.promised.lock();
        promised.blocks = promised.blocks + new.blocks - old.blocks;
        promised.rows = promised.rows + new.rows - old.rows;
    }

    /// Has about `want` pages of leaves go that the disk has too, if nobody
    /// has the volume, and returns how many went. If somebody has, that one
    /// does it, or the next one who changes the volume.
    pub(super) fn try_drop_leaves(&self, want: usize) -> usize {
        let Some(mut volume) = self.volume.try_write() else {
            self.ask(want);
            return 0;
        };
        let dropped = volume.drop_clean(want.saturating_mul(PAGE as usize));
        self.count(&volume);
        dropped / PAGE as usize
    }

    /// Has whoever takes the volume alone next let go of about `want` pages
    /// of leaves. Takes no lock.
    pub(super) fn ask(&self, want: usize) {
        self.asked
            .fetch_max(want.saturating_mul(PAGE as usize), Ordering::Relaxed);
    }

    /// Has all leaves go that the disk has too, and returns how many pages
    /// that frees.
    pub(super) fn drop_leaves(&self) -> usize {
        self.write_anyway().drop_clean(usize::MAX) / PAGE as usize
    }

    /// Lets go of leaves of `volume` if all volumes have too many or somebody
    /// asked for it.
    fn keep_to_bounds(&self, volume: &mut Volume<Disk>) {
        let most = self.most_leaves.load(Ordering::Relaxed);
        let too_many = (LEAVES.without(&self.leaves) + volume.memory()).saturating_sub(most);
        let asked = match self.asked.load(Ordering::Relaxed) {
            0 => 0,
            _ => self.asked.swap(0, Ordering::Relaxed),
        };
        // Those of others stay until memory is short, so one that has only a
        // few keeps them.
        let more = match volume.memory() > most / 8 {
            true if too_many > 0 => too_many + LEAST_DROPPED.min(most / 8),
            _ => 0,
        };
        if more.max(asked) > 0 {
            volume.drop_clean(more.max(asked));
        }
    }

    /// Has this volume let go of leaves once all have more than `bytes`, and
    /// free large files in parts of an eighth of that.
    #[cfg(feature = "ktest")]
    pub(super) fn limit_leaves(&self, bytes: usize) {
        self.most_leaves.store(bytes, Ordering::Relaxed);
        self.write_anyway().at_once = (bytes / 8 / Wanted::BYTES).max(2);
    }

    /// Says that it is time for a checkpoint, whatever the volume holds.
    #[cfg(feature = "ktest")]
    pub(super) fn always_holds_much(&self, always: bool) {
        self.always_holds_much.store(always, Ordering::Release);
    }

    /// Bytes of its leaves that are in memory, and of those that could go.
    #[cfg(feature = "ktest")]
    pub(super) fn leaves(&self) -> (usize, usize) {
        let volume = self.volume.read();
        (volume.memory(), volume.clean())
    }

    /// Blocks that data can have, as the last change left it.
    pub(super) fn available(&self) -> u64 {
        self.available.load(Ordering::Acquire)
    }

    /// Whether the volume takes no more changes until it is mounted anew.
    pub(super) fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Bytes that a checkpoint would have to send to blocks of files.
    pub(super) fn unsent(&self) -> usize {
        self.unsent.load(Ordering::Acquire)
    }

    /// Whether it is time for a checkpoint: the volume holds more in memory
    /// than a sixty-fourth of it, or the log has three quarters of what it
    /// may have.
    pub(super) fn holds_much(&self) -> bool {
        self.holds(1, 12)
    }

    /// Whether data of files has to wait for that checkpoint, as it comes
    /// faster than the disk takes it.
    pub(super) fn holds_too_much_data(&self) -> bool {
        self.holds(2, 14)
    }

    /// Whether every change has to wait for it. That is later than for data,
    /// so that who writes a lot keeps nobody else waiting, and before the
    /// volume takes a checkpoint by itself, in the middle of a change and
    /// with everything still to send.
    pub(super) fn holds_too_much(&self) -> bool {
        self.holds(4, 15)
    }

    /// Whether the volume holds more in memory than so many times its share,
    /// or in the log than so many sixteenths of the most.
    fn holds(&self, times: usize, sixteenths: usize) -> bool {
        #[cfg(feature = "ktest")]
        if self.always_holds_much.load(Ordering::Acquire) {
            return true;
        }
        let share = (mm::stats().total_bytes / 64) as usize;
        self.held.load(Ordering::Acquire) > times * share.clamp(LEAST_HELD, MOST_HELD)
            || self.logged.load(Ordering::Acquire) > MOST_LOGGED / 16 * sixteenths
    }
}

impl Drop for Shelf {
    fn drop(&mut self) {
        INDEXES.set(&self.index, 0);
        LEAVES.set(&self.leaves, 0);
        CLEAN.set(&self.clean, 0);
        DATA.set(&self.data, 0);
    }
}

pub(super) struct Writer<'a> {
    shelf: &'a Shelf,
    volume: WriteGuard<'a, Volume<Disk>>,
    /// The tree is the volume's, not of whoever changes it.
    _for_all: ForAll,
}

impl Deref for Writer<'_> {
    type Target = Volume<Disk>;

    fn deref(&self) -> &Self::Target {
        &self.volume
    }
}

impl DerefMut for Writer<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.volume
    }
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        self.shelf.keep_to_bounds(&mut self.volume);
        let available = self.volume.usage().available as u64;
        self.shelf.available.store(available, Ordering::Release);
        self.shelf.held.store(self.volume.held(), Ordering::Release);
        self.shelf
            .logged
            .store(self.volume.logged(), Ordering::Release);
        let unsent = self.volume.unsent();
        self.shelf.unsent.store(unsent, Ordering::Release);
        self.shelf.count(&self.volume);
        if self.volume.has_failed() {
            self.shelf.failed.store(true, Ordering::Release);
        }
    }
}

const _: () = assert!(cairn::BLOCK as u64 == PAGE);
