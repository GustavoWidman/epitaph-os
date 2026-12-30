//! What filesystems keep in memory of what a disk or a server has, all of
//! them together: the pages of files that it does not have yet, and what can
//! go when memory runs low.

use alloc::sync::Arc;
use core::{
    iter::Sum,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use vfs::{
    dirty::{Limits, Periods, Thresholds},
    PAGE_SIZE,
};

use super::{cairn, clock::Clocked, ext4, fuse, nfs, served, vfat};
use crate::{
    cgroup::memory::{Account, Choice, Reclaimer},
    mm::{
        self,
        tally::{self, Use},
    },
    sched::WaitQueue,
    time,
};

const PAGE: u64 = PAGE_SIZE as u64;

/// File pages changed since the disk had them, across every mount of a disk.
pub(super) static DIRTY: AtomicUsize = AtomicUsize::new(0);
pub(super) static WRITING: AtomicUsize = AtomicUsize::new(0);

/// Pages taken off the dirty list until the writeback settles.
pub fn writeback_pages() -> usize {
    WRITING.load(Ordering::Relaxed) + served::writeback_pages()
}

/// How many pages of files changed since the disk or the server had them.
pub fn dirty_pages() -> usize {
    DIRTY.load(Ordering::Relaxed) + served::dirty_pages()
}

/// Pages that stay in memory until a server answers that does not.
pub fn stuck_pages() -> usize {
    nfs::stuck_pages()
}

/// Those of them that wait for a disk. Who writes to a disk must not wait for
/// a server, so no more than these hold a writer back.
pub(super) fn dirty_for_disks() -> usize {
    DIRTY.load(Ordering::Relaxed)
}

/// The settings of how many pages may be dirty.
pub static DIRTY_LIMITS: Limits = Limits::new();

/// The settings of how long pages stay dirty.
pub static DIRTY_PERIODS: Periods = Periods::new();

/// Has every flusher go by [`DIRTY_PERIODS`] as they are now.
pub fn periods_changed() {
    ext4::wake_flushers();
    cairn::wake_flushers();
}

/// How many pages may be dirty, of those that are and free memory. Dirty
/// pages cannot be dropped for room, so memory that programs hold does not
/// count.
pub fn dirty_thresholds() -> Thresholds {
    let stats = mm::stats();
    let dirtyable = (stats.free_bytes / PAGE) as usize + dirty_pages();
    let reserve = stats.total_bytes / PAGE / LEAST_FREE;
    DIRTY_LIMITS.thresholds(dirtyable, reserve as usize)
}

/// Whether `pages` more may be dirty before their writers have to wait.
pub(super) fn may_be_dirty(pages: usize) -> bool {
    dirty_for_disks() + pages <= dirty_thresholds().most
}

/// Frees memory when it runs low, so that the cache can have `pages` more:
/// drops about as many clean pages that no one maps. No more than that, as
/// what others just read ahead is among them.
pub(super) fn make_room(pages: usize) {
    let stats = mm::stats();
    if stats.free_bytes > stats.total_bytes / LEAST_FREE {
        return;
    }
    let choice = Choice::new(None, Reclaimer::Direct);
    sweep(&choice, pages.clamp(LEAST_ROOM, MOST_ROOM));
}

/// Drops up to `want` clean pages of files of `choice` that no one maps and
/// that were not used since the last sweep came by, for as long as `visits` are
/// left, and returns how many. Goes on where the last one ended, over one
/// filesystem after the other. Never waits for a lock.
fn sweep_files(choice: &Choice, want: usize, visits: &mut usize) -> usize {
    type Sweep = fn(usize, &Choice, usize, &mut usize) -> Option<(usize, bool)>;
    const ALL: [Sweep; 3] = [ext4::sweep, cairn::sweep, |nth, choice, want, visits| {
        (nth == 0).then(|| served::sweep(choice, want, visits))
    }];
    /// The filesystem it goes on with: which of `ALL` has it, and the number
    /// it has there.
    static AT: AtomicU64 = AtomicU64::new(0);
    let at = AT.load(Ordering::Relaxed);
    let (mut kind, mut nth) = ((at >> 32) as usize, at as u32 as usize);
    let mut dropped = 0;
    let mut ends = 0;
    // Once around, and the rest of the one it began with.
    while dropped < want && *visits > 0 && ends <= ALL.len() {
        match ALL[kind](nth, choice, want - dropped, visits) {
            Some((gone, is_over)) => {
                dropped += gone;
                nth += usize::from(is_over);
                if !is_over {
                    break;
                }
            }
            None => {
                (kind, nth) = ((kind + 1) % ALL.len(), 0);
                ends += 1;
            }
        }
    }
    AT.store((kind as u64) << 32 | nth as u64, Ordering::Relaxed);
    dropped
}

/// Drops up to `want` clean pages of `choice` that no one maps and that were
/// not used since the last sweep came by, and of the disks. Looks at some for
/// each that it wants, from where that one ended, and returns how many it
/// dropped.
fn sweep(choice: &Choice, want: usize) -> usize {
    let mut visits = want.saturating_mul(VISITS);
    let dropped = sweep_files(choice, want, &mut visits);
    dropped + ext4::reclaim_disks(choice, want.saturating_sub(dropped))
}

/// Drops up to about `want` pages for a machine short of memory of what
/// nobody uses: clean pages of files of `choice` that no one maps, then what
/// is known of files. Returns how many went. Waits for spin locks only.
pub fn drop_all_unused(choice: &Choice, want: usize) -> usize {
    let dropped = reclaim_of(choice, want);
    if dropped >= want {
        return dropped;
    }
    super::forget_names();
    let dropped = dropped + forget_unused(want - dropped);
    #[cfg(feature = "ktest")]
    if dropped == 0 {
        check_all_are_known();
    }
    dropped
}

/// Panics if a file has pages that no look for memory finds.
#[cfg(feature = "ktest")]
pub fn check_all_are_known() {
    let unknown = ext4::unknown() + cairn::unknown() + served::unknown();
    assert!(
        unknown == 0,
        "reclaim does not know of {unknown} files with pages"
    );
}

/// [`drop_all_unused`] at a bounded cost. Where programs map most of the
/// cache, a look at all of it takes long and finds next to nothing. So one is
/// the last for [`REST`] times as long as it took, and until then each call
/// only looks at a few pages more: 0 does not say that nothing could go.
pub fn drop_unused(choice: &Choice, want: usize) -> usize {
    /// When the next look at all of them may start, in ns since boot, or
    /// `u64::MAX` while one is under way.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    const REST: u32 = 16;
    let began = time::now();
    let next = NEXT.load(Ordering::Relaxed);
    let is_due = began.as_nanos() >= next
        && NEXT
            .compare_exchange(next, u64::MAX, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok();
    if !is_due {
        return sweep(choice, want.min(MOST_SWEPT));
    }
    let dropped = drop_all_unused(choice, want);
    let now = time::now();
    let rest = now.saturating_duration_since(began) * REST;
    NEXT.store((now + rest).as_nanos(), Ordering::Relaxed);
    dropped
}

/// The most pages that [`drop_unused`] wants from a sweep.
const MOST_SWEPT: usize = 1024;

/// The part of all memory that stays free: [`make_room`] drops clean pages
/// below it, and dirty ones take none of it.
const LEAST_FREE: u64 = 32;

/// How many pages [`make_room`] frees at least, which pays for the look.
const LEAST_ROOM: usize = 32;
/// And at most, as it holds locks for as long as it takes.
const MOST_ROOM: usize = 256;
/// How many pages reclaim looks at for each that it wants. A sweep drops a
/// page the second time it comes by, so two do when all of the cache can go;
/// the rest is for pages that cannot.
const VISITS: usize = 16;

/// Every mounted filesystem with a clock for the pages that programs map.
fn clocked() -> impl Iterator<Item = Arc<dyn Clocked>> {
    ext4::clocked()
        .chain(cairn::clocked())
        .chain(fuse::clocked())
        .chain(nfs::clocked())
}

/// Drops up to about `want` clean file pages of `choice` that programs map and
/// did not use since the last turn over all of them, from every mounted
/// filesystem, and returns how many. It looks at some pages for each that it
/// wants, and at no page twice in a second, so that it may find none though
/// some could go. Waits for spin locks only.
pub fn drop_mapped(choice: &Choice, want: usize) -> usize {
    let mut visits = want.saturating_mul(VISITS);
    let mut dropped = 0;
    for shared in clocked() {
        if dropped >= want || visits == 0 {
            break;
        }
        dropped += shared
            .drop_mapped(choice, want - dropped, &mut visits, false)
            .0;
    }
    dropped
}

/// [`drop_mapped`] for when nothing else is left to go: looks at every page
/// that programs map, and when they used all of them, drops those that are
/// next. Returns 0 only if none can go.
pub fn drop_used(choice: &Choice, want: usize) -> usize {
    for shared in clocked() {
        // The rest of a turn for either, and a whole one.
        for any in [false, true, true] {
            loop {
                let mut visits = want.saturating_mul(VISITS);
                match shared.drop_mapped(choice, want, &mut visits, any) {
                    (0, true) => break,
                    (0, false) => {}
                    (dropped, _) => return dropped,
                }
            }
        }
    }
    0
}

/// Drops up to about `want` clean cache pages no one maps where an allocation
/// failed, and returns how many: those that a sweep finds, or else any. Never
/// waits for a lock.
pub fn reclaim_at_once(want: usize) -> usize {
    match sweep(&Choice::new(None, Reclaimer::Direct), want) {
        0 => reclaim(want),
        dropped => dropped,
    }
}

/// Drops up to about `want` clean cache pages no one maps, from every
/// mounted filesystem, and only without any other also those that
/// `memory.low` protects. Never waits for a lock. Returns how many it dropped.
pub fn reclaim(want: usize) -> usize {
    let choice = Choice::new(None, Reclaimer::Direct);
    loop {
        let dropped = in_turn(
            want,
            [
                &|want| ext4::reclaim(&choice, want),
                &|want| cairn::reclaim(&choice, want),
                &|want| served::reclaim(&choice, want),
            ],
        );
        if dropped > 0 || !choice.deepen() {
            return dropped;
        }
    }
}

/// Drops up to about `want` clean file pages of `choice` that no one maps, and
/// returns how many. Waits for spin locks only.
pub fn reclaim_of(choice: &Choice, want: usize) -> usize {
    in_turn(
        want,
        [
            &|want| ext4::reclaim_of(choice, want),
            &|want| cairn::reclaim_of(choice, want),
            &|want| served::reclaim_of(choice, want),
        ],
    )
}

/// The inodes of files on disks that are in memory.
#[derive(Clone, Copy, Default)]
pub struct Inodes {
    pub all: usize,
    /// Those that the disk does not have as they are.
    dirty: usize,
    /// Of all of them.
    bytes: usize,
}

impl Inodes {
    /// `all` nodes of the type `T`, of which `dirty` have yet to be written.
    pub(super) fn of<T>(all: usize, dirty: usize) -> Inodes {
        Inodes {
            all,
            dirty,
            bytes: all * mm::slab_share::<T>(),
        }
    }

    /// At least how many of them nothing needs, when files have `names` in
    /// use: each counts as one that holds an inode here, so files elsewhere
    /// and what the table of names keeps make this less than it is.
    pub(crate) fn unused_beside(&self, names: usize) -> usize {
        self.all.saturating_sub(self.dirty + names)
    }

    /// See [`Self::unused_beside`].
    pub fn unused(&self) -> usize {
        self.unused_beside(vfs::dentries() + vfs::notify::held_inodes())
    }

    /// How many pages of slabs the unused ones take.
    fn unused_pages(&self) -> usize {
        match self.all {
            0 => 0,
            all => self.unused() * (self.bytes / all) / PAGE_SIZE,
        }
    }
}

impl Sum for Inodes {
    fn sum<I: Iterator<Item = Inodes>>(each: I) -> Inodes {
        each.fold(Inodes::default(), |sum, more| Inodes {
            all: sum.all + more.all,
            dirty: sum.dirty + more.dirty,
            bytes: sum.bytes + more.bytes,
        })
    }
}

/// See [`Inodes`].
pub fn inodes() -> Inodes {
    [ext4::inodes(), cairn::inodes()].into_iter().sum()
}

/// What filesystems know of their disks besides the pages of files, and could
/// read again, in pages.
#[derive(Clone, Copy)]
pub struct Known {
    /// Inodes, which are in the heap's slabs.
    inodes: u64,
    /// Leaves of trees, which are among its larger buffers.
    trees: u64,
    /// Pages of the disks themselves, which `Buffers` has.
    buffers: u64,
}

impl Known {
    pub fn now() -> Known {
        Known {
            inodes: inodes().unused_pages() as u64,
            trees: (cairn::reclaimable() / PAGE_SIZE) as u64,
            buffers: ext4::buffers() as u64,
        }
    }

    /// All that could go.
    pub fn all(&self) -> u64 {
        self.reclaimable() + self.buffers
    }

    /// What `SReclaimable` says.
    pub fn reclaimable(&self) -> u64 {
        self.inodes + self.trees
    }

    /// What `SUnreclaim` says.
    pub fn slabs_that_stay(&self) -> u64 {
        tally::pages(Use::Slabs).saturating_sub(self.inodes)
    }

    /// What `VmallocUsed` says.
    pub fn buffers_that_stay(&self) -> u64 {
        tally::pages(Use::Buffers).saturating_sub(self.trees) + held_pages() as u64
    }
}

/// How many pages filesystems hold for the disk that are neither those of
/// files nor in the heap's counts.
fn held_pages() -> usize {
    cairn::held_data() / PAGE_SIZE
}

/// Forgets about `want` pages' worth of inodes that nothing holds, then of
/// what the filesystems know of their disks, and returns how many pages that
/// may free.
pub fn forget_unused(want: usize) -> usize {
    in_turn(want, [&ext4::forget_unused, &cairn::forget_unused])
}

/// Unmaps up to about `want` clean file pages of `choice` from every address
/// space, and returns how many. Waits for spin locks only.
pub fn unmap_of(choice: &Choice, want: usize) -> usize {
    in_turn(
        want,
        [
            &|want| ext4::unmap_of(choice, want),
            &|want| cairn::unmap_of(choice, want),
            &|want| fuse::unmap_of(choice, want),
            &|want| nfs::unmap_of(choice, want),
        ],
    )
}

/// Has one after the other do its part until about `want` is done.
fn in_turn<const N: usize>(want: usize, all: [&dyn Fn(usize) -> usize; N]) -> usize {
    all.iter()
        .fold(0, |done, part| match want.saturating_sub(done) {
            0 => done,
            left => done + part(left),
        })
}

/// Writes every file back that has pages charged to `account` or below it, or
/// any. Waits for disks, but for no server. For the whole machine it waits for
/// no loop disk either, whose worker may itself need memory: the flushers of
/// the filesystems there do that part, and [`may_go_soon`] tells of them.
pub fn write_back_of(account: Option<&Account>) {
    ext4::write_back_of(account);
    cairn::write_back_of(account);
    fuse::write_back_of(account);
    nfs::write_back_of(account);
}

/// Whether pages that are charged to `account` or below it, or any, may go
/// soon, as a server or a flusher that [`write_back_of`] left them to is
/// writing them, or such a flusher got through since [`left_written`] returned
/// `before`. Waits for spin locks only.
pub fn may_go_soon(account: Option<&Account>, before: usize) -> bool {
    // In this order, as a flusher that is through counts itself first.
    let is_left = || {
        ext4::is_writing_for_memory() || cairn::is_writing_for_memory() || left_written() != before
    };
    served::is_writing_of(account) || account.is_none() && is_left()
}

/// How often a flusher got through with what [`write_back_of`] left to it.
pub fn left_written() -> usize {
    LEFT_WRITTEN.load(Ordering::Acquire)
}

static LEFT_WRITTEN: AtomicUsize = AtomicUsize::new(0);

/// What a reclaim leaves to the flusher of a filesystem.
#[derive(Default)]
pub(super) struct ForMemory(AtomicBool);

impl ForMemory {
    /// Leaves it to the flusher, which waits in `flusher`.
    pub(super) fn leave_to(&self, flusher: &WaitQueue) {
        self.0.store(true, Ordering::Release);
        flusher.wake_all();
    }

    /// Whether the flusher has yet to do it, or is at it.
    pub(super) fn is_due(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// The flusher is through with it.
    pub(super) fn is_done(&self) {
        LEFT_WRITTEN.fetch_add(1, Ordering::Release);
        self.0.store(false, Ordering::Release);
    }
}

/// Writes back and commits every mounted filesystem, as `sync` asks. A FUSE
/// server gets what changed without a wait for it. One of NFS is waited for, by
/// a caller that can be killed, and after every disk has what is its own.
pub fn sync_all() {
    fuse::write_back();
    nfs::write_back();
    ext4::sync_all();
    cairn::sync_all();
    vfat::sync_all();
    nfs::sync_all();
}
