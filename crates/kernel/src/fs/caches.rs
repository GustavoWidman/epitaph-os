//! What filesystems keep in memory of what a disk or a server has, all of
//! them together: the pages of files that it does not have yet, and what can
//! go when memory runs low.

use alloc::sync::Arc;
use core::{
    iter::Sum,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

use vfs::{
    dirty::{Limits, Periods, Thresholds},
    PAGE_SIZE,
};

use super::{cairn, clock::Clocked, ext4, fuse, nfs, served, vfat};
use crate::{
    cgroup::memory::{in_use, Account, Choice, Kind, Reclaimer},
    mm::{
        self,
        tally::{self, Use},
    },
    sched::{self, WaitQueue},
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

/// `/proc/sys/vm/vfs_cache_pressure`: how often a look for memory comes by
/// inodes and names for a hundred times that it does by pages of files.
pub static PRESSURE: AtomicU32 = AtomicU32::new(EVEN);
/// As often.
const EVEN: u32 = 100;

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

/// All that a look for memory goes over: how much there is of each kind.
struct Everything {
    /// Pages of files.
    files: usize,
    /// Of disks.
    buffers: usize,
    inodes: usize,
}

impl Everything {
    fn now() -> Everything {
        Everything {
            files: in_use(Kind::File) as usize,
            buffers: ext4::buffers(),
            inodes: inodes().all,
        }
    }

    fn count(&self) -> usize {
        self.files + self.buffers + self.inodes
    }

    /// Looks at the next `visits` of everything, as many of each kind as its
    /// part of all of them, and lets those of `choice` go that nobody needs
    /// and nobody used since the last look at them. A page of a file goes for a
    /// page, some inodes go for one, and names, which hold inodes, for none.
    /// Returns about how many pages went, no more than `visits`.
    fn look(&self, choice: &Choice, visits: usize) -> usize {
        static LOOKED_AT: AtomicU64 = AtomicU64::new(0);
        let share = Share {
            from: LOOKED_AT.fetch_add(visits as u64, Ordering::Relaxed),
            visits: visits as u64,
            all: self.count().max(1) as u64,
            pressure: PRESSURE.load(Ordering::Relaxed),
        };
        let dropped = sweep_files(choice, visits, &mut share.of(self.files))
            + ext4::sweep_disks(choice, visits, &share);
        vfs::forget_idle_names(share.of_known(vfs::name_buckets()));
        dropped + ext4::forget_idle(choice, &share) + cairn::forget_idle(choice, &share)
    }
}

/// A part of all that there is, which a look goes over next: `visits` of
/// `all`, after `from` of them.
pub(crate) struct Share {
    from: u64,
    visits: u64,
    all: u64,
    /// [`PRESSURE`]
    pressure: u32,
}

impl Share {
    #[cfg(feature = "ktest")]
    pub(crate) fn new([from, visits, all]: [u64; 3], pressure: u32) -> Share {
        Share {
            from,
            visits,
            all,
            pressure,
        }
    }

    /// How many of `count` things, which are among all, are in it. Of few
    /// things that is none most of the time.
    pub(crate) fn of(&self, count: usize) -> usize {
        self.part(count, 1, 1)
    }

    /// The same for inodes and names, as often as [`PRESSURE`] says, but for
    /// none twice.
    pub(crate) fn of_known(&self, count: usize) -> usize {
        self.part(count, self.pressure, EVEN).min(count)
    }

    /// [`Self::of`], `times` in `each` times.
    fn part(&self, count: usize, times: u32, each: u32) -> usize {
        let (times, each) = (u128::from(times), u128::from(each));
        let all = u128::from(self.all) * each;
        let before = |at: u64| u128::from(at) * count as u128 * times / all;
        (before(self.from + self.visits) - before(self.from)) as usize
    }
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

/// Drops up to about `want` pages of `choice` that no one maps and that were
/// not used since the last look came by, and of what is known of files. Looks
/// at some for each that it wants, from where the last look ended, and returns
/// about how many went. Waits for spin locks only.
fn sweep(choice: &Choice, want: usize) -> usize {
    look_at(
        &Everything::now(),
        choice,
        want,
        want.saturating_mul(VISITS),
    )
}

/// Goes on with looks at `all` until about `want` pages went, or for as long
/// as `visits` are left.
fn look_at(all: &Everything, choice: &Choice, want: usize, mut visits: usize) -> usize {
    let mut dropped = 0;
    while dropped < want && visits > 0 {
        let some = (want - dropped).clamp(LEAST_LOOK, MOST_LOOK).min(visits);
        dropped += all.look(choice, some);
        visits -= some;
        sched::reschedule_if_needed();
    }
    dropped
}

/// Drops up to about `want` pages for a machine short of memory of what
/// nobody uses: clean pages of files of `choice` that no one maps, and what is
/// known of files, each in proportion to how much there is of it. Returns about
/// how many went, 0 only if nothing could. Waits for spin locks only.
pub fn drop_all_unused(choice: &Choice, want: usize) -> usize {
    /// How much there was when nothing of it could go, and 0 once something
    /// did. For as long as there is no more than that, it has to stay most
    /// likely still, and each page is looked at only once.
    static STAYED: AtomicUsize = AtomicUsize::new(0);
    let all = Everything::now();
    let there = all.count();
    let dropped = match there <= STAYED.load(Ordering::Relaxed) {
        true => drop_the_rest(choice, want),
        false => match look_at_all(&all, choice, want) {
            dropped if dropped >= want => dropped,
            // The looks pass over what is locked, and others that look at the
            // same time take a part of each turn. What this says of nothing has
            // a process end.
            0 => drop_the_rest(choice, want),
            dropped if PRESSURE.load(Ordering::Relaxed) == 0 => dropped,
            dropped => dropped + drop_names(want - dropped),
        },
    };
    if dropped > 0 || !choice.may_deepen() {
        let stays = if dropped == 0 { there } else { 0 };
        STAYED.store(stays, Ordering::Relaxed);
    }
    #[cfg(feature = "ktest")]
    if dropped == 0 {
        check_all_are_known();
    }
    dropped
}

/// The looks of [`drop_all_unused`] at everything in proportion.
fn look_at_all(all: &Everything, choice: &Choice, want: usize) -> usize {
    // What was noted before says nothing of these looks.
    choice.found_used();
    let mut dropped = look_at(all, choice, want, all.count());
    // What was used lately goes the second time.
    if dropped < want && choice.found_used() {
        dropped += look_at(all, choice, want - dropped, all.count());
    }
    dropped
}

/// Drops names that hold each other or inodes elsewhere, which are not in the
/// looks, and leaves of trees for up to `want` pages.
fn drop_names(want: usize) -> usize {
    super::forget_names();
    cairn::drop_leaves(want)
}

/// Goes over everything, and waits for the locks: over pages first, and over
/// what is known of files only if none went.
fn drop_the_rest(choice: &Choice, want: usize) -> usize {
    match reclaim_of(choice, want) {
        0 => match drop_names(want) {
            0 => forget_unused(want),
            leaves => leaves,
        },
        pages => pages,
    }
}

/// Has looks for memory go over everything once.
#[cfg(feature = "ktest")]
pub fn look_at_everything() {
    let all = Everything::now();
    let choice = Choice::new(None, Reclaimer::Direct);
    look_at(&all, &choice, usize::MAX, all.count());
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
/// only looks at a few pages more: 0 does not say that nothing could go. It
/// does look on while unused inodes are a good part of everything, so that no
/// page of a program goes to swap in their place.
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
        let all = Everything::now();
        let want = want.min(MOST_SWEPT);
        let pressure = PRESSURE.load(Ordering::Relaxed).min(EVEN) as usize;
        let unused = inodes().unused_pages() * pressure / EVEN as usize;
        let visits = match unused > 0 && unused * VISITS >= all.count() {
            true => 2 * all.count(),
            false => want * VISITS,
        };
        return look_at(&all, choice, want, visits);
    }
    let dropped = drop_all_unused(choice, want);
    let now = time::now();
    let rest = now.saturating_duration_since(began) * REST;
    NEXT.store((now + rest).as_nanos(), Ordering::Relaxed);
    dropped
}

/// How much one look goes over at least, and at most.
const LEAST_LOOK: usize = 64;
const MOST_LOOK: usize = 4096;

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
        .chain(vfat::pages::clocked())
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
    // The rest of a turn for either, and a whole one.
    drop_in_turns(choice, want, &[false, true, true])
}

/// Drops pages of files that nobody uses, or if there are none, some that
/// programs map and did not use since the last turn over all of them. However
/// long that takes, it returns 0 only if there are none of either.
pub fn drop_idle(choice: &Choice, want: usize) -> usize {
    // A look for a group is always at all that it has.
    let unused = match choice.account() {
        None => drop_all_unused(choice, want),
        Some(_) => 0,
    };
    match unused {
        // The rest of a turn, and a whole one for those before it.
        0 => drop_in_turns(choice, want, &[false, false]),
        _ => unused,
    }
}

/// Goes to the end of all pages that programs map once for each of `turns`,
/// until some went: any page, or only one that no program used since the last
/// turn.
fn drop_in_turns(choice: &Choice, want: usize, turns: &[bool]) -> usize {
    for shared in clocked() {
        for &any in turns {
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
    let choice = Choice::new(None, Reclaimer::Direct);
    let mut visits = want.saturating_mul(VISITS);
    match sweep_files(&choice, want, &mut visits) {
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
    /// make this less than it is.
    pub(crate) fn unused_beside(&self, names: usize) -> usize {
        self.all.saturating_sub(self.dirty + names)
    }

    /// See [`Self::unused_beside`].
    pub fn unused(&self) -> usize {
        self.unused_beside(vfs::dentries_in_use() + vfs::notify::held_inodes())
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

/// Forgets about `want` pages' worth of inodes that nothing holds, whoever used
/// them, and returns how many pages that may free.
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
            &|want| vfat::pages::unmap_of(choice, want),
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
    vfat::pages::write_back_of(account);
}

/// Whether pages that are charged to `account` or below it, or any, may go
/// soon: a server or a flusher that [`write_back_of`] left them to is writing
/// them, or since [`left_written`] returned `before` such a flusher got through
/// or a file was passed over that somebody else writes. Waits for spin locks
/// only.
pub fn may_go_soon(account: Option<&Account>, before: usize) -> bool {
    let is_left = || ext4::is_writing_for_memory() || cairn::is_writing_for_memory();
    // The count comes last, as a flusher that is through counts itself first.
    served::is_writing_of(account) || account.is_none() && is_left() || left_written() != before
}

/// How often a flusher got through with what [`write_back_of`] left to it, or
/// that passed over a file as somebody else writes it.
pub fn left_written() -> usize {
    LEFT_WRITTEN.load(Ordering::Acquire)
}

static LEFT_WRITTEN: AtomicUsize = AtomicUsize::new(0);

/// A reclaim leaves a file to somebody else who writes it back, and whom it
/// must not wait for, as that one may wait for memory. The pages may go once
/// they are written.
pub(super) fn pass_over() {
    LEFT_WRITTEN.fetch_add(1, Ordering::Release);
}

/// How many flushers have yet to do what [`write_back_of`] left to them.
pub fn flushers_due() -> usize {
    FLUSHERS_DUE.load(Ordering::Relaxed)
}

static FLUSHERS_DUE: AtomicUsize = AtomicUsize::new(0);

/// What a reclaim leaves to the flusher of a filesystem.
#[derive(Default)]
pub(super) struct ForMemory(AtomicBool);

impl ForMemory {
    /// Leaves it to the flusher, which waits in `flusher`.
    pub(super) fn leave_to(&self, flusher: &WaitQueue) {
        if !self.0.swap(true, Ordering::Release) {
            FLUSHERS_DUE.fetch_add(1, Ordering::Relaxed);
        }
        flusher.wake_all();
    }

    /// Whether the flusher has yet to do it, or is at it.
    pub(super) fn is_due(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// The flusher is through with it.
    pub(super) fn is_done(&self) {
        LEFT_WRITTEN.fetch_add(1, Ordering::Release);
        self.ends();
    }

    fn ends(&self) {
        if self.0.swap(false, Ordering::Release) {
            FLUSHERS_DUE.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Drop for ForMemory {
    /// The flusher of a filesystem that is unmounted leaves it.
    fn drop(&mut self) {
        self.ends();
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
