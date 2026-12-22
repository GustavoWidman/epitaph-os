//! What the filesystems on disks keep in memory, all of them together: the
//! pages of files that the disk does not have yet, and what can go when
//! memory runs low.

use alloc::sync::Arc;
use core::{
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use vfs::PAGE_SIZE;

use super::{cairn, clock::Clocked, ext4, vfat};
use crate::{
    cgroup::memory::Account,
    mm,
    time::{self, Instant},
};

const PAGE: u64 = PAGE_SIZE as u64;

/// File pages changed since the disk had them, across every mount.
pub(super) static DIRTY: AtomicUsize = AtomicUsize::new(0);
pub(super) static WRITING: AtomicUsize = AtomicUsize::new(0);

/// Pages taken off the dirty list until the writeback settles.
pub fn writeback_pages() -> usize {
    WRITING.load(Ordering::Relaxed)
}

/// How many pages of files changed since the disk had them.
pub fn dirty_pages() -> usize {
    DIRTY.load(Ordering::Relaxed)
}

/// The dirty pages of every file, and how many there could be: those and
/// free memory.
pub(super) fn dirty_and_dirtyable() -> (usize, usize) {
    let free = (mm::stats().free_bytes / PAGE) as usize;
    let dirty = dirty_pages();
    (dirty, free + dirty)
}

/// Frees memory when it runs low, so that the cache can have `pages` more:
/// drops about as many clean pages that no one maps. No more than that, as
/// what others just read ahead is among them.
pub(super) fn make_room(pages: usize) {
    let stats = mm::stats();
    if stats.free_bytes > stats.total_bytes / 32 {
        return;
    }
    sweep(pages.clamp(LEAST_ROOM, MOST_ROOM));
}

/// Drops up to `want` clean file pages that no one maps and that were not
/// used since the last sweep came by, and returns how many. It looks at some
/// pages for each that it wants, from where the last sweep ended, so that it
/// may find none though some could go. Never waits for a lock and allocates
/// nothing.
fn sweep(want: usize) -> usize {
    let mut visits = want.saturating_mul(VISITS);
    match ext4::sweep(want, &mut visits) {
        dropped if dropped < want => dropped + cairn::sweep(want - dropped, &mut visits),
        dropped => dropped,
    }
}

/// Drops up to about `want` clean file pages that no one maps, and returns
/// how many. It looks at all of the cache if a [`sweep`] finds none, but not
/// for a second after that found fewer than it wanted: a large cache whose
/// pages are all mapped or dirty must not cost its length each time that
/// memory is short. Waits for spin locks only.
pub fn drop_unused(want: usize) -> usize {
    const NOT_FOR: Duration = Duration::from_secs(1);
    /// When it may look at all of them again, in ns after the start.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dropped = sweep(want);
    let next = Instant::from_nanos(NEXT.load(Ordering::Relaxed));
    if dropped > 0 || time::now() < next {
        return dropped;
    }
    let dropped = reclaim_of(None, want);
    if dropped < want {
        let next = time::now() + NOT_FOR;
        NEXT.store(next.as_nanos(), Ordering::Relaxed);
    }
    dropped
}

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
    ext4::clocked().chain(cairn::clocked())
}

/// Drops up to about `want` clean file pages that programs map and did not
/// use since the last turn over all of them, from every mounted filesystem,
/// and returns how many. It looks at some pages for each that it wants, and
/// at no page twice in a second, so that it may find none though some could
/// go. Waits for spin locks only.
pub fn drop_mapped(want: usize) -> usize {
    let mut visits = want.saturating_mul(VISITS);
    let mut dropped = 0;
    for shared in clocked() {
        if dropped >= want || visits == 0 {
            break;
        }
        dropped += shared.drop_mapped(want - dropped, &mut visits, false).0;
    }
    dropped
}

/// [`drop_mapped`] for when nothing else is left to go: looks at every page
/// that programs map, and when they used all of them, drops those that are
/// next. Returns 0 only if none can go.
pub fn drop_used(want: usize) -> usize {
    for shared in clocked() {
        // The rest of a turn for either, and a whole one.
        for any in [false, true, true] {
            loop {
                let mut visits = want.saturating_mul(VISITS);
                match shared.drop_mapped(want, &mut visits, any) {
                    (0, true) => break,
                    (0, false) => {}
                    (dropped, _) => return dropped,
                }
            }
        }
    }
    0
}

/// Drops up to about `want` clean cache pages no one maps, from every
/// mounted filesystem. Never waits for a lock, so it may run where an
/// allocation failed. Returns how many it dropped.
pub fn reclaim(want: usize) -> usize {
    in_turn(want, ext4::reclaim, cairn::reclaim)
}

/// Drops up to about `want` clean file pages that are charged to `account`
/// or below it, or any, and that no one maps, and returns how many. Waits for
/// spin locks only.
pub fn reclaim_of(account: Option<&Account>, want: usize) -> usize {
    in_turn(
        want,
        |want| ext4::reclaim_of(account, want),
        |want| cairn::reclaim_of(account, want),
    )
}

/// Forgets about `want` pages' worth of inodes that nothing holds, and
/// returns how many pages that may free.
pub fn forget_unused(want: usize) -> usize {
    in_turn(want, ext4::forget_unused, cairn::forget_unused)
}

/// Unmaps up to about `want` clean file pages that are charged to `account`
/// or below it, or any, from every address space, and returns how many. Waits
/// for spin locks only.
pub fn unmap_of(account: Option<&Account>, want: usize) -> usize {
    in_turn(
        want,
        |want| ext4::unmap_of(account, want),
        |want| cairn::unmap_of(account, want),
    )
}

fn in_turn(want: usize, first: impl Fn(usize) -> usize, second: impl Fn(usize) -> usize) -> usize {
    let done = first(want);
    match want.saturating_sub(done) {
        0 => done,
        left => done + second(left),
    }
}

/// Writes every file back that has pages charged to `account` or below it, or
/// any.
pub fn write_back_of(account: Option<&Account>) {
    ext4::write_back_of(account);
    cairn::write_back_of(account);
}

/// Has the flushers write every file back now, for a caller that does not
/// wait for them.
pub fn write_back_soon() {
    ext4::kick_all();
    cairn::kick_all();
}

/// Writes back and commits every mounted filesystem, as `sync` asks.
pub fn sync_all() {
    ext4::sync_all();
    cairn::sync_all();
    vfat::sync_all();
}
