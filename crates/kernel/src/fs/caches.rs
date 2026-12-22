//! What the filesystems on disks keep in memory, all of them together: the
//! pages of files that the disk does not have yet, and what can go when
//! memory runs low.

use core::sync::atomic::{AtomicUsize, Ordering};

use vfs::PAGE_SIZE;

use super::{cairn, ext4, vfat};
use crate::{cgroup::memory::Account, mm};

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
    let want = pages.clamp(LEAST_ROOM, MOST_ROOM);
    let mut visits = want * VISITS;
    let dropped = ext4::sweep(want, &mut visits);
    if dropped < want {
        cairn::sweep(want - dropped, &mut visits);
    }
}

/// How many pages [`make_room`] frees at least, which pays for the look.
const LEAST_ROOM: usize = 32;
/// And at most, as it holds locks for as long as it takes.
const MOST_ROOM: usize = 256;
/// How many pages reclaim looks at for each that it wants. A sweep drops a
/// page the second time it comes by, so two do when all of the cache can go;
/// the rest is for pages that cannot.
const VISITS: usize = 16;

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

/// Writes back and commits every mounted filesystem, as `sync` asks.
pub fn sync_all() {
    ext4::sync_all();
    cairn::sync_all();
    vfat::sync_all();
}
