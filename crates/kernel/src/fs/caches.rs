//! What filesystems keep in memory of what a disk or a server has, all of
//! them together: the pages of files that it does not have yet, and what can
//! go when memory runs low.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use vfs::PAGE_SIZE;

use super::{cairn, clock::Clocked, ext4, fuse, vfat};
use crate::{
    cgroup::memory::{Account, Choice},
    mm, time,
};

const PAGE: u64 = PAGE_SIZE as u64;

/// File pages changed since the disk had them, across every mount of a disk.
pub(super) static DIRTY: AtomicUsize = AtomicUsize::new(0);
pub(super) static WRITING: AtomicUsize = AtomicUsize::new(0);

/// Pages taken off the dirty list until the writeback settles.
pub fn writeback_pages() -> usize {
    WRITING.load(Ordering::Relaxed) + fuse::writeback_pages()
}

/// How many pages of files changed since the disk or the server had them.
pub fn dirty_pages() -> usize {
    DIRTY.load(Ordering::Relaxed) + fuse::dirty_pages()
}

/// The dirty pages of every file on a disk, and how many there could be:
/// those and free memory. Those of servers are left out, as who writes to a
/// disk must not wait for a server.
pub(super) fn dirty_and_dirtyable() -> (usize, usize) {
    let free = (mm::stats().free_bytes / PAGE) as usize;
    let dirty = DIRTY.load(Ordering::Relaxed);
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
    let choice = Choice::new(None);
    sweep(&choice, pages.clamp(LEAST_ROOM, MOST_ROOM));
}

/// Drops up to `want` clean pages of `choice` that no one maps and that were
/// not used since the last sweep came by. Looks at some for each that it
/// wants, from where that one ended, and returns how many it dropped.
fn sweep(choice: &Choice, want: usize) -> usize {
    let mut visits = want.saturating_mul(VISITS);
    let mut dropped = ext4::sweep(choice, want, &mut visits);
    dropped += cairn::sweep(choice, want.saturating_sub(dropped), &mut visits);
    dropped + fuse::sweep(choice, want.saturating_sub(dropped), &mut visits)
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
    dropped + forget_unused(want - dropped)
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
    match sweep(&Choice::new(None), want) {
        0 => reclaim(want),
        dropped => dropped,
    }
}

/// Drops up to about `want` clean cache pages no one maps, from every
/// mounted filesystem, and only without any other also those that
/// `memory.low` protects. Never waits for a lock. Returns how many it dropped.
pub fn reclaim(want: usize) -> usize {
    let choice = Choice::new(None);
    loop {
        let dropped = in_turn(
            want,
            [
                &|want| ext4::reclaim(&choice, want),
                &|want| cairn::reclaim(&choice, want),
                &|want| fuse::reclaim(&choice, want),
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
            &|want| fuse::reclaim_of(choice, want),
        ],
    )
}

/// How many pages filesystems keep of what they have on their disks besides
/// files, and could give back.
pub fn reclaimable_pages() -> usize {
    cairn::reclaimable() / PAGE_SIZE
}

/// How many pages filesystems hold for the disk that are neither those of
/// files nor in the heap's counts.
pub fn held_pages() -> usize {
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
/// any. Waits for disks, but for no server.
pub fn write_back_of(account: Option<&Account>) {
    ext4::write_back_of(account);
    cairn::write_back_of(account);
    fuse::write_back_of(account);
}

/// Writes back and commits every mounted filesystem, as `sync` asks. Servers
/// get what changed without a wait for any of them.
pub fn sync_all() {
    fuse::write_back();
    ext4::sync_all();
    cairn::sync_all();
    vfat::sync_all();
}
