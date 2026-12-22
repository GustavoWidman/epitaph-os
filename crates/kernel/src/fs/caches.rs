//! What the filesystems on disks keep in memory, all of them together: the
//! pages of files that the disk does not have yet, and what can go when
//! memory runs low.

use core::sync::atomic::{AtomicUsize, Ordering};

use vfs::PAGE_SIZE;

use super::ext4;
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

/// Frees memory when it runs low, so a cache page can be had: drops
/// clean pages no one maps until a sixteenth of memory is free.
pub(super) fn make_room() {
    let stats = mm::stats();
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
    ext4::reclaim(want)
}

/// Drops up to about `want` clean file pages that are charged to `account`
/// or below it, or any, and that no one maps, and returns how many. Waits for
/// spin locks only.
pub fn reclaim_of(account: Option<&Account>, want: usize) -> usize {
    ext4::reclaim_of(account, want)
}

/// Forgets about `want` pages' worth of inodes that nothing holds, and
/// returns how many pages that may free.
pub fn forget_unused(want: usize) -> usize {
    ext4::forget_unused(want)
}

/// Unmaps up to about `want` clean file pages that are charged to `account`
/// or below it, or any, from every address space, and returns how many. Waits
/// for spin locks only.
pub fn unmap_of(account: Option<&Account>, want: usize) -> usize {
    ext4::unmap_of(account, want)
}

/// Writes every file back that has pages charged to `account` or below it, or
/// any.
pub fn write_back_of(account: Option<&Account>) {
    ext4::write_back_of(account);
}

/// Writes back and commits every mounted filesystem, as `sync` asks.
pub fn sync_all() {
    ext4::sync_all();
}
