//! How much a tmpfs holds of something, and how much of it it may hold.

use core::sync::atomic::{AtomicU64, Ordering};

/// A count of pages, or of the bytes that inodes count for, with a limit. A
/// limit of 0 is none, and without one nothing is counted.
pub struct Room {
    limit: AtomicU64,
    used: AtomicU64,
}

impl Room {
    pub fn new(limit: u64) -> Room {
        Room {
            limit: AtomicU64::new(limit),
            used: AtomicU64::new(0),
        }
    }

    pub fn limit(&self) -> u64 {
        self.limit.load(Ordering::Relaxed)
    }

    /// How much there still is.
    pub fn left(&self) -> u64 {
        match self.limit() {
            0 => u64::MAX,
            limit => limit.saturating_sub(self.used.load(Ordering::Relaxed)),
        }
    }

    /// Takes `count`, or what is left if that is less, and returns how much
    /// it was.
    pub fn take(&self, count: u64) -> u64 {
        let limit = self.limit();
        if limit == 0 || count == 0 {
            return count;
        }
        let mut taken = 0;
        let _ = self
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                taken = count.min(limit.saturating_sub(used));
                Some(used + taken)
            });
        taken
    }

    /// Takes `count`, or nothing if that is more than is left, and returns
    /// whether it did.
    pub fn take_all(&self, count: u64) -> bool {
        let limit = self.limit();
        if limit == 0 {
            return true;
        }
        let more = |used: u64| used.checked_add(count).filter(|&used| used <= limit);
        let taken = self
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, more);
        taken.is_ok()
    }

    /// Counts what is there already, whether or not the limit covers it.
    pub fn add(&self, count: u64) {
        if self.limit() != 0 {
            self.used.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Gives back `count` of what was taken.
    pub fn give(&self, count: u64) {
        if self.limit() != 0 && count != 0 {
            self.used.fetch_sub(count, Ordering::Relaxed);
        }
    }

    /// Whether the limit may become `limit`: one that covers what is taken.
    /// Once there is none there is never one again, as nothing was counted.
    pub fn allows(&self, limit: u64) -> bool {
        limit == 0 || self.limit() != 0 && self.used.load(Ordering::Relaxed) <= limit
    }

    pub fn set_limit(&self, limit: u64) {
        self.limit.store(limit, Ordering::Relaxed);
    }
}
