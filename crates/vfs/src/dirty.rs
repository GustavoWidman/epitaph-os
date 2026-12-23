//! How many pages of files may wait for their disks, and how long.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::time::Duration;

use abi::Errno;

use crate::PAGE_SIZE;

/// The most bytes a limit may have, as Linux counts its pages in 32 bits.
const MOST_BYTES: u64 = u32::MAX as u64 * PAGE_SIZE as u64;

/// A limit: a share of the pages that could be dirty, or a number of bytes.
/// Whoever sets one replaces the other, so both are in one word, which has
/// the bytes, or a percentage and [`IS_SHARE`](Self::IS_SHARE).
struct Limit(AtomicU64);

impl Limit {
    const IS_SHARE: u64 = 1 << 63;

    const fn percent(percent: u64) -> Self {
        Self(AtomicU64::new(percent | Self::IS_SHARE))
    }

    /// The percentage and the bytes, one of which is 0.
    fn get(&self) -> (u64, u64) {
        match self.0.load(Ordering::Relaxed) {
            share if share & Self::IS_SHARE != 0 => (share & !Self::IS_SHARE, 0),
            bytes => (0, bytes),
        }
    }

    fn set_ratio(&self, percent: u64) -> Result<(), Errno> {
        if percent > 100 {
            return Err(Errno::EINVAL);
        }
        self.0.store(percent | Self::IS_SHARE, Ordering::Relaxed);
        Ok(())
    }

    fn set_bytes(&self, bytes: u64, least: u64) -> Result<(), Errno> {
        if bytes < least {
            return Err(Errno::EINVAL);
        }
        if bytes > MOST_BYTES {
            return Err(Errno::ERANGE);
        }
        self.0.store(bytes, Ordering::Relaxed);
        Ok(())
    }

    fn pages(&self, dirtyable: usize) -> usize {
        match self.get() {
            (percent, 0) => dirtyable.saturating_mul(percent as usize) / 100,
            (_, bytes) => bytes.div_ceil(PAGE_SIZE as u64) as usize,
        }
    }
}

/// How many pages may be dirty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thresholds {
    /// Past so many, the kernel writes them back without anybody's `fsync`.
    pub background: usize,
    /// Past so many, whoever makes more of them waits.
    pub most: usize,
}

/// The settings `dirty_ratio` and `dirty_bytes`, and the two that begin with
/// `dirty_background`.
pub struct Limits {
    most: Limit,
    background: Limit,
}

impl Limits {
    /// A fifth and a tenth, as on Linux.
    pub const fn new() -> Self {
        Self {
            most: Limit::percent(20),
            background: Limit::percent(10),
        }
    }

    pub fn ratio(&self) -> u64 {
        self.most.get().0
    }

    /// Takes the place of a number of bytes, except for a 0, which is what
    /// the ratio reads as then.
    pub fn set_ratio(&self, percent: u64) -> Result<(), Errno> {
        match (percent, self.most.get()) {
            (0, (0, 1..)) => Ok(()),
            _ => self.most.set_ratio(percent),
        }
    }

    pub fn bytes(&self) -> u64 {
        self.most.get().1
    }

    /// Two pages at least, as on Linux.
    pub fn set_bytes(&self, bytes: u64) -> Result<(), Errno> {
        self.most.set_bytes(bytes, 2 * PAGE_SIZE as u64)
    }

    pub fn background_ratio(&self) -> u64 {
        self.background.get().0
    }

    pub fn set_background_ratio(&self, percent: u64) -> Result<(), Errno> {
        self.background.set_ratio(percent)
    }

    pub fn background_bytes(&self) -> u64 {
        self.background.get().1
    }

    pub fn set_background_bytes(&self, bytes: u64) -> Result<(), Errno> {
        self.background.set_bytes(bytes, 1)
    }

    /// What the limits are when `dirtyable` pages are dirty or free. Dirty
    /// pages cannot go when memory runs out, so whatever the settings say,
    /// `reserve` pages stay free, or half of what there is if that is less.
    /// Writeback starts at half of what makes writers wait if its own limit
    /// is not below that.
    pub fn thresholds(&self, dirtyable: usize, reserve: usize) -> Thresholds {
        let room = dirtyable - reserve.min(dirtyable / 2);
        let most = self.most.pages(dirtyable).min(room);
        let background = match self.background.pages(dirtyable) {
            pages if pages < most => pages,
            _ => most / 2,
        };
        Thresholds { background, most }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

/// The settings of how long pages of files wait for their disks.
pub struct Periods {
    /// `dirty_writeback_centisecs`: how often Linux looks for old pages, or 0
    /// for never.
    pub writeback: AtomicU32,
    /// `dirty_expire_centisecs`: how old they are then.
    pub expire: AtomicU32,
    /// `dirtytime_expire_seconds`: how long a time of a file waits that
    /// nothing else changed with. Here it waits no longer than data does.
    pub times: AtomicU32,
}

impl Periods {
    /// As on Linux.
    pub const fn new() -> Self {
        Self {
            writeback: AtomicU32::new(500),
            expire: AtomicU32::new(3000),
            times: AtomicU32::new(12 * 60 * 60),
        }
    }

    /// The longest that a page waits on Linux, or `None` if it may wait for
    /// ever.
    pub fn longest(&self) -> Option<Duration> {
        let writeback = self.writeback.load(Ordering::Relaxed);
        let expire = self.expire.load(Ordering::Relaxed);
        let centis = u64::from(writeback) + u64::from(expire);
        (writeback != 0).then(|| Duration::from_millis(centis * 10))
    }
}

impl Default for Periods {
    fn default() -> Self {
        Self::new()
    }
}

/// When a filesystem writes its data back and when it commits: both every so
/// often, and data sooner if [`Periods::longest`] is less, or not by itself if
/// that is `None`. Times are since boot.
pub struct Due {
    every: Duration,
    written: Duration,
    committed: Duration,
}

impl Due {
    pub fn new(every: Duration, now: Duration) -> Self {
        Self {
            every,
            written: now,
            committed: now,
        }
    }

    /// When something is due next.
    pub fn next(&self, longest: Option<Duration>) -> Duration {
        let commit = self.committed + self.every;
        longest.map_or(commit, |longest| commit.min(self.written + longest))
    }

    /// Whether it is time to write data back, and to commit, which the caller
    /// does then.
    pub fn take(&mut self, now: Duration, longest: Option<Duration>) -> (bool, bool) {
        let commits = now >= self.committed + self.every;
        let writes = longest.is_some_and(|longest| commits || now >= self.written + longest);
        if commits {
            self.committed = now;
        }
        if writes {
            self.written = now;
        }
        (writes, commits)
    }

    /// Both were just done.
    pub fn done(&mut self, now: Duration) {
        (self.written, self.committed) = (now, now);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    const PAGE: u64 = PAGE_SIZE as u64;

    fn thresholds(background: usize, most: usize) -> Thresholds {
        Thresholds { background, most }
    }

    const SECOND: Duration = Duration::from_secs(1);

    fn periods(writeback: u32, expire: u32) -> Option<Duration> {
        let periods = Periods::new();
        periods.writeback.store(writeback, Ordering::Relaxed);
        periods.expire.store(expire, Ordering::Relaxed);
        periods.longest()
    }

    #[test]
    fn data_goes_with_the_commits_unless_it_is_wanted_sooner() {
        let longest = Periods::new().longest();
        assert_eq!(longest, Some(35 * SECOND));
        for longest in [longest, periods(500, 0), periods(u32::MAX, u32::MAX)] {
            let mut due = Due::new(5 * SECOND, SECOND);
            assert_eq!(due.next(longest), 6 * SECOND);
            assert_eq!(due.take(5 * SECOND, longest), (false, false));
            assert_eq!(due.take(7 * SECOND, longest), (true, true));
            assert_eq!(due.next(longest), 12 * SECOND);
        }
    }

    #[test]
    fn data_may_go_sooner_than_the_commits() {
        let longest = periods(50, 150);
        let mut due = Due::new(5 * SECOND, Duration::ZERO);
        let mut seen = Vec::new();
        while seen.len() < 4 {
            let next = due.next(longest);
            seen.push((next.as_secs(), due.take(next, longest)));
        }
        let (pass, both) = ((true, false), (true, true));
        assert_eq!(seen, [(2, pass), (4, pass), (5, both), (7, pass)]);
    }

    #[test]
    fn data_waits_for_ever_without_a_period() {
        let longest = periods(0, 1);
        assert_eq!(longest, None);
        let mut due = Due::new(5 * SECOND, Duration::ZERO);
        assert_eq!(due.next(longest), 5 * SECOND);
        assert_eq!(due.take(5 * SECOND, longest), (false, true));
        // It is overdue once there is one again.
        let longest = periods(1, 1);
        assert_eq!(due.take(5 * SECOND, longest), (true, false));
        due.done(8 * SECOND);
        assert_eq!(due.take(8 * SECOND, longest), (false, false));
    }

    #[test]
    fn a_tenth_and_a_fifth_unless_told_otherwise() {
        let limits = Limits::new();
        assert_eq!(limits.thresholds(1000, 100), thresholds(100, 200));
        assert_eq!((limits.ratio(), limits.bytes()), (20, 0));
        let background = (limits.background_ratio(), limits.background_bytes());
        assert_eq!(background, (10, 0));
        // The reserve is more than there is.
        assert_eq!(limits.thresholds(1000, 5000), thresholds(100, 200));
        assert_eq!(limits.thresholds(0, 100), thresholds(0, 0));
    }

    #[test]
    fn what_is_set_last_counts() {
        let limits = Limits::new();
        limits.set_bytes(300 * PAGE + 1).unwrap();
        limits.set_background_bytes(1).unwrap();
        assert_eq!(limits.thresholds(1000, 100), thresholds(1, 301));
        assert_eq!((limits.ratio(), limits.bytes()), (0, 300 * PAGE + 1));
        limits.set_ratio(40).unwrap();
        limits.set_background_ratio(5).unwrap();
        assert_eq!(limits.thresholds(1000, 100), thresholds(50, 400));
        assert_eq!((limits.bytes(), limits.background_bytes()), (0, 0));
    }

    #[test]
    fn a_ratio_of_zero_that_was_read_leaves_the_bytes() {
        let limits = Limits::new();
        limits.set_bytes(8 * PAGE).unwrap();
        limits.set_ratio(0).unwrap();
        assert_eq!(limits.bytes(), 8 * PAGE);
        limits.set_background_bytes(4 * PAGE).unwrap();
        limits.set_background_ratio(0).unwrap();
        assert_eq!(limits.background_bytes(), 0);
        limits.set_ratio(1).unwrap();
        limits.set_ratio(0).unwrap();
        assert_eq!(limits.thresholds(1000, 100), thresholds(0, 0));
    }

    #[test]
    fn some_memory_stays_free() {
        let limits = Limits::new();
        limits.set_ratio(100).unwrap();
        limits.set_background_ratio(100).unwrap();
        assert_eq!(limits.thresholds(1000, 100), thresholds(450, 900));
        assert_eq!(limits.thresholds(100, 100), thresholds(25, 50));
        limits.set_bytes(5000 * PAGE).unwrap();
        limits.set_background_bytes(700 * PAGE).unwrap();
        assert_eq!(limits.thresholds(1000, 100), thresholds(700, 900));
    }

    #[test]
    fn writeback_starts_before_writers_wait() {
        let limits = Limits::new();
        limits.set_background_ratio(20).unwrap();
        assert_eq!(limits.thresholds(1000, 100), thresholds(100, 200));
        limits.set_background_ratio(60).unwrap();
        assert_eq!(limits.thresholds(1000, 100), thresholds(100, 200));
    }

    #[test]
    fn refuses_what_linux_refuses() {
        let limits = Limits::new();
        assert_eq!(limits.set_ratio(101), Err(Errno::EINVAL));
        assert_eq!(limits.set_background_ratio(101), Err(Errno::EINVAL));
        assert_eq!(limits.set_bytes(2 * PAGE - 1), Err(Errno::EINVAL));
        assert_eq!(limits.set_background_bytes(0), Err(Errno::EINVAL));
        let most = u64::from(u32::MAX) * PAGE;
        assert_eq!(limits.set_bytes(most + 1), Err(Errno::ERANGE));
        assert_eq!(limits.set_background_bytes(u64::MAX), Err(Errno::ERANGE));
        assert_eq!((limits.ratio(), limits.background_ratio()), (20, 10));
        limits.set_bytes(most).unwrap();
        assert_eq!(limits.bytes(), most);
    }
}
