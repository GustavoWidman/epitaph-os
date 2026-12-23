//! How much of a file to read from its disk before anybody asks for it.
//! Each plan is told `most`, the pages that the disk's `read_ahead_kb`
//! allows a read-ahead to take: none at 0.

use core::{
    ops::Range,
    sync::atomic::{AtomicU64, Ordering},
};

/// The first window of a sequential reader, and the pages around a fault
/// that it waits for.
const FIRST: u64 = 32;
/// The pages around a fault that are read at once. For a disk that needs
/// tens of microseconds to answer and reads gigabytes a second, these cost
/// little more than one page would.
const AROUND: u64 = 256;
/// The largest window of a reader in order: several requests that the disk
/// works on at once. What a disk allows until somebody says otherwise.
pub const MOST: u64 = 1024;
/// After so many faults in a row that each were far from the one before,
/// what is around the next is not worth reading.
const STRAYS: u32 = 100;
/// How many programs that go through a file's mappings in order are followed
/// at once.
const READERS: usize = 8;
/// The mark of a reader that is not followed.
const NOWHERE: u64 = u64::MAX;

/// Where a sequential reader of a file is.
#[derive(Default)]
pub struct Reads {
    /// The page after the last one read.
    next: u64,
    /// The pages the next read-ahead takes; 0 before a sequential run.
    window: u64,
    /// The end of what read-ahead has started.
    frontier: u64,
}

impl Reads {
    /// For a read of pages `first..=last`: the range to read and wait for,
    /// and the range to start reading without waiting.
    pub fn plan(&mut self, first: u64, last: u64, most: u64) -> (Range<u64>, Option<Range<u64>>) {
        let most = most.min(MOST);
        if last + 1 == self.next {
            // Another piece of the page the last read ended in.
            return (first..last + 1, None);
        }
        let sequential = first == self.next || first + 1 == self.next;
        self.next = last + 1;
        if !sequential || most == 0 {
            self.window = 0;
            self.frontier = 0;
            return (first..last + 1, None);
        }
        if self.window == 0 {
            self.window = FIRST.min(most).max(last + 1 - first);
            self.frontier = first + self.window;
            return (first..self.frontier, None);
        }
        // Keep a window in flight beyond the pages this read needs.
        self.window = self.window.min(most);
        if self.frontier < last + 1 + self.window {
            let start = self.frontier.max(last + 1);
            self.frontier = start + self.window;
            let ahead = start..self.frontier;
            self.window = (self.window * 2).min(most);
            return (first..last + 1, Some(ahead));
        }
        (first..last + 1, None)
    }
}

/// [`Reads`] for a file whose readers take no lock to say what they read.
///
/// Each number alone is one that some reader wrote, in full. Any two may be
/// of different readers, as those that read at once store theirs one after
/// another. A plan holds with any mix of them. It has all the pages of its
/// read, and what goes beyond starts within a window of the read's end and
/// takes a window at most. The mix only decides whether a read counts as in
/// order, and whether pages are read ahead that somebody has asked for
/// already, which are then found in memory.
#[derive(Default)]
pub struct SharedReads {
    /// The page after the last one of some read.
    next: AtomicU64,
    /// At most [`MOST`], or the pages of a longer read that began a run. A
    /// plan cuts it to what the disk allows at that time.
    window: AtomicU64,
    /// Where some read-ahead ended, perhaps far from `next`. It counts only
    /// if it is less than a window beyond the read.
    frontier: AtomicU64,
}

impl SharedReads {
    /// [`Reads::plan`].
    #[inline]
    pub fn plan(&self, first: u64, last: u64, most: u64) -> (Range<u64>, Option<Range<u64>>) {
        let get = |of: &AtomicU64| of.load(Ordering::Relaxed);
        let [next, window, frontier] = [&self.next, &self.window, &self.frontier].map(get);
        let mut reads = Reads {
            next,
            window,
            frontier,
        };
        let plan = reads.plan(first, last, most);
        // Most reads change little, and a line that nobody writes stays with
        // every CPU.
        let set = |of: &AtomicU64, before: u64, now: u64| {
            if now != before {
                of.store(now, Ordering::Relaxed);
            }
        };
        set(&self.next, next, reads.next);
        set(&self.window, window, reads.window);
        set(&self.frontier, frontier, reads.frontier);
        plan
    }
}

/// What is known of how the pages near one that a mapping faults on will be
/// used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Nearby {
    #[default]
    Unknown,
    /// The program goes through them in order: `MADV_SEQUENTIAL`.
    Following,
    /// It goes anywhere next: `MADV_RANDOM`.
    Unlikely,
}

/// The pages of a file from which on what follows is to be read: one for each
/// reader that goes through its mappings in order. Once a fault maps such a
/// page, [`Faults::read_on`] says what to read.
pub struct Marks([AtomicU64; READERS]);

impl Default for Marks {
    fn default() -> Self {
        Self([const { AtomicU64::new(NOWHERE) }; READERS])
    }
}

impl Marks {
    /// Whether a mark is in `pages`.
    pub fn any_in(&self, pages: &Range<u64>) -> bool {
        self.find(pages).is_some()
    }

    fn find(&self, pages: &Range<u64>) -> Option<usize> {
        let at = |mark: &AtomicU64| pages.contains(&mark.load(Ordering::Relaxed));
        self.0.iter().position(at)
    }

    fn set(&self, reader: usize, mark: u64) {
        self.0[reader].store(mark, Ordering::Relaxed);
    }
}

/// What was read for a reader that may go through the file in order.
#[derive(Clone, Copy, Default)]
struct Reader {
    /// The page after the last one.
    end: u64,
    /// The pages the last read took; 0 before there was one.
    window: u64,
}

/// Where the faults on a file's mappings have been.
#[derive(Default)]
pub struct Faults {
    /// The page of the last fault that read, once there was one.
    last: Option<u64>,
    /// How many of the last faults in a row were far from the one before.
    strays: u32,
    readers: [Reader; READERS],
    /// The reader to forget next.
    oldest: usize,
}

impl Faults {
    /// For a fault that has to read page `index`: the range to read before
    /// the page is there, and the range around it to read as well. A
    /// program's code and what comes with it, `runs`, is soon needed all
    /// over, in no order.
    pub fn plan(
        &mut self,
        marks: &Marks,
        index: u64,
        nearby: Nearby,
        runs: bool,
        most: u64,
    ) -> (Range<u64>, Range<u64>) {
        let alone = (index..index + 1, index..index + 1);
        if most == 0 {
            return alone;
        }
        let around = |pages: u64| {
            let pages = 1 << pages.min(most).ilog2();
            let start = index & !(pages - 1);
            start..start + pages
        };
        let following = |pages: u64| index..index + pages.min(most);
        let (first, all) = match nearby {
            Nearby::Unlikely => return alone,
            Nearby::Following => (following(FIRST), following(AROUND)),
            Nearby::Unknown if runs => return (around(FIRST), around(AROUND)),
            Nearby::Unknown if self.strays(index) > STRAYS => return alone,
            Nearby::Unknown => (around(FIRST), around(AROUND)),
        };
        let reader = self.reader_at(&all);
        self.readers[reader] = Reader {
            end: all.end,
            window: all.end - all.start,
        };
        // A fault maps pages on both sides of its own, so in a window this
        // small it would get to any mark at once.
        let mark = match first == all {
            true => NOWHERE,
            false => first.end.max(all.start.midpoint(all.end)),
        };
        marks.set(reader, mark);
        (first, all)
    }

    /// Counts the fault on page `index`, and returns how many in a row were
    /// far from the one before.
    fn strays(&mut self, index: u64) -> u32 {
        let last = self.last.replace(index);
        self.strays = match last {
            Some(last) if last.abs_diff(index) > AROUND => self.strays.saturating_add(1),
            _ => 0,
        };
        self.strays
    }

    /// The reader that gets `pages`: the one that had what is before them or
    /// some of them, or a new one.
    fn reader_at(&mut self, pages: &Range<u64>) -> usize {
        let is_there =
            |reader: &Reader| reader.window != 0 && (pages.start..=pages.end).contains(&reader.end);
        self.readers.iter().position(is_there).unwrap_or_else(|| {
            let oldest = self.oldest;
            self.oldest = (oldest + 1) % READERS;
            oldest
        })
    }

    /// What to read for the reader whose mark is in `mapped`, pages that a
    /// fault just mapped. A reader that gets to pages the file `holds`
    /// already is not followed any more.
    pub fn read_on(
        &mut self,
        marks: &Marks,
        mapped: &Range<u64>,
        holds: impl Fn(u64) -> bool,
        most: u64,
    ) -> Option<Range<u64>> {
        let at = marks.find(mapped)?;
        let reader = &mut self.readers[at];
        let start = reader.end;
        if most == 0 || holds(start) {
            marks.set(at, NOWHERE);
            return None;
        }
        reader.window = (reader.window * 2).min(most.min(MOST));
        reader.end += reader.window;
        marks.set(at, start);
        self.strays = 0;
        Some(start..reader.end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_of_different_readers_make_no_plan_too_large() {
        let pages = [0, 1, 99, 100, 101, 131, 132, 133, 1124, 1125, 1 << 40];
        let windows = [0, 1, 32, 64, MOST, 5000];
        for (next, frontier) in pages.iter().flat_map(|&a| pages.map(|b| (a, b))) {
            for (window, most) in windows
                .iter()
                .flat_map(|&a| [0, 1, 32, MOST].map(|b| (a, b)))
            {
                for last in [100, 101, 140] {
                    let reads = SharedReads {
                        next: AtomicU64::new(next),
                        window: AtomicU64::new(window),
                        frontier: AtomicU64::new(frontier),
                    };
                    let (wanted, ahead) = reads.plan(100, last, most);
                    let asked = last + 1 - 100;
                    assert_eq!(wanted.start, 100);
                    assert!(wanted.end > last && wanted.end - 100 <= asked.max(most.min(FIRST)));
                    if let Some(ahead) = ahead {
                        assert!(ahead.end - ahead.start <= most);
                        assert!((last + 1..=last + most).contains(&ahead.start));
                    }
                    assert!(reads.window.into_inner() <= MOST.max(asked).max(window));
                }
            }
        }
    }
}
