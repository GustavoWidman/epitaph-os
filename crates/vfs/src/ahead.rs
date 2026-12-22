//! How much of a file to read from its disk before anybody asks for it.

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
/// works on at once.
const MOST: u64 = 1024;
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
    pub fn plan(&mut self, first: u64, last: u64) -> (Range<u64>, Option<Range<u64>>) {
        self.plan_within(first, last, MOST)
    }

    /// [`Reads::plan`] for who wants no window of more than `most` pages, and
    /// none at all for 0.
    pub fn plan_within(
        &mut self,
        first: u64,
        last: u64,
        most: u64,
    ) -> (Range<u64>, Option<Range<u64>>) {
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
            self.frontier = first + FIRST.min(most).max(last + 1 - first);
            self.window = (self.frontier - first).min(most);
            return (first..self.frontier, None);
        }
        // Keep a window in flight beyond the pages this read needs.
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
    ) -> (Range<u64>, Range<u64>) {
        let alone = (index..index + 1, index..index + 1);
        let around = |pages: u64| {
            let start = index & !(pages - 1);
            start..start + pages
        };
        let (first, all) = match nearby {
            Nearby::Unlikely => return alone,
            Nearby::Following => (index..index + FIRST, index..index + AROUND),
            Nearby::Unknown if runs => return (around(FIRST), around(AROUND)),
            Nearby::Unknown if self.strays(index) > STRAYS => return alone,
            Nearby::Unknown => (around(FIRST), around(AROUND)),
        };
        let reader = self.reader_at(&all);
        self.readers[reader] = Reader {
            end: all.end,
            window: AROUND,
        };
        marks.set(reader, first.end.max(all.start + AROUND / 2));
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
    ) -> Option<Range<u64>> {
        let at = marks.find(mapped)?;
        let reader = &mut self.readers[at];
        let start = reader.end;
        if holds(start) {
            marks.set(at, NOWHERE);
            return None;
        }
        reader.window = (reader.window * 2).min(MOST);
        reader.end += reader.window;
        marks.set(at, start);
        self.strays = 0;
        Some(start..reader.end)
    }
}
