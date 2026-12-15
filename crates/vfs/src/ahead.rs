//! How much of a file to read from its disk before anybody asks for it.

use core::ops::Range;

/// The first window of a sequential reader.
const FIRST: u64 = 32;
/// The largest window of a sequential reader: several requests that the disk
/// works on at once.
const MOST: u64 = 1024;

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
        if last + 1 == self.next {
            // Another piece of the page the last read ended in.
            return (first..last + 1, None);
        }
        let sequential = first == self.next || first + 1 == self.next;
        self.next = last + 1;
        if !sequential {
            self.window = 0;
            self.frontier = 0;
            return (first..last + 1, None);
        }
        if self.window == 0 {
            self.window = FIRST.max(last + 1 - first);
            self.frontier = first + self.window;
            return (first..self.frontier, None);
        }
        // Keep a window in flight beyond the pages this read needs.
        if self.frontier < last + 1 + self.window {
            let start = self.frontier.max(last + 1);
            self.frontier = start + self.window;
            let ahead = start..self.frontier;
            self.window = (self.window * 2).min(MOST);
            return (first..last + 1, Some(ahead));
        }
        (first..last + 1, None)
    }
}
