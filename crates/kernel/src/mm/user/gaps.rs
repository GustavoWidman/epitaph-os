//! Where user addresses are free.

use super::{AddressSpace, MMAP_BASE, MMAP_MIN};

/// What the last searches found out, so that the next one need not pass
/// every mapping from the top again. A search goes wrong about nothing when
/// this is out of date: it only takes longer, or finds a lower place.
#[derive(Clone, Copy)]
pub(super) struct Gaps {
    /// Between here and `MMAP_BASE` no free range is longer than `longest`.
    from: u64,
    longest: u64,
    /// An address in that part which a mapping gave back.
    freed: u64,
}

impl Gaps {
    pub const fn new() -> Gaps {
        Gaps {
            from: MMAP_BASE,
            longest: 0,
            freed: MMAP_BASE,
        }
    }
}

impl AddressSpace {
    /// The start of `len` free bytes at the top of the highest range that
    /// has them, or of the range that was last given back.
    pub(super) fn find_gap(&mut self, len: u64) -> Option<u64> {
        if len <= self.gaps.longest {
            let (start, end) = self.gap_around(self.gaps.freed);
            if end - start >= len {
                return Some(end - len);
            }
            self.gaps = Gaps::new();
        }
        self.search(len).or_else(|| {
            self.gaps = Gaps::new();
            self.search(len)
        })
    }

    fn search(&mut self, len: u64) -> Option<u64> {
        let Gaps {
            from: mut top,
            mut longest,
            freed,
        } = self.gaps;
        for vma in self.vmas.range(..top).rev().map(|(_, vma)| vma) {
            let free = top.saturating_sub(vma.end.as_u64());
            if free >= len {
                break;
            }
            longest = longest.max(free);
            top = vma.start.as_u64();
        }
        let start = top.checked_sub(len).filter(|&start| start >= MMAP_MIN)?;
        self.gaps = Gaps {
            from: top,
            longest,
            freed,
        };
        Some(start)
    }

    /// Takes note that a mapping gave back addresses from `start` to `end`.
    pub(super) fn note_free(&mut self, start: u64, end: u64) {
        // What is free below there, the next search comes upon.
        if end < self.gaps.from || start >= MMAP_BASE {
            return;
        }
        let (low, high) = self.gap_around(start);
        if low < self.gaps.from {
            self.gaps.from = self.gaps.from.max(high);
        } else {
            self.gaps.longest = self.gaps.longest.max(high - low);
            self.gaps.freed = start;
        }
    }

    /// The free range that `addr` is in, or an empty one.
    fn gap_around(&self, addr: u64) -> (u64, u64) {
        let below = self.vmas.range(..=addr).next_back();
        let low = below.map_or(MMAP_MIN, |(_, vma)| vma.end.as_u64());
        let above = self.vmas.range(addr..).next();
        let high = above.map_or(MMAP_BASE, |(&start, _)| start.min(MMAP_BASE));
        match low <= addr && addr < high {
            true => (low, high),
            false => (addr, addr),
        }
    }
}
