//! Where user addresses are free.

use core::ops::Range;

use abi::native::translation::START;

use super::{AddressSpace, MMAP_MIN};

/// Where `MAP_32BIT` finds room, the second GiB.
pub(super) const LOW: Range<u64> = 1 << 30..2 << 30;

/// What the last searches found out, so that the next one need not pass
/// every mapping from the top again. A search goes wrong about nothing when
/// this is out of date: it only takes longer, or finds a lower place.
#[derive(Clone, Copy)]
pub(super) struct Gaps {
    /// The top of where mappings go.
    top: u64,
    /// Between here and `top` no free range is longer than `longest`.
    from: u64,
    longest: u64,
    /// An address in that part which a mapping gave back.
    freed: u64,
}

impl Gaps {
    pub const fn new(top: u64) -> Gaps {
        Gaps {
            top,
            from: top,
            longest: 0,
            freed: top,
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
            self.gaps = Gaps::new(self.gaps.top);
        }
        self.search(len).or_else(|| {
            self.gaps = Gaps::new(self.gaps.top);
            self.search(len)
        })
    }

    fn search(&mut self, len: u64) -> Option<u64> {
        let Gaps {
            from: mut top,
            mut longest,
            ..
        } = self.gaps;
        for vma in self.vmas.range(..top).rev().map(|(_, vma)| vma) {
            let free = top.saturating_sub(vma.end.as_u64());
            if free >= len {
                break;
            }
            longest = longest.max(free);
            top = vma.needs_from();
        }
        let start = top.checked_sub(len).filter(|&start| start >= MMAP_MIN)?;
        self.gaps = Gaps {
            from: top,
            longest,
            ..self.gaps
        };
        Some(start)
    }

    /// The start of `len` free bytes at the top of the highest range in the
    /// second GiB that has them.
    pub(super) fn find_low_gap(&self, len: u64) -> Option<u64> {
        let mut top = LOW.end;
        for vma in self.vmas.range(..top).rev().map(|(_, vma)| vma) {
            if top.saturating_sub(vma.end.as_u64()) >= len {
                break;
            }
            top = vma.needs_from();
        }
        top.checked_sub(len).filter(|start| LOW.contains(start))
    }

    /// The start of `len` free bytes at the top of the highest range in the
    /// translator's part that has them, if there is such a part.
    pub(super) fn find_gap_above(&self, len: u64) -> Option<u64> {
        let mut top = self.layout.translator.mmap_top;
        for vma in self.vmas.range(START..top).rev().map(|(_, vma)| vma) {
            if top.saturating_sub(vma.end.as_u64()) >= len {
                break;
            }
            top = vma.needs_from();
        }
        top.checked_sub(len)
            .filter(|&start| self.layout.is_of_translator(start))
    }

    /// Takes note that a mapping gave back addresses from `start` to `end`.
    pub(super) fn note_free(&mut self, start: u64, end: u64) {
        // What is free below there, the next search comes upon.
        if end < self.gaps.from || start >= self.gaps.top {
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

    /// Takes note that what is free from `start` up to where the last search
    /// ended has to stay so.
    pub(super) fn note_needed(&mut self, start: u64) {
        self.gaps.from = self.gaps.from.min(start);
    }

    /// The free range that `addr` is in, or an empty one.
    fn gap_around(&self, addr: u64) -> (u64, u64) {
        let below = self.vmas.range(..=addr).next_back();
        let low = below.map_or(MMAP_MIN, |(_, vma)| vma.end.as_u64());
        let above = self.vmas.range(addr..).next();
        let top = self.gaps.top;
        let high = above.map_or(top, |(_, vma)| vma.needs_from().min(top));
        match low <= addr && addr < high {
            true => (low, high),
            false => (addr, addr),
        }
    }
}
