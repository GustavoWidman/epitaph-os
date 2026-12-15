//! Which registered slots are in use, and which of them goes to a request
//! that asks for any.

use alloc::{vec, vec::Vec};
use core::ops::Range;

/// A bit for each slot, and where to look for a free one.
#[derive(Debug, Default)]
pub struct Slots {
    used: Vec<u64>,
    len: u32,
    /// The slots that are given out to whoever asks for any.
    range: Range<u32>,
    /// Where to look for the next of them: past the last that was filled, or
    /// at the last that was emptied.
    next: u32,
}

impl Slots {
    /// `len` free slots, any of which may be given out.
    pub fn new(len: u32) -> Slots {
        Slots {
            used: vec![0; len.div_ceil(64) as usize],
            len,
            range: 0..len,
            next: 0,
        }
    }

    /// Slot `at` is in use from here on.
    pub fn fill(&mut self, at: u32) {
        self.used[at as usize / 64] |= 1 << (at % 64);
        self.next = at + 1;
    }

    pub fn empty(&mut self, at: u32) {
        self.used[at as usize / 64] &= !(1 << (at % 64));
        self.next = at;
    }

    /// Gives out only the slots in `range` from here on, if there are such.
    pub fn set_range(&mut self, range: Range<u32>) -> bool {
        let is_known = range.start <= range.end && range.end <= self.len;
        if is_known {
            self.next = range.start;
            self.range = range;
        }
        is_known
    }

    /// A free slot out of those that may be given out.
    pub fn find(&self) -> Option<u32> {
        let Range { start, end } = self.range;
        let from = self.next.clamp(start, end);
        self.free_in(from..end)
            .or_else(|| self.free_in(start..from))
    }

    fn free_in(&self, range: Range<u32>) -> Option<u32> {
        let mut at = range.start;
        while at < range.end {
            let free = !self.used[at as usize / 64] >> (at % 64);
            if free != 0 {
                let found = at + free.trailing_zeros();
                return (found < range.end).then_some(found);
            }
            at = (at / 64 + 1) * 64;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_go_round() {
        let mut slots = Slots::new(130);
        for at in 0..130 {
            assert_eq!(slots.find(), Some(at));
            slots.fill(at);
        }
        assert_eq!(slots.find(), None);
        slots.empty(129);
        slots.empty(3);
        assert_eq!(slots.find(), Some(3));
        slots.fill(3);
        assert_eq!(slots.find(), Some(129));
        slots.fill(129);
        assert_eq!(slots.find(), None);
    }

    #[test]
    fn only_slots_of_the_range_are_given_out() {
        let mut slots = Slots::new(200);
        assert!(slots.set_range(70..140));
        for at in 70..140 {
            assert_eq!(slots.find(), Some(at));
            slots.fill(at);
        }
        assert_eq!(slots.find(), None);
        slots.empty(5);
        assert_eq!(slots.find(), None);
        slots.empty(100);
        slots.fill(190);
        assert_eq!(slots.find(), Some(100));
        assert!(!slots.set_range(100..201));
        assert!(!slots.set_range(Range { start: 9, end: 8 }));
        assert!(slots.set_range(5..5));
        assert_eq!(slots.find(), None);
    }

    #[test]
    fn no_slots() {
        assert_eq!(Slots::new(0).find(), None);
        assert_eq!(Slots::default().find(), None);
    }
}
