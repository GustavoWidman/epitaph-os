//! Which frames the last kernel leaves free: a bit for each frame from the
//! first on, in words of 64 with the lowest bit first, and set for a frame
//! that is not free. The words go on to the end of the RAM.

use core::ops::Range;

const BITS: usize = u64::BITS as usize;

/// The runs of free frames in a bitmap of these words, in order and each as
/// long as it can be.
pub fn free_runs<I: Iterator<Item = u64>>(words: I) -> FreeRuns<I> {
    FreeRuns {
        words,
        word: 0,
        read: 0,
        bit: BITS,
    }
}

#[derive(Clone, Debug)]
pub struct FreeRuns<I> {
    words: I,
    /// The last of the `read` words so far.
    word: u64,
    read: usize,
    /// The first bit of it that is still to be looked at.
    bit: usize,
}

impl<I: Iterator<Item = u64>> FreeRuns<I> {
    /// Goes on to the next bit that is set, or to the next that is not. False
    /// if there is none, at the end of the words.
    fn skip_to(&mut self, set: bool) -> bool {
        loop {
            if self.bit == BITS {
                let Some(word) = self.words.next() else {
                    return false;
                };
                self.word = word;
                self.read += 1;
                self.bit = 0;
            }
            let wanted = if set { self.word } else { !self.word };
            let ahead = wanted >> self.bit;
            if ahead != 0 {
                self.bit += ahead.trailing_zeros() as usize;
                return true;
            }
            self.bit = BITS;
        }
    }

    fn frame(&self) -> usize {
        self.read * BITS + self.bit - BITS
    }
}

impl<I: Iterator<Item = u64>> Iterator for FreeRuns<I> {
    type Item = Range<usize>;

    fn next(&mut self) -> Option<Self::Item> {
        if !self.skip_to(false) {
            return None;
        }
        let start = self.frame();
        self.skip_to(true);
        Some(start..self.frame())
    }
}
