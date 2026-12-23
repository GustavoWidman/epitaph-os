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

/// The number of each word that the frames in `frames` have a bit in, with
/// their bits.
pub fn bits_of(frames: Range<u64>) -> impl Iterator<Item = (usize, u64)> {
    let mut at = frames.start;
    core::iter::from_fn(move || {
        let left = frames.end.checked_sub(at).filter(|&left| left != 0)?;
        let first = at % u64::from(u64::BITS);
        let count = left.min(u64::from(u64::BITS) - first);
        let word = (at / u64::from(u64::BITS)) as usize;
        at += count;
        Some((word, u64::MAX >> (u64::from(u64::BITS) - count) << first))
    })
}

/// The bytes of a bitmap for all frames up to the number `end`.
pub const fn bytes_for(end: usize) -> usize {
    end.div_ceil(BITS) * size_of::<u64>()
}
