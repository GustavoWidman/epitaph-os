//! Streams of bits, whose first is the lowest one of the first byte.

use crate::Broken;

/// Writes a stream from its start.
pub struct Writer<'a> {
    out: &'a mut [u8],
    at: usize,
    word: u64,
    len: u32,
}

/// There is no room for more.
#[derive(Debug)]
pub struct Full;

impl<'a> Writer<'a> {
    pub fn new(out: &'a mut [u8]) -> Self {
        Self {
            out,
            at: 0,
            word: 0,
            len: 0,
        }
    }

    /// Adds the lowest `len` bits of `value`, which has no others. There may be
    /// 56 between two calls of [`Writer::flush`].
    #[inline(always)]
    pub fn put(&mut self, value: u32, len: u32) {
        debug_assert!(u64::from(value) >> len == 0 && self.len + len < 64);
        self.word |= u64::from(value) << self.len;
        self.len += len;
    }

    #[inline(always)]
    pub fn flush(&mut self) -> Result<(), Full> {
        let place = self.out.get_mut(self.at..self.at + 8).ok_or(Full)?;
        place.copy_from_slice(&self.word.to_le_bytes());
        self.at += self.len as usize / 8;
        self.word >>= self.len & !7;
        self.len &= 7;
        Ok(())
    }

    /// The bytes that it has come to, the last of which may be there in part.
    pub fn finish(mut self) -> Result<usize, Full> {
        self.flush()?;
        Ok(self.at + usize::from(self.len > 0))
    }

    /// Ends a stream that is read from its end, where a bit says which was the
    /// last.
    pub fn finish_backward(mut self) -> Result<usize, Full> {
        self.put(1, 1);
        self.finish()
    }
}

/// Reads a stream from its start.
pub struct Forward<'a> {
    bytes: &'a [u8],
    bit: usize,
}

impl<'a> Forward<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit: 0 }
    }

    /// The next `len` bits, of which there are 16 at the most. Behind the end
    /// are zeroes.
    pub fn peek(&self, len: u32) -> u32 {
        let mut word = [0; 4];
        let bytes = self.bytes.get(self.bit / 8..).unwrap_or(&[]);
        for (own, byte) in word.iter_mut().zip(bytes) {
            *own = *byte;
        }
        u32::from_le_bytes(word) >> (self.bit % 8) & ((1 << len) - 1)
    }

    pub fn skip(&mut self, len: u32) {
        self.bit += len as usize;
    }

    /// The bytes that it has read of, if it did not go past the end.
    pub fn finish(self) -> Result<usize, Broken> {
        let len = self.bit.div_ceil(8);
        (len <= self.bytes.len()).then_some(len).ok_or(Broken)
    }
}

/// Reads a stream from its end, from which on the highest bits come first.
pub struct Backward<'a> {
    bytes: &'a [u8],
    /// The bits that are left. Fewer than none if it went past the start.
    left: i32,
    /// The next bits, from the highest on, with zeroes after the last.
    word: u64,
}

impl<'a> Backward<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, Broken> {
        let last = *bytes.last().ok_or(Broken)?;
        // The highest bit that is set only says where the end is.
        let above = last.checked_ilog2().ok_or(Broken)?;
        let mut own = Self {
            bytes,
            left: (bytes.len() as i32 - 1) * 8 + above as i32,
            word: 0,
        };
        own.fill();
        Ok(own)
    }

    /// Has the next 57 bits at hand.
    #[inline(always)]
    pub fn fill(&mut self) {
        let left = self.left.max(0) as usize;
        let end = left.div_ceil(8);
        let word = match end.checked_sub(8).and_then(|at| self.bytes.get(at..end)) {
            Some(bytes) => u64::from_le_bytes(bytes.try_into().unwrap_or_default()),
            None => self.first(end),
        };
        self.word = word << (end * 8 - left);
    }

    /// The first `len` bytes, which are fewer than eight.
    #[cold]
    #[inline(never)]
    fn first(&self, len: usize) -> u64 {
        let bytes = self.bytes.iter().take(len);
        bytes.fold(0, |word, byte| word >> 8 | u64::from(*byte) << 56)
    }

    /// The next `len` bits, of which there are 31 at the most.
    #[inline(always)]
    pub fn peek(&self, len: u32) -> u32 {
        (self.word >> 1 >> (63 - len)) as u32
    }

    #[inline(always)]
    pub fn skip(&mut self, len: u32) {
        self.word <<= len;
        self.left -= len as i32;
    }

    #[inline(always)]
    pub fn take(&mut self, len: u32) -> u32 {
        let bits = self.peek(len);
        self.skip(len);
        bits
    }

    pub fn left(&self) -> i32 {
        self.left
    }
}
