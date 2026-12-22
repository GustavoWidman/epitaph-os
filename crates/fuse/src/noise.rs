//! Bytes that no server would write, for the tests of what reads them.

/// A small generator that gives the same numbers in every run.
pub struct Noise(u64);

impl Noise {
    pub fn new(seed: u64) -> Noise {
        Noise(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit.max(1) as u64) as usize
    }

    /// Up to `most` bytes, in words that are often small, all ones or the
    /// edge of a type, as lengths and sizes that break things are.
    pub fn bytes(&mut self, most: usize) -> Vec<u8> {
        let len = self.below(most + 1);
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            let word = match self.below(8) {
                0 => 0,
                1 => u64::MAX,
                2 => self.next() % 64,
                3 => i64::MAX as u64,
                4 => u64::from(u32::MAX),
                5 => (self.next() % 64) << 32,
                _ => self.next(),
            };
            out.extend_from_slice(&word.to_ne_bytes());
        }
        out.truncate(len);
        out
    }

    /// Changes a few places of a message that a server could have written,
    /// so that most of it still makes sense.
    pub fn damage(&mut self, message: &[u8]) -> Vec<u8> {
        let mut out = message.to_vec();
        for _ in 0..self.below(4) {
            let at = self.below(out.len() + 1);
            match self.below(4) {
                0 => out.truncate(at),
                1 => out.extend(self.bytes(16)),
                _ => {
                    let at = at & !3;
                    let word = self.bytes(8);
                    for (to, from) in out.iter_mut().skip(at).zip(word) {
                        *to = from;
                    }
                }
            }
        }
        out
    }
}

/// The tests with noise find a sum that overflows only if it panics.
#[test]
fn sums_are_checked() {
    let sum = std::panic::catch_unwind(|| std::hint::black_box(u8::MAX) + 1);
    assert!(sum.is_err());
}
