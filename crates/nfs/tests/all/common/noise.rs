//! Bytes that no server would write.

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

    /// A number that is often small, as lengths are, or one that breaks
    /// things.
    fn word(&mut self) -> u32 {
        let small = self.below(64) as u32;
        match self.below(8) {
            0 => 0,
            1 => u32::MAX,
            2 => i32::MAX as u32,
            // The last fragment of a record.
            3 => 1 << 31 | small,
            4 | 5 => small,
            _ => self.next() as u32,
        }
    }

    /// Up to `most` bytes, which are numbers in network order.
    pub fn bytes(&mut self, most: usize) -> Vec<u8> {
        let len = self.below(most + 1);
        let words = core::iter::repeat_with(|| self.word().to_be_bytes());
        words.flatten().take(len).collect()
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
                    let word = self.word().to_be_bytes();
                    let place = out.iter_mut().skip(at & !3);
                    place.zip(word).for_each(|(to, from)| *to = from);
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
