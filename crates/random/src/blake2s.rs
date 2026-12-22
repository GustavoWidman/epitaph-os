//! The BLAKE2s hash (RFC 7693).

use crate::wipe;

/// The most bytes a hash or a key has.
const MOST: usize = 32;
const BLOCK: usize = 64;

const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// The order each round takes the words of the message in.
const ORDER: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// The columns, then the diagonals, that a round mixes.
const MIXED: [[usize; 4]; 8] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
];

/// A hash of what it has been given so far, `N` bytes long. One of another
/// length is another function: it is not the start of a longer one.
pub struct Blake2s<const N: usize = MOST> {
    state: [u32; 8],
    /// The bytes compressed into `state`.
    hashed: u64,
    /// What came after them: the first `waiting` bytes. A full block stays
    /// until more comes, since the last one is compressed differently.
    block: [u8; BLOCK],
    waiting: usize,
}

impl<const N: usize> Blake2s<N> {
    pub const fn new() -> Self {
        Self::starting(0)
    }

    const fn starting(key_len: u32) -> Self {
        const { assert!(N > 0 && N <= MOST) };
        let mut state = IV;
        state[0] ^= 0x0101_0000 | key_len << 8 | N as u32;
        Blake2s {
            state,
            hashed: 0,
            block: [0; BLOCK],
            waiting: 0,
        }
    }

    /// A hash only who has `key`, of 1 to 32 bytes, can compute.
    pub fn keyed(key: &[u8]) -> Self {
        assert!((1..=MOST).contains(&key.len()), "a key of another length");
        let mut hash = Self::starting(key.len() as u32);
        hash.block[..key.len()].copy_from_slice(key);
        hash.waiting = BLOCK;
        hash
    }

    pub fn update(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.waiting == BLOCK {
                self.hashed += BLOCK as u64;
                self.compress(false);
                self.waiting = 0;
            }
            let take = bytes.len().min(BLOCK - self.waiting);
            let (now, rest) = bytes.split_at(take);
            self.block[self.waiting..self.waiting + take].copy_from_slice(now);
            self.waiting += take;
            bytes = rest;
        }
    }

    pub fn finish(mut self) -> [u8; N] {
        let mut out = [0; N];
        self.finish_into(&mut out);
        out
    }

    /// Writes the hash to `out`, so that a secret one is nowhere else, and
    /// starts over.
    pub fn finish_into(&mut self, out: &mut [u8; N]) {
        self.hashed += self.waiting as u64;
        self.block[self.waiting..].fill(0);
        self.compress(true);
        for (bytes, word) in out.chunks_mut(4).zip(self.state) {
            bytes.copy_from_slice(&word.to_le_bytes()[..bytes.len()]);
        }
        *self = Self::new();
    }

    fn compress(&mut self, last: bool) {
        let mut message = [0; 16];
        for (word, bytes) in message.iter_mut().zip(self.block.as_chunks().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let mut v = [0; 16];
        v[..8].copy_from_slice(&self.state);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.hashed as u32;
        v[13] ^= (self.hashed >> 32) as u32;
        if last {
            v[14] = !v[14];
        }
        for order in &ORDER {
            for (words, at) in order.as_chunks::<2>().0.iter().zip(MIXED) {
                mix(&mut v, at, message[words[0]], message[words[1]]);
            }
        }
        for (index, word) in self.state.iter_mut().enumerate() {
            *word ^= v[index] ^ v[index + 8];
        }
    }
}

fn mix(v: &mut [u32; 16], [a, b, c, d]: [usize; 4], x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

impl<const N: usize> Default for Blake2s<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for Blake2s<N> {
    /// The block may hold a key or what was hashed, and the state stands for
    /// all of it.
    fn drop(&mut self) {
        wipe(&mut self.block);
        self.state.fill(0);
        core::hint::black_box(&mut self.state);
    }
}
