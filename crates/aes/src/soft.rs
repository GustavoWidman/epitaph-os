//! AES without the CPU's help, in constant time.
//!
//! Four blocks are worked on at once, turned into eight planes: bit `n` of
//! plane `b` is bit `b` of byte `n` of the 64. Every step is then a few logic
//! operations on whole planes. The S-box is the circuit of Boyar and Peralta,
//! "A depth-16 circuit for the AES S-box" and the one before it with 115
//! gates.

use alloc::boxed::Box;

use crate::{secret::wipe_values, BLOCK, ROUNDS};

/// How many blocks one call works on.
pub const LANES: usize = 4;
/// The bytes of so many blocks.
pub const WIDTH: usize = LANES * BLOCK;

type Planes = [u64; 8];

/// The round keys of an AES key of 128 or 256 bits.
pub struct Keys {
    /// Each in all four blocks. They stay where they are made when the keys
    /// move.
    planes: Box<[Planes; ROUNDS + 1]>,
    rounds: usize,
}

impl Drop for Keys {
    fn drop(&mut self) {
        wipe_values(self.planes.as_flattened_mut());
    }
}

/// Swaps the bits of `word` under `mask` with those `shift` above them.
fn swap(word: u64, mask: u64, shift: u32) -> u64 {
    let both = (word >> shift ^ word) & mask;
    word ^ both ^ both << shift
}

/// Transposes the 8 by 8 bits of `word`: bit `b` of byte `n` becomes bit `n`
/// of byte `b`.
fn transpose(word: u64) -> u64 {
    let word = swap(word, 0x00aa_00aa_00aa_00aa, 7);
    let word = swap(word, 0x0000_cccc_0000_cccc, 14);
    swap(word, 0x0000_0000_f0f0_f0f0, 28)
}

fn slice(bytes: &[u8; WIDTH]) -> Planes {
    let mut planes = [0; 8];
    for (at, eight) in bytes.as_chunks().0.iter().enumerate() {
        let turned = transpose(u64::from_le_bytes(*eight));
        for (b, plane) in planes.iter_mut().enumerate() {
            *plane |= (turned >> (8 * b) & 0xff) << (8 * at);
        }
    }
    planes
}

fn unslice(planes: &Planes) -> [u8; WIDTH] {
    let mut bytes = [0; WIDTH];
    for (at, eight) in bytes.as_chunks_mut().0.iter_mut().enumerate() {
        let mut turned = 0;
        for (b, plane) in planes.iter().enumerate() {
            turned |= (plane >> (8 * at) & 0xff) << (8 * b);
        }
        *eight = transpose(turned).to_le_bytes();
    }
    bytes
}

/// The S-box on every byte.
#[rustfmt::skip]
fn substitute(q: &mut Planes) {
    let [x7, x6, x5, x4, x3, x2, x1, x0] = *q;
    // The linear layer on top.
    let y14 = x3 ^ x5; let y13 = x0 ^ x6; let y9 = x0 ^ x3; let y8 = x0 ^ x5;
    let t0 = x1 ^ x2; let y1 = t0 ^ x7; let y4 = y1 ^ x3; let y12 = y13 ^ y14;
    let y2 = y1 ^ x0; let y5 = y1 ^ x6; let y3 = y5 ^ y8; let t1 = x4 ^ y12;
    let y15 = t1 ^ x5; let y20 = t1 ^ x1; let y6 = y15 ^ x7; let y10 = y15 ^ t0;
    let y11 = y20 ^ y9; let y7 = x7 ^ y11; let y17 = y10 ^ y11; let y19 = y10 ^ y8;
    let y16 = t0 ^ y11; let y21 = y13 ^ y16; let y18 = x0 ^ y16;
    // The inversion in the field.
    let t2 = y12 & y15; let t3 = y3 & y6; let t4 = t3 ^ t2; let t5 = y4 & x7;
    let t6 = t5 ^ t2; let t7 = y13 & y16; let t8 = y5 & y1; let t9 = t8 ^ t7;
    let t10 = y2 & y7; let t11 = t10 ^ t7; let t12 = y9 & y11; let t13 = y14 & y17;
    let t14 = t13 ^ t12; let t15 = y8 & y10; let t16 = t15 ^ t12; let t17 = t4 ^ t14;
    let t18 = t6 ^ t16; let t19 = t9 ^ t14; let t20 = t11 ^ t16; let t21 = t17 ^ y20;
    let t22 = t18 ^ y19; let t23 = t19 ^ y21; let t24 = t20 ^ y18;
    let t25 = t21 ^ t22; let t26 = t21 & t23; let t27 = t24 ^ t26; let t28 = t25 & t27;
    let t29 = t28 ^ t22; let t30 = t23 ^ t24; let t31 = t22 ^ t26; let t32 = t31 & t30;
    let t33 = t32 ^ t24; let t34 = t23 ^ t33; let t35 = t27 ^ t33; let t36 = t24 & t35;
    let t37 = t36 ^ t34; let t38 = t27 ^ t36; let t39 = t29 & t38; let t40 = t25 ^ t39;
    let t41 = t40 ^ t37; let t42 = t29 ^ t33; let t43 = t29 ^ t40; let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15; let z1 = t37 & y6; let z2 = t33 & x7; let z3 = t43 & y16;
    let z4 = t40 & y1; let z5 = t29 & y7; let z6 = t42 & y11; let z7 = t45 & y17;
    let z8 = t41 & y10; let z9 = t44 & y12; let z10 = t37 & y3; let z11 = t33 & y4;
    let z12 = t43 & y13; let z13 = t40 & y5; let z14 = t29 & y2; let z15 = t42 & y9;
    let z16 = t45 & y14; let z17 = t41 & y8;
    // The linear layer at the bottom.
    let t46 = z15 ^ z16; let t47 = z10 ^ z11; let t48 = z5 ^ z13; let t49 = z9 ^ z10;
    let t50 = z2 ^ z12; let t51 = z2 ^ z5; let t52 = z7 ^ z8; let t53 = z0 ^ z3;
    let t54 = z6 ^ z7; let t55 = z16 ^ z17; let t56 = z12 ^ t48; let t57 = t50 ^ t53;
    let t58 = z4 ^ t46; let t59 = z3 ^ t54; let t60 = t46 ^ t57; let t61 = z14 ^ t57;
    let t62 = t52 ^ t58; let t63 = t49 ^ t58; let t64 = z4 ^ t59; let t65 = t61 ^ t62;
    let t66 = z1 ^ t63; let t67 = t64 ^ t65;
    let s0 = t59 ^ t63; let s3 = t53 ^ t66; let s4 = t51 ^ t66; let s5 = t47 ^ t65;
    let s6 = t56 ^ !t62; let s7 = t48 ^ !t60; let s1 = t64 ^ !s3; let s2 = t55 ^ !t67;
    *q = [s7, s6, s5, s4, s3, s2, s1, s0];
}

/// Undoes the affine half of the S-box.
fn unaffine(q: &mut Planes) {
    let mut from = *q;
    for bit in [0, 1, 5, 6] {
        from[bit] = !from[bit];
    }
    *q = core::array::from_fn(|i| from[(i + 2) % 8] ^ from[(i + 5) % 8] ^ from[(i + 7) % 8]);
}

/// The inverse S-box on every byte. The S-box is an inversion and then an
/// affine map, so with that undone on both sides of it, it is its inverse.
fn unsubstitute(q: &mut Planes) {
    unaffine(q);
    substitute(q);
    unaffine(q);
}

/// The byte at row `r` and column `c` of a block is its byte `4 * c + r`.
/// Row `r` moves left by `r` columns.
fn shift_rows(q: &mut Planes) {
    for x in q {
        *x = *x & 0x1111_1111_1111_1111
            | (*x & 0x2220_2220_2220_2220) >> 4
            | (*x & 0x0002_0002_0002_0002) << 12
            | (*x & 0x4400_4400_4400_4400) >> 8
            | (*x & 0x0044_0044_0044_0044) << 8
            | (*x & 0x8000_8000_8000_8000) >> 12
            | (*x & 0x0888_0888_0888_0888) << 4;
    }
}

fn unshift_rows(q: &mut Planes) {
    for x in q {
        *x = *x & 0x1111_1111_1111_1111
            | (*x & 0x0222_0222_0222_0222) << 4
            | (*x & 0x2000_2000_2000_2000) >> 12
            | (*x & 0x4400_4400_4400_4400) >> 8
            | (*x & 0x0044_0044_0044_0044) << 8
            | (*x & 0x0008_0008_0008_0008) << 12
            | (*x & 0x8880_8880_8880_8880) >> 4;
    }
}

/// Each byte becomes the one a row below it in its column.
fn below(x: u64) -> u64 {
    x >> 1 & 0x7777_7777_7777_7777 | (x & 0x1111_1111_1111_1111) << 3
}

fn two_below(x: u64) -> u64 {
    x >> 2 & 0x3333_3333_3333_3333 | (x & 0x3333_3333_3333_3333) << 2
}

/// Doubles every byte in the field.
fn double(q: Planes) -> Planes {
    let [a, b, c, d, e, f, g, h] = q;
    [h, a ^ h, b, c ^ h, d ^ h, e, f, g]
}

fn mix_columns(q: &mut Planes) {
    let next = q.map(below);
    let sum: Planes = core::array::from_fn(|i| q[i] ^ next[i]);
    let twice = double(sum);
    *q = core::array::from_fn(|i| twice[i] ^ next[i] ^ two_below(sum[i]));
}

fn unmix_columns(q: &mut Planes) {
    // The inverse matrix is the matrix times one of fives and fours.
    let sum = core::array::from_fn(|i| q[i] ^ two_below(q[i]));
    let four = double(double(sum));
    for (x, four) in q.iter_mut().zip(four) {
        *x ^= four;
    }
    mix_columns(q);
}

fn add(q: &mut Planes, key: &Planes) {
    for (x, key) in q.iter_mut().zip(key) {
        *x ^= key;
    }
}

fn substitute_word(word: u32) -> u32 {
    let mut bytes = [0; WIDTH];
    bytes[..4].copy_from_slice(&word.to_le_bytes());
    let mut q = slice(&bytes);
    substitute(&mut q);
    let [a, b, c, d, ..] = unslice(&q);
    u32::from_le_bytes([a, b, c, d])
}

/// A block four times.
fn repeated(block: &[u8; BLOCK]) -> [u8; WIDTH] {
    core::array::from_fn(|i| block[i % BLOCK])
}

impl Keys {
    /// Those of `key`, of 16 or 32 bytes.
    pub fn new(key: &[u8]) -> Option<Keys> {
        let words = key.len() / 4;
        if !matches!(key.len(), 16 | 32) {
            return None;
        }
        let rounds = words + 6;
        let mut w = [0u32; 4 * (ROUNDS + 1)];
        for (word, bytes) in w.iter_mut().zip(key.as_chunks().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let mut constant = 1;
        for i in words..4 * (rounds + 1) {
            let mut word = w[i - 1];
            if i % words == 0 {
                word = substitute_word(word.rotate_right(8)) ^ constant;
                constant = (constant << 1) ^ ((constant >> 7) * 0x11b);
            } else if words == 8 && i % words == 4 {
                word = substitute_word(word);
            }
            w[i] = w[i - words] ^ word;
        }
        let mut keys = Keys {
            planes: Box::new([[0; 8]; ROUNDS + 1]),
            rounds,
        };
        for (planes, words) in keys.planes.iter_mut().zip(w.as_chunks::<4>().0) {
            let mut block = [0; BLOCK];
            for (bytes, word) in block.as_chunks_mut().0.iter_mut().zip(words) {
                *bytes = word.to_le_bytes();
            }
            *planes = slice(&repeated(&block));
            wipe_values(&mut block);
        }
        wipe_values(&mut w);
        Some(keys)
    }

    pub fn rounds(&self) -> usize {
        self.rounds
    }

    /// The key of round `round`.
    pub fn round(&self, round: usize) -> [u8; BLOCK] {
        let bytes = unslice(&self.planes[round]);
        core::array::from_fn(|i| bytes[i])
    }

    /// The same as the instructions that decrypt take it: with the columns
    /// unmixed.
    pub fn unmixed(&self, round: usize) -> [u8; BLOCK] {
        let mut planes = self.planes[round];
        unmix_columns(&mut planes);
        let bytes = unslice(&planes);
        core::array::from_fn(|i| bytes[i])
    }

    pub fn encrypt(&self, blocks: &mut [u8; WIDTH]) {
        let mut q = slice(blocks);
        add(&mut q, &self.planes[0]);
        for key in &self.planes[1..self.rounds] {
            substitute(&mut q);
            shift_rows(&mut q);
            mix_columns(&mut q);
            add(&mut q, key);
        }
        substitute(&mut q);
        shift_rows(&mut q);
        add(&mut q, &self.planes[self.rounds]);
        *blocks = unslice(&q);
    }

    pub fn decrypt(&self, blocks: &mut [u8; WIDTH]) {
        let mut q = slice(blocks);
        add(&mut q, &self.planes[self.rounds]);
        for round in (1..self.rounds).rev() {
            unshift_rows(&mut q);
            unsubstitute(&mut q);
            add(&mut q, &self.planes[round]);
            unmix_columns(&mut q);
        }
        unshift_rows(&mut q);
        unsubstitute(&mut q);
        add(&mut q, &self.planes[0]);
        *blocks = unslice(&q);
    }
}
