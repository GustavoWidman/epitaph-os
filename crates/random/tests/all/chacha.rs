//! The wide block function against the vectors of RFC 8439 and against a
//! plain one-block function written from its text.

use random::chacha::{stream, stream_with, BLOCK, PASS};

const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn quarter_round(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    for (x, y, z, left) in [(a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)] {
        v[x] = v[x].wrapping_add(v[y]);
        v[z] = (v[z] ^ v[x]).rotate_left(left);
    }
}

/// The block function as section 2.3 of the RFC describes it, on a whole
/// state.
fn block(state: [u32; 16]) -> [u8; BLOCK] {
    let mut v = state;
    for _ in 0..10 {
        for i in 0..4 {
            quarter_round(&mut v, i, 4 + i, 8 + i, 12 + i);
        }
        for i in 0..4 {
            let (b, c, d) = ((i + 1) % 4, (i + 2) % 4, (i + 3) % 4);
            quarter_round(&mut v, i, 4 + b, 8 + c, 12 + d);
        }
    }
    let mut out = [0; BLOCK];
    for (bytes, (mixed, start)) in out.as_chunks_mut().0.iter_mut().zip(v.iter().zip(state)) {
        *bytes = mixed.wrapping_add(start).to_le_bytes();
    }
    out
}

fn state(key: &[u8; 32], tail: [u32; 4]) -> [u32; 16] {
    let mut state = [0; 16];
    state[..4].copy_from_slice(&CONSTANTS);
    for (word, bytes) in state[4..12].iter_mut().zip(key.as_chunks().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    state[12..].copy_from_slice(&tail);
    state
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let pair = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16);
    digits.chunks(2).map(|p| pair(p).unwrap()).collect()
}

/// Section 2.3.2, which has a nonce.
#[test]
fn the_plain_block_is_the_rfc_s() {
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let expected = hex("10 f1 e7 e4 d1 3b 59 15 50 0f dd 1f a3 20 71 c4
         c7 d1 f4 c7 33 c0 68 03 04 22 aa 9a c3 d4 6c 4e
         d2 82 64 46 07 9f aa 09 14 c2 d7 05 d9 8b 02 a2
         b5 12 9c d1 de 16 4e b9 cb d0 83 e8 a2 50 3c 4e");
    let made = block(state(&key, [1, 0x0900_0000, 0x4a00_0000, 0]));
    assert_eq!(made[..], expected[..]);
}

/// The vectors of appendix A.1 that have a zero nonce.
#[test]
fn the_stream_is_the_rfc_s() {
    let mut last_byte_one = [0; 32];
    last_byte_one[31] = 1;
    let mut second_byte_ff = [0; 32];
    second_byte_ff[1] = 0xff;
    for (key, counter, expected) in [
        (
            [0; 32],
            0,
            "76 b8 e0 ad a0 f1 3d 90 40 5d 6a e5 53 86 bd 28
             bd d2 19 b8 a0 8d ed 1a a8 36 ef cc 8b 77 0d c7
             da 41 59 7c 51 57 48 8d 77 24 e0 3f b8 d8 4a 37
             6a 43 b8 f4 15 18 a1 1c c3 87 b6 69 b2 ee 65 86",
        ),
        (
            [0; 32],
            1,
            "9f 07 e7 be 55 51 38 7a 98 ba 97 7c 73 2d 08 0d
             cb 0f 29 a0 48 e3 65 69 12 c6 53 3e 32 ee 7a ed
             29 b7 21 76 9c e6 4e 43 d5 71 33 b0 74 d8 39 d5
             31 ed 1f 28 51 0a fb 45 ac e1 0a 1f 4b 79 4d 6f",
        ),
        (
            last_byte_one,
            1,
            "3a eb 52 24 ec f8 49 92 9b 9d 82 8d b1 ce d4 dd
             83 20 25 e8 01 8b 81 60 b8 22 84 f3 c9 49 aa 5a
             8e ca 00 bb b4 a7 3b da d1 92 b5 c4 2f 73 f2 fd
             4e 27 36 44 c8 b3 61 25 a6 4a dd eb 00 6c 13 a0",
        ),
        (
            second_byte_ff,
            2,
            "72 d5 4d fb f1 2e c4 4b 36 26 92 df 94 13 7f 32
             8f ea 8d a7 39 90 26 5e c1 bb be a1 ae 9a f0 ca
             13 b2 5a a2 6c b4 a6 48 cb 9b 9d 1b e6 5b 2c 09
             24 a6 6c 54 d5 45 ec 1b 73 74 f4 87 2e 99 f0 96",
        ),
    ] {
        let mut made = [0; PASS];
        stream(&key, counter, &mut made);
        assert_eq!(made[..BLOCK], hex(expected)[..], "block {counter}");
    }
}

#[test]
fn a_nonce_is_the_end_of_the_state() {
    let key: [u8; 32] = std::array::from_fn(|i| (i * 53 + 7) as u8);
    for nonce in [1, 1 << 32, 0x0123_4567_89ab_cdef, u64::MAX] {
        let mut made = vec![0; 2 * PASS];
        stream_with(&key, nonce, 5, &mut made);
        for (counter, got) in (5..).zip(made.chunks(BLOCK)) {
            let tail = [counter, 0, nonce as u32, (nonce >> 32) as u32];
            assert_eq!(got, block(state(&key, tail)), "block {counter}, {nonce:#x}");
        }
    }
}

/// Every block of several passes, around where the counter's low word runs
/// over.
#[test]
fn every_block_is_the_plain_one_s() {
    let key: [u8; 32] = std::array::from_fn(|i| (i * 37 + 11) as u8);
    for counter in [0, 1, 0xffff_fffd, 0xffff_ffff, 0x1234_5678_9abc_def0] {
        // Off the alignment of any vector.
        let mut made = vec![0xaa; 3 * PASS + 2];
        stream(&key, counter, &mut made[1..=3 * PASS]);
        assert_eq!((made[0], made[3 * PASS + 1]), (0xaa, 0xaa));
        for (index, got) in made[1..=3 * PASS].chunks(BLOCK).enumerate() {
            let counter = counter + index as u64;
            let tail = [counter as u32, (counter >> 32) as u32, 0, 0];
            assert_eq!(got, block(state(&key, tail)), "block {counter:#x}");
        }
    }
}

/// The values a caller keeps in vector registers outlive a call.
#[test]
fn vector_registers_survive() {
    let floats: [f64; 24] = std::array::from_fn(|i| std::hint::black_box(i as f64 * 1.5));
    let doubled = floats.map(|value| value * 2.0);
    let mut made = [0; PASS];
    stream(&[1; 32], 0, &mut made);
    let sum: f64 = std::hint::black_box(doubled).iter().sum();
    assert_eq!(sum, 828.0);
}
