//! BLAKE2s against RFC 7693.

use random::Blake2s;

fn hash(input: &[u8]) -> [u8; 32] {
    let mut hash = Blake2s::new();
    hash.update(input);
    hash.finish()
}

/// Appendix B.
#[test]
fn abc() {
    assert_eq!(
        hash(b"abc"),
        [
            0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2, 0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb,
            0x45, 0x2f, 0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29, 0x4d, 0x99, 0x9b, 0x4c,
            0x86, 0x67, 0x59, 0x82,
        ]
    );
}

/// The self-test of appendix E: hashes of every length, keyed and not,
/// hashed together. Those with other lengths of output than 32 bytes are
/// left out, so the sum is of the rest, from Python's `hashlib`.
#[test]
fn every_length() {
    let sequence = |len: usize, seed: u32| -> Vec<u8> {
        let mut a = 0xdead_4bad_u32.wrapping_mul(seed);
        let mut b = 1_u32;
        let next = |_| {
            let t = a.wrapping_add(b);
            a = b;
            b = t;
            (t >> 24) as u8
        };
        (0..len).map(next).collect()
    };
    let key: [u8; 32] = sequence(32, 32).try_into().unwrap();
    let mut all = Blake2s::new();
    for len in [0, 3, 64, 65, 255, 1024] {
        let input = sequence(len, len as u32);
        all.update(&hash(&input));
        let mut keyed = Blake2s::keyed(&key);
        keyed.update(&input);
        all.update(&keyed.finish());
    }
    assert_eq!(all.finish(), EVERY_LENGTH);
}

const EVERY_LENGTH: [u8; 32] = [
    0xca, 0xf4, 0xe0, 0xcc, 0x21, 0x11, 0x75, 0x5c, 0x0b, 0x96, 0x72, 0x54, 0x1e, 0xb9, 0x47, 0x40,
    0x6e, 0xa1, 0x71, 0xd4, 0xb6, 0x2c, 0xb3, 0x63, 0xcf, 0x80, 0xab, 0x56, 0x02, 0x14, 0xd8, 0x04,
];

/// Input cut anywhere hashes to the same.
#[test]
fn in_pieces() {
    let input: Vec<u8> = (0..300).map(|i| i as u8).collect();
    for piece in [1, 7, 63, 64, 65, 128] {
        let mut pieces = Blake2s::new();
        input.chunks(piece).for_each(|bytes| pieces.update(bytes));
        assert_eq!(pieces.finish(), hash(&input), "pieces of {piece}");
    }
}
