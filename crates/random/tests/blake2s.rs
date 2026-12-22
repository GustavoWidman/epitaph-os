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

fn sequence(len: usize, seed: u32) -> Vec<u8> {
    let mut a = 0xdead_4bad_u32.wrapping_mul(seed);
    let mut b = 1_u32;
    let next = |_| {
        let t = a.wrapping_add(b);
        a = b;
        b = t;
        (t >> 24) as u8
    };
    (0..len).map(next).collect()
}

/// Hashes inputs of several lengths to `N` bytes, with a key of as many and
/// without, and hashes the results into `all`.
fn of_length<const N: usize>(all: &mut Blake2s) {
    for len in [0, 3, 64, 65, 255, 1024] {
        let input = sequence(len, len as u32);
        for mut hash in [Blake2s::<N>::new(), Blake2s::keyed(&sequence(N, N as u32))] {
            hash.update(&input);
            all.update(&hash.finish());
        }
    }
}

/// The self-test of appendix E.
#[test]
fn every_length() {
    let mut all = Blake2s::new();
    of_length::<16>(&mut all);
    of_length::<20>(&mut all);
    of_length::<28>(&mut all);
    of_length::<32>(&mut all);
    assert_eq!(all.finish(), EVERY_LENGTH);
}

const EVERY_LENGTH: [u8; 32] = [
    0x6a, 0x41, 0x1f, 0x08, 0xce, 0x25, 0xad, 0xcd, 0xfb, 0x02, 0xab, 0xa6, 0x41, 0x45, 0x1c, 0xec,
    0x53, 0xc5, 0x98, 0xb2, 0x4f, 0x4f, 0xc7, 0x87, 0xfb, 0xdc, 0x88, 0x79, 0x7f, 0x4c, 0x1d, 0xfe,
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
