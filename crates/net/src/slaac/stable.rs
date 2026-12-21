//! RFC 7217 identifiers compatible with Linux's ipv6_generate_stable_address.

use super::{Ipv6Addr, Mac};

/// Linux uses one SHA-1 block without padding, taking two state words
/// in native byte order. The permanent hardware address occupies the
/// start of a zero-filled MAX_ADDR_LEN field, even on a virtual link.
pub fn stable(prefix: Ipv6Addr, secret: Ipv6Addr, hardware: Mac, count: u8) -> Option<Ipv6Addr> {
    let mut block = [0; 64];
    block[..16].copy_from_slice(&secret.octets());
    block[16..24].copy_from_slice(&prefix.octets()[..8]);
    block[24..30].copy_from_slice(&hardware.0);
    for attempt in count..=3 {
        block[56] = attempt;
        let [first, second] = compress(block);
        let mut iid = [0; 8];
        iid[..4].copy_from_slice(&first.to_ne_bytes());
        iid[4..].copy_from_slice(&second.to_ne_bytes());
        if iid[..5] != [2, 0, 0x5e, 0xff, 0xff] {
            if let Some(addr) = super::temporary(prefix, iid) {
                return Some(addr);
            }
        }
    }
    None
}

fn compress(block: [u8; 64]) -> [u32; 2] {
    const INITIAL: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let [mut a, mut b, mut c, mut d, mut e] = INITIAL;
    let mut words = [0; 80];
    for (word, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for i in 16..80 {
        words[i] = (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
    }
    for (i, word) in words.into_iter().enumerate() {
        let (f, k) = match i {
            0..20 => ((b & c) | (!b & d), 0x5a827999),
            20..40 => (b ^ c ^ d, 0x6ed9eba1),
            40..60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
            _ => (b ^ c ^ d, 0xca62c1d6),
        };
        let next = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(word);
        [a, b, c, d, e] = [next, a, b.rotate_left(30), c, d];
    }
    [a.wrapping_add(INITIAL[0]), b.wrapping_add(INITIAL[1])]
}

#[test]
fn rfc3174_abc() {
    let mut block = [0; 64];
    block[..4].copy_from_slice(b"abc\x80");
    block[63] = 24;
    assert_eq!(compress(block), [0xa9993e36, 0x4706816a]);
}
