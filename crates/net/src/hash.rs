//! Hashes with a secret key, which only this machine knows.

use core::net::SocketAddr;

use crate::checksum::ip_octets;

/// The key of a hash. Without it nobody can tell the hash of anything, find
/// two values that share one more often than chance has it, or learn the key
/// from hashes they know.
#[derive(Clone, Copy)]
pub struct Secret(pub [u64; 2]);

impl Secret {
    /// SipHash-1-3 of `words`, for the tables of this machine: nobody ever
    /// sees such a hash.
    #[inline]
    pub fn hash(&self, words: &[u64]) -> u64 {
        self.sip::<1, 3>(words)
    }

    /// SipHash-2-4 of `words`, for what other machines or programs see.
    #[inline]
    pub fn shown(&self, words: &[u64]) -> u64 {
        self.sip::<2, 4>(words)
    }

    #[inline]
    fn sip<const EACH: usize, const LAST: usize>(&self, words: &[u64]) -> u64 {
        let [k0, k1] = self.0;
        let mut v = [
            k0 ^ 0x736f_6d65_7073_6575,
            k1 ^ 0x646f_7261_6e64_6f6d,
            k0 ^ 0x6c79_6765_6e65_7261,
            k1 ^ 0x7465_6462_7974_6573,
        ];
        let length = (words.len() as u64 * 8) << 56;
        for word in words.iter().copied().chain([length]) {
            v[3] ^= word;
            (0..EACH).for_each(|_| round(&mut v));
            v[0] ^= word;
        }
        v[2] ^= 0xff;
        (0..LAST).for_each(|_| round(&mut v));
        v[0] ^ v[1] ^ v[2] ^ v[3]
    }

    /// The hash of `bytes`, at most 64 of them.
    pub fn hash_bytes(&self, bytes: &[u8]) -> u64 {
        let mut words = [0; 8];
        for (word, chunk) in words.iter_mut().zip(bytes.chunks(8)) {
            let mut raw = [0; 8];
            raw[..chunk.len()].copy_from_slice(chunk);
            *word = u64::from_le_bytes(raw);
        }
        self.hash(&words[..bytes.len().div_ceil(8).min(words.len())])
    }
}

#[inline]
fn round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

/// The two ends of a connection as words to hash. Different ends give
/// different words, but for the scope of an IPv6 address, and so do different
/// uses of the hash, told apart by `purpose`.
pub struct Ends {
    words: [u64; 5],
    count: usize,
}

impl Ends {
    #[inline]
    pub fn new(local: SocketAddr, remote: SocketAddr, purpose: u32) -> Ends {
        let ports = u64::from(local.port()) << 16 | u64::from(remote.port());
        let last = u64::from(purpose) << 32 | ports;
        if let (SocketAddr::V4(local), SocketAddr::V4(remote)) = (local, remote) {
            let [local, remote] = [local, remote].map(|end| u64::from(end.ip().to_bits()));
            return Ends {
                words: [local << 32 | remote, last, 0, 0, 0],
                count: 2,
            };
        }
        let halves = |end: SocketAddr| {
            let bits = u128::from_ne_bytes(ip_octets(end.ip()));
            [bits as u64, (bits >> 64) as u64]
        };
        let ([a, b], [c, d]) = (halves(local), halves(remote));
        Ends {
            words: [a, b, c, d, last],
            count: 5,
        }
    }

    #[inline]
    pub fn words(&self) -> &[u64] {
        &self.words[..self.count]
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, vec::Vec};

    use super::*;

    /// The key 00 01 .. 0f of the reference implementation.
    const KEY: Secret = Secret([0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908]);

    /// The bytes 00 01 02 .. as `count` words.
    fn message(count: usize) -> Vec<u64> {
        let word =
            |at: usize| u64::from_le_bytes(core::array::from_fn(|byte| (at * 8 + byte) as u8));
        (0..count).map(word).collect()
    }

    fn secrets() -> impl Iterator<Item = Secret> {
        (0..200u64).map(|at| Secret([KEY.hash(&[at]), KEY.shown(&[at])]))
    }

    #[test]
    fn hashes_have_their_known_answers() {
        for (count, short, long) in [
            (0, 0xabac_0158_050f_c4dc, 0x726f_db47_dd0e_0e31),
            (1, 0x3690_9511_8d29_9a8e, 0x93f5_f579_9a93_2462),
            (2, 0xcc4f_dd1a_7d90_8b66, 0x3f2a_cc7f_57c2_9bdb),
            (3, 0xf464_aeb2_6734_9c8c, 0xb8ad_50c6_f649_af94),
            (5, 0xc1d2_3632_99e4_1531, 0x0e3e_a96b_5304_a7d0),
        ] {
            let message = message(count);
            assert_eq!(KEY.hash(&message), short, "SipHash-1-3 of {count} words");
            assert_eq!(KEY.shown(&message), long, "SipHash-2-4 of {count} words");
        }
    }

    #[test]
    fn a_hash_depends_on_every_bit() {
        for hash in [Secret::hash, Secret::shown] {
            let secret = Secret([7, 9]);
            let all = hash(&secret, &[1, 2, 3]);
            for bit in 0..64 {
                assert_ne!(all, hash(&secret, &[1 ^ 1 << bit, 2, 3]));
                assert_ne!(all, hash(&Secret([7 ^ 1 << bit, 9]), &[1, 2, 3]));
                assert_ne!(all, hash(&Secret([7, 9 ^ 1 << bit]), &[1, 2, 3]));
            }
            assert_ne!(hash(&secret, &[0]), hash(&secret, &[0, 0]));
        }
        assert_eq!(KEY.hash_bytes(&[1, 0, 0]), KEY.hash(&[1]));
    }

    /// Addresses that differ in the highest bits of their words do not share a
    /// hash whatever the key is.
    #[test]
    fn no_addresses_share_a_hash_under_every_key() {
        let local = "[2001:db8::2]:443".parse().unwrap();
        let ends = |remote: &str| Ends::new(local, remote.parse().unwrap(), 1);
        let one = ends("[2001:db8::1]:4242");
        let other = ends("[2001:db8:0:80::4000:81]:4242");
        for hash in [Secret::hash, Secret::shown] {
            let same = |secret: &Secret| hash(secret, one.words()) == hash(secret, other.words());
            assert_eq!(secrets().filter(same).count(), 0);
        }
    }

    #[test]
    fn different_ends_give_different_words() {
        let ends = [
            ("10.0.0.1:80", "10.0.0.2:1024"),
            ("10.0.0.2:80", "10.0.0.1:1024"),
            ("10.0.0.1:1024", "10.0.0.2:80"),
            ("10.0.0.1:80", "10.0.0.3:1024"),
            ("[::]:80", "10.0.0.2:1024"),
            ("[::1]:80", "[::2]:1024"),
            ("[::2]:80", "[::1]:1024"),
            ("[::1]:80", "[1::2]:1024"),
        ];
        let words = |purpose: u32| {
            ends.map(|(local, remote)| {
                Ends::new(local.parse().unwrap(), remote.parse().unwrap(), purpose)
                    .words()
                    .to_vec()
            })
        };
        let all: HashSet<_> = (0..4).flat_map(words).collect();
        assert_eq!(all.len(), 4 * ends.len());
    }
}
