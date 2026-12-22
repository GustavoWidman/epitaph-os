//! What a handshake mixes its secrets with: HMAC and HKDF on BLAKE2s, and
//! the state that every step of a handshake goes into.

use random::Blake2s;

use crate::{
    aead::{self, TAG},
    PublicKey, Secret,
};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

/// The BLAKE2s hash of `parts` one after the other.
pub fn hash(parts: &[&[u8]]) -> Secret<32> {
    let mut hash = Blake2s::new();
    parts.iter().for_each(|part| hash.update(part));
    Secret::with(|out| hash.finish_into(out))
}

/// HMAC (RFC 2104) of `parts` one after the other, with a key of at most a
/// block.
fn hmac(key: &[u8], parts: &[&[u8]]) -> Secret<32> {
    let pad = |with: u8| {
        Secret::<64>::with(|block| {
            block.fill(with);
            block.iter_mut().zip(key).for_each(|(pad, key)| *pad ^= key);
        })
    };
    let mut inner = Blake2s::new();
    inner.update(&pad(0x36)[..]);
    parts.iter().for_each(|part| inner.update(part));
    let inner = Secret::<32>::with(|out| inner.finish_into(out));
    hash(&[&pad(0x5c)[..], &inner[..]])
}

/// `N` keys that follow from `key` and `input` (HKDF, RFC 5869).
pub fn derive<const N: usize>(key: &[u8], input: &[u8]) -> [Secret<32>; N] {
    let secret = hmac(key, &[input]);
    let mut last: Option<Secret<32>> = None;
    core::array::from_fn(|at| {
        let before = last.as_ref().map_or(&[][..], |last| &last[..]);
        let key = hmac(&secret[..], &[before, &[at as u8 + 1]]);
        last = Some(key.clone());
        key
    })
}

/// What `private` makes of `public`.
fn exchange(private: &Secret<32>, public: &PublicKey) -> Secret<32> {
    let mut shared = x25519_dalek::x25519(**private, *public);
    let secret = Secret::copy(&shared);
    random::wipe(&mut shared);
    secret
}

/// What the owner of `private` and that of `public` both can compute, unless
/// `public` is one of the few points that give the same with every key.
pub fn agree(private: &Secret<32>, public: &PublicKey) -> Option<Secret<32>> {
    let shared = exchange(private, public);
    (!shared.is_zero()).then_some(shared)
}

/// The public key that goes with `private`.
pub fn public_key(private: &Secret<32>) -> PublicKey {
    *exchange(private, &x25519_dalek::X25519_BASEPOINT_BYTES)
}

/// A handshake so far: a key that everything secret went into, and a hash of
/// everything sent.
#[derive(Clone)]
pub struct Symmetric {
    chaining: Secret<32>,
    hash: Secret<32>,
}

impl Symmetric {
    /// The start of a handshake with the owner of `responder`.
    pub fn new(responder: &PublicKey) -> Symmetric {
        let chaining = hash(&[CONSTRUCTION]);
        let start = hash(&[&chaining[..], IDENTIFIER]);
        Symmetric {
            chaining,
            hash: hash(&[&start[..], responder]),
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.hash = hash(&[&self.hash[..], data]);
    }

    /// Mixes in a public key made for this handshake alone.
    pub fn mix_ephemeral(&mut self, public: &PublicKey) {
        self.mix_hash(public);
        [self.chaining] = derive(&self.chaining[..], public);
    }

    /// Mixes in a secret of both sides. The key it gives is for one text.
    pub fn mix_key(&mut self, shared: &Secret<32>) -> Secret<32> {
        let key;
        [self.chaining, key] = derive(&self.chaining[..], &shared[..]);
        key
    }

    pub fn mix_preshared(&mut self, preshared: &Secret<32>) -> Secret<32> {
        let (mixed, key);
        [self.chaining, mixed, key] = derive(&self.chaining[..], &preshared[..]);
        self.mix_hash(&mixed[..]);
        key
    }

    /// `text`, which is [`TAG`] bytes shorter, sealed for who came to the
    /// same state.
    pub fn seal<const SEALED: usize>(&mut self, key: &Secret<32>, text: &[u8]) -> [u8; SEALED] {
        let mut sealed = [0; SEALED];
        sealed[..SEALED - TAG].copy_from_slice(text);
        aead::seal(key, 0, &self.hash[..], &mut sealed);
        self.mix_hash(&sealed);
        sealed
    }

    /// The text of `sealed`, and [`TAG`] bytes after it that mean nothing.
    pub fn open<const SEALED: usize>(
        &mut self,
        key: &Secret<32>,
        sealed: &[u8; SEALED],
    ) -> Option<[u8; SEALED]> {
        let mut text = *sealed;
        aead::open(key, 0, &self.hash[..], &mut text)?;
        self.mix_hash(sealed);
        Some(text)
    }

    /// The two keys of the session: the initiator sends with the first and
    /// receives with the second.
    pub fn split(self) -> [Secret<32>; 2] {
        derive(&self.chaining[..], &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::testing::hex;

    /// The vectors of wireguard-go's `kdf_test.go`.
    #[test]
    fn derives_as_the_reference() {
        let vectors = [
            (
                &b"test-key"[..],
                &b"test-input"[..],
                "6f0e5ad38daba1bea8a0d213688736f19763239305e0f58aba697f9ffc41c633",
                "df1194df20802a4fe594cde27e92991c8cae66c366e8106aaa937a55fa371e8a",
                "fac6e2745a325f5dc5d11a5b165aad08b0ada28e7b4e666b7c077934a4d76c24",
            ),
            (
                b"wireguard",
                b"wireguard",
                "491d43bbfdaa8750aaf535e334ecbfe5129967cd64635101c566d4caefda96e8",
                "1e71a379baefd8a79aa4662212fcafe19a23e2b609a3db7d6bcba8f560e3d25f",
                "31e1ae48bddfbe5de38f295e5452b1909a1b4e38e183926af3780b0c1e1f0160",
            ),
            (
                b"",
                b"",
                "8387b46bf43eccfcf349552a095d8315c4055beb90208fb1be23b894bc2ed5d0",
                "58a0e5f6faefccf4807bff1f05fa8a9217945762040bcec2f4b4a62bdfe0e86e",
                "0ce6ea98ec548f8e281e93e32db65621c45eb18dc6f0a7ad94178610a2f7338e",
            ),
        ];
        for (key, input, first, second, third) in vectors {
            let keys = [first, second, third].map(|key| Secret::copy(&hex(key)));
            assert_eq!(derive::<3>(key, input), keys);
            assert_eq!(derive::<2>(key, input)[..], keys[..2]);
            assert_eq!(derive::<1>(key, input)[..], keys[..1]);
        }
    }

    #[test]
    fn a_point_that_ignores_the_key_is_refused() {
        let private = Secret::copy(&[7; 32]);
        let mut one = [0; 32];
        one[0] = 1;
        assert_eq!(agree(&private, &[0; 32]), None);
        assert_eq!(agree(&private, &one), None);
        assert!(agree(&private, &public_key(&Secret::copy(&[9; 32]))).is_some());
    }
}
