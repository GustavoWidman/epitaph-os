//! The two codes at the end of a handshake message, which keep strangers
//! from making a peer work.
//!
//! The first is keyed with the receiver's public key: only who knows it gets
//! as far as a handshake. The second is asked for by a receiver that has too
//! much to do. It answers with a cookie instead, which it computes from the
//! sender's address and a secret of its own and so need not remember, and
//! goes on only with messages that carry a code keyed with it. A sender that
//! lies about its address never sees the cookie, and one that does not is
//! held to a rate.

use core::{net::IpAddr, time::Duration};

use net::Instant;
use random::Blake2s;

use crate::{
    aead::{self, TAG},
    message::{Cookie, MACS},
    noise, PublicKey, Secret,
};

/// How long the secret behind cookies is kept.
const SECRET_AGE: Duration = Duration::from_secs(120);
/// A cookie is no longer used when it could end on the way.
const COOKIE_AGE: Duration = Duration::from_secs(115);

/// A code of a message, or a cookie.
fn mac(key: &[u8], parts: &[&[u8]]) -> Secret<16> {
    let mut hash = Blake2s::<16>::keyed(key);
    parts.iter().for_each(|part| hash.update(part));
    Secret::with(|out| hash.finish_into(out))
}

/// A handshake message: what the first code is of, that code, and the
/// second. The second is of all before it.
fn split(message: &[u8]) -> Option<(&[u8], &[u8; 16], &[u8; 16])> {
    let (rest, second) = message.split_last_chunk()?;
    let (body, first) = rest.split_last_chunk()?;
    Some((body, first, second))
}

/// What everyone who knows a public key can compute from it.
struct Keys {
    first: Secret<32>,
    cookie: Secret<32>,
}

impl Keys {
    fn new(public: &PublicKey) -> Keys {
        let key = |label: &[u8; 8]| noise::hash(&[label, public]);
        Keys {
            first: key(b"mac1----"),
            cookie: key(b"cookie--"),
        }
    }
}

/// Where a message came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub address: IpAddr,
    pub port: u16,
}

/// What to do with a handshake message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Take,
    /// Answer with [`Checker::reply`].
    Cookie,
    Drop,
}

/// The receiver's side: checks codes and gives out cookies.
pub struct Checker {
    keys: Keys,
    secret: Secret<32>,
    born: Instant,
}

impl Checker {
    /// For messages to the owner of `public`. `random` are bytes no one can
    /// guess.
    pub fn new(public: &PublicKey, random: Secret<32>, now: Instant) -> Checker {
        Checker {
            keys: Keys::new(public),
            secret: random,
            born: now,
        }
    }

    /// Replaces the secret when it is old. `random` gives bytes no one can
    /// guess.
    pub fn renew(&mut self, random: impl FnOnce() -> Secret<32>, now: Instant) {
        if self.born + SECRET_AGE <= now {
            self.secret = random();
            self.born = now;
        }
    }

    fn cookie(&self, source: &Source) -> Secret<16> {
        let port = source.port.to_be_bytes();
        match source.address {
            IpAddr::V4(address) => mac(&*self.secret, &[&address.octets(), &port]),
            IpAddr::V6(address) => mac(&*self.secret, &[&address.octets(), &port]),
        }
    }

    /// Whether to take `message`. When there is too much to do, `busy`, it
    /// also has to carry a cookie, and `allow` has to agree to one more from
    /// its source.
    pub fn admit(
        &self,
        message: &[u8],
        source: &Source,
        busy: bool,
        allow: impl FnOnce() -> bool,
    ) -> Admission {
        let Some((body, first, second)) = split(message) else {
            return Admission::Drop;
        };
        if mac(&*self.keys.first, &[body]) != Secret::copy(first) {
            return Admission::Drop;
        }
        if !busy {
            return Admission::Take;
        }
        let cookie = self.cookie(source);
        if mac(&*cookie, &[body, first]) != Secret::copy(second) {
            return Admission::Cookie;
        }
        match allow() {
            true => Admission::Take,
            false => Admission::Drop,
        }
    }

    /// The answer to a `message` that came with the index `sender`, for who
    /// sent it to use in the next. `nonce` are random bytes.
    pub fn reply(
        &self,
        message: &[u8],
        sender: u32,
        source: &Source,
        nonce: [u8; 24],
    ) -> Option<Cookie> {
        let (_, first, _) = split(message)?;
        let mut cookie = [0; 16 + TAG];
        cookie[..16].copy_from_slice(&*self.cookie(source));
        aead::seal_random(&self.keys.cookie, &nonce, first, &mut cookie);
        Some(Cookie {
            receiver: sender,
            nonce,
            cookie,
        })
    }
}

/// The sender's side: writes codes, and keeps the peer's cookie.
pub struct Signer {
    keys: Keys,
    /// The first code of the last message, until a cookie came for it.
    last: Option<[u8; 16]>,
    cookie: Option<(Secret<16>, Instant)>,
}

impl Signer {
    /// For messages to the owner of `public`.
    pub fn new(public: &PublicKey) -> Signer {
        Signer {
            keys: Keys::new(public),
            last: None,
            cookie: None,
        }
    }

    /// Writes the codes at the end of `message`.
    pub fn sign(&mut self, message: &mut [u8], now: Instant) {
        let (body, macs) = message
            .split_last_chunk_mut::<MACS>()
            .expect("no room for the codes");
        let first = *mac(&*self.keys.first, &[body]);
        macs[..16].copy_from_slice(&first);
        self.last = Some(first);
        self.cookie.take_if(|(_, born)| *born + COOKIE_AGE <= now);
        match &self.cookie {
            Some((cookie, _)) => {
                macs[16..].copy_from_slice(&*mac(&**cookie, &[body, &first]));
            }
            None => macs[16..].fill(0),
        }
    }

    /// Wipes the cookie.
    pub fn forget(&mut self) {
        self.cookie = None;
    }

    /// Takes the cookie that came for the last message. Returns whether it
    /// did.
    pub fn take(&mut self, reply: &Cookie, now: Instant) -> bool {
        let Some(last) = self.last else {
            return false;
        };
        let mut cookie = reply.cookie;
        let key = &self.keys.cookie;
        let Some(text) = aead::open_random(key, &reply.nonce, &last, &mut cookie) else {
            return false;
        };
        let secret = Secret::copy(text.first_chunk().expect("a cookie"));
        random::wipe(&mut cookie);
        self.cookie = Some((secret, now));
        self.last = None;
        true
    }
}
