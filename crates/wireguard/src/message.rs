//! What goes over the wire. A message starts with its type and three bytes
//! of zero, and numbers are little-endian.
//!
//! The two messages of a handshake end in two codes of 16 bytes that
//! [`crate::cookie`] writes and checks.

use crate::{aead::TAG, PublicKey};

const INITIATION: u32 = 1;
const RESPONSE: u32 = 2;
const COOKIE: u32 = 3;
const DATA: u32 = 4;

/// The two codes at the end of a handshake message.
pub const MACS: usize = 32;

/// Which message it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Initiation,
    Response,
    Cookie,
    Data,
}

impl Kind {
    /// The kind of a message of `len` bytes that starts with `head`, if
    /// there is one of that length.
    pub fn of(head: [u8; 4], len: usize) -> Option<Kind> {
        match (u32::from_le_bytes(head), len) {
            (INITIATION, Initiation::LEN) => Some(Kind::Initiation),
            (RESPONSE, Response::LEN) => Some(Kind::Response),
            (COOKIE, Cookie::LEN) => Some(Kind::Cookie),
            (DATA, Data::LEAST..) => Some(Kind::Data),
            _ => None,
        }
    }
}

/// Takes a message apart from the front.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (first, rest) = self.0.split_first_chunk().expect("a message too short");
        self.0 = rest;
        *first
    }

    fn number(&mut self) -> u32 {
        u32::from_le_bytes(self.take())
    }
}

/// Puts a message of `N` bytes together from `parts`. What they do not
/// reach is zero.
fn join<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut message = [0; N];
    let mut rest = &mut message[..];
    for part in parts {
        rest.split_off_mut(..part.len())
            .expect("a message too long")
            .copy_from_slice(part);
    }
    message
}

/// The first message of a handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Initiation {
    /// The index by which its sender will know the answer.
    pub sender: u32,
    pub ephemeral: PublicKey,
    /// The sender's public key, sealed.
    pub identity: [u8; 32 + TAG],
    pub timestamp: [u8; 12 + TAG],
}

impl Initiation {
    pub const LEN: usize = 148;

    pub fn read(message: &[u8; Self::LEN]) -> Initiation {
        let mut from = Reader(&message[4..]);
        Initiation {
            sender: from.number(),
            ephemeral: from.take(),
            identity: from.take(),
            timestamp: from.take(),
        }
    }

    /// The message with its codes left zero.
    pub fn write(&self) -> [u8; Self::LEN] {
        join(&[
            &INITIATION.to_le_bytes(),
            &self.sender.to_le_bytes(),
            &self.ephemeral,
            &self.identity,
            &self.timestamp,
        ])
    }
}

/// The answer to an [`Initiation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub sender: u32,
    /// The index the initiation came with.
    pub receiver: u32,
    pub ephemeral: PublicKey,
    /// Nothing, sealed.
    pub empty: [u8; TAG],
}

impl Response {
    pub const LEN: usize = 92;

    pub fn read(message: &[u8; Self::LEN]) -> Response {
        let mut from = Reader(&message[4..]);
        Response {
            sender: from.number(),
            receiver: from.number(),
            ephemeral: from.take(),
            empty: from.take(),
        }
    }

    /// The message with its codes left zero.
    pub fn write(&self) -> [u8; Self::LEN] {
        join(&[
            &RESPONSE.to_le_bytes(),
            &self.sender.to_le_bytes(),
            &self.receiver.to_le_bytes(),
            &self.ephemeral,
            &self.empty,
        ])
    }
}

/// What a peer with too much to do answers instead of a handshake's next
/// message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    /// The index the refused message came with.
    pub receiver: u32,
    pub nonce: [u8; 24],
    pub cookie: [u8; 16 + TAG],
}

impl Cookie {
    pub const LEN: usize = 64;

    pub fn read(message: &[u8; Self::LEN]) -> Cookie {
        let mut from = Reader(&message[4..]);
        Cookie {
            receiver: from.number(),
            nonce: from.take(),
            cookie: from.take(),
        }
    }

    pub fn write(&self) -> [u8; Self::LEN] {
        join(&[
            &COOKIE.to_le_bytes(),
            &self.receiver.to_le_bytes(),
            &self.nonce,
            &self.cookie,
        ])
    }
}

/// The header of a sealed packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Data {
    /// The receiver's index of the key.
    pub receiver: u32,
    pub counter: u64,
}

impl Data {
    /// The header.
    pub const LEN: usize = 16;
    /// The header and an empty packet, which is a sign of life.
    pub const LEAST: usize = Self::LEN + TAG;

    pub fn read(header: &[u8; Self::LEN]) -> Data {
        let mut from = Reader(&header[4..]);
        Data {
            receiver: from.number(),
            counter: u64::from_le_bytes(from.take()),
        }
    }

    pub fn write(&self) -> [u8; Self::LEN] {
        join(&[
            &DATA.to_le_bytes(),
            &self.receiver.to_le_bytes(),
            &self.counter.to_le_bytes(),
        ])
    }
}

#[cfg(test)]
pub(crate) mod testing {
    /// The bytes that `digits` spell.
    pub fn hex<const N: usize>(digits: &str) -> [u8; N] {
        assert_eq!(digits.len(), 2 * N);
        core::array::from_fn(|at| u8::from_str_radix(&digits[2 * at..][..2], 16).unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_right_length_makes_a_message() {
        let kinds = |number: u32| {
            (0..2000).filter_map(move |len| Some((len, Kind::of(number.to_le_bytes(), len)?)))
        };
        assert!(kinds(1).eq([(148, Kind::Initiation)]));
        assert!(kinds(2).eq([(92, Kind::Response)]));
        assert!(kinds(3).eq([(64, Kind::Cookie)]));
        assert!(kinds(4).eq((32..2000).map(|len| (len, Kind::Data))));
        assert_eq!(kinds(0).chain(kinds(5)).chain(kinds(0x101)).count(), 0);
    }

    #[test]
    fn a_message_reads_as_it_was_written() {
        let bytes: [u8; 148] = core::array::from_fn(|at| at as u8);
        let written = Initiation::read(&bytes).write();
        assert_eq!(written[..4], [1, 0, 0, 0]);
        assert_eq!(written[4..116], bytes[4..116]);
        assert_eq!(written[116..], [0; MACS]);

        let written = Response::read(bytes[..92].try_into().unwrap()).write();
        assert_eq!(written[..4], [2, 0, 0, 0]);
        assert_eq!(written[4..60], bytes[4..60]);
        assert_eq!(written[60..], [0; MACS]);

        let written = Cookie::read(bytes[..64].try_into().unwrap()).write();
        assert_eq!(written[..4], [3, 0, 0, 0]);
        assert_eq!(written[4..], bytes[4..64]);

        let written = Data::read(bytes[..16].try_into().unwrap()).write();
        assert_eq!(written[..4], [4, 0, 0, 0]);
        assert_eq!(written[4..], bytes[4..16]);
    }
}
