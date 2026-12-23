//! ChaCha20-Poly1305 (RFC 8439), and with the longer nonce of XChaCha20.
//!
//! The key stream of packets is made in the CPU's vector registers, as
//! [`random::chacha`] does it. The rare messages with the longer nonce leave
//! it to the crate they come from.

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use poly1305::{universal_hash::UniversalHash, Poly1305};
use random::chacha::{stream_with, BLOCK, PASS};
use subtle::ConstantTimeEq;

use crate::Secret;

/// What a sealed text is longer than the text.
pub const TAG: usize = 16;

/// How much of the key stream is made at once: all that a packet takes on a
/// link of the usual size.
const PIECE: usize = 1536;
const _: () = assert!(PIECE.is_multiple_of(PASS) && PASS > BLOCK);

/// The key stream of one message, a piece at a time.
struct Stream<'a> {
    key: &'a Secret<32>,
    nonce: u64,
    /// The first block is no part of the stream: it has the key of the tag.
    tag: Poly1305,
    piece: [u8; PIECE],
}

impl<'a> Stream<'a> {
    /// That of a message of `length` bytes.
    fn new(key: &'a Secret<32>, nonce: u64, length: usize) -> Stream<'a> {
        let mut piece = [0; PIECE];
        make(key, nonce, 0, BLOCK + length, &mut piece);
        let key_of_tag: &[u8; 32] = piece.first_chunk().expect("a block");
        Stream {
            key,
            nonce,
            tag: Poly1305::new(key_of_tag.into()),
            piece,
        }
    }

    /// The tag of `text`, which is sealed, and of what is `beside` it.
    fn tag(&self, beside: &[u8], text: &[u8]) -> [u8; TAG] {
        let mut tag = self.tag.clone();
        tag.update_padded(beside);
        tag.update_padded(text);
        let mut lengths = [0; TAG];
        lengths[..8].copy_from_slice(&(beside.len() as u64).to_le_bytes());
        lengths[8..].copy_from_slice(&(text.len() as u64).to_le_bytes());
        tag.update(&[lengths.into()]);
        tag.finalize().into()
    }

    /// Seals or opens `text`.
    fn cross(&mut self, text: &mut [u8]) {
        let first = text.len().min(PIECE - BLOCK);
        let (first, rest) = text.split_at_mut(first);
        cross(first, &self.piece[BLOCK..]);
        for (nth, text) in (1..).zip(rest.chunks_mut(PIECE)) {
            let block = nth * (PIECE / BLOCK);
            make(self.key, self.nonce, block, text.len(), &mut self.piece);
            cross(text, &self.piece);
        }
    }
}

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        random::wipe(&mut self.piece);
    }
}

/// Makes a piece of a key stream from `block` on, or as much of it as `length`
/// bytes take.
fn make(key: &Secret<32>, nonce: u64, block: usize, length: usize, piece: &mut [u8; PIECE]) {
    let length = length.next_multiple_of(PASS).min(PIECE);
    stream_with(key, nonce, block as u64, &mut piece[..length]);
}

/// `text` xor the start of `stream`, eight bytes at a time.
fn cross(text: &mut [u8], stream: &[u8]) {
    let stream = &stream[..text.len()];
    let (text, last) = text.as_chunks_mut::<8>();
    let (stream, stream_last) = stream.as_chunks::<8>();
    for (text, stream) in text.iter_mut().zip(stream) {
        *text = (u64::from_ne_bytes(*text) ^ u64::from_ne_bytes(*stream)).to_ne_bytes();
    }
    for (text, stream) in last.iter_mut().zip(stream_last) {
        *text ^= stream;
    }
}

/// Seals the text in front of the last [`TAG`] bytes of `text`, which take
/// the tag.
pub fn seal(key: &Secret<32>, counter: u64, beside: &[u8], text: &mut [u8]) {
    let (text, tag) = text.split_last_chunk_mut().expect("no room for the tag");
    let mut stream = Stream::new(key, counter, text.len());
    stream.cross(text);
    *tag = stream.tag(beside, text);
}

/// The text of `sealed`, which it replaces, if who sealed it had `key`.
pub fn open<'a>(
    key: &Secret<32>,
    counter: u64,
    beside: &[u8],
    sealed: &'a mut [u8],
) -> Option<&'a mut [u8]> {
    let (text, tag) = sealed.split_last_chunk_mut::<TAG>()?;
    let mut stream = Stream::new(key, counter, text.len());
    if !bool::from(stream.tag(beside, text).ct_eq(tag)) {
        return None;
    }
    stream.cross(text);
    Some(text)
}

/// As [`seal`], with a nonce long enough to be a random one.
pub fn seal_random(key: &Secret<32>, nonce: &[u8; 24], beside: &[u8], text: &mut [u8]) {
    let (text, tag) = text.split_last_chunk_mut().expect("no room for the tag");
    *tag = XChaCha20Poly1305::new((&**key).into())
        .encrypt_inout_detached(nonce.into(), beside, text.into())
        .expect("a text of hundreds of gigabytes")
        .into();
}

/// Opens what [`seal_random`] sealed.
pub fn open_random<'a>(
    key: &Secret<32>,
    nonce: &[u8; 24],
    beside: &[u8],
    sealed: &'a mut [u8],
) -> Option<&'a mut [u8]> {
    let (text, tag) = sealed.split_last_chunk_mut::<TAG>()?;
    XChaCha20Poly1305::new((&**key).into())
        .decrypt_inout_detached(nonce.into(), beside, (&mut *text).into(), (&*tag).into())
        .ok()?;
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::ChaCha20Poly1305;
    use std::{vec, vec::Vec};

    /// What another implementation makes of `text`.
    fn sealed(key: &Secret<32>, counter: u64, beside: &[u8], text: &[u8]) -> Vec<u8> {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let mut sealed = text.to_vec();
        let tag = ChaCha20Poly1305::new((&**key).into())
            .encrypt_inout_detached((&nonce).into(), beside, sealed.as_mut_slice().into())
            .unwrap();
        sealed.extend_from_slice(&tag);
        sealed
    }

    #[test]
    fn it_is_the_same_as_that_of_others_at_any_length() {
        let key = Secret::with(|key| {
            for (at, byte) in key.iter_mut().enumerate() {
                *byte = (at as u8).wrapping_mul(29);
            }
        });
        let around = |at: usize| at - 70..at + 70;
        let lengths = (0..700).chain(around(PIECE)).chain(around(2 * PIECE));
        for length in lengths.chain([9000, 65_535]) {
            let text: Vec<u8> = (0..length).map(|at| (at * 7 % 251) as u8).collect();
            let beside = &text[..length.min(32)];
            let counter = 0x0102_0304_0506_0708u64.wrapping_mul(length as u64 + 1);
            let expected = sealed(&key, counter, beside, &text);
            let mut made = text.clone();
            made.extend_from_slice(&[0; TAG]);
            seal(&key, counter, beside, &mut made);
            assert!(made == expected, "{length} bytes sealed");
            let opened = open(&key, counter, beside, &mut made);
            assert!(
                opened.is_some_and(|opened| *opened == text),
                "{length} bytes opened"
            );
        }
    }

    #[test]
    fn what_somebody_changed_does_not_open_and_stays() {
        let key = Secret::with(|key| key.fill(9));
        let mut message = vec![5; 100 + TAG];
        seal(&key, 1, b"beside", &mut message);
        for at in 0..message.len() {
            message[at] ^= 1;
            let before = message.clone();
            assert!(open(&key, 1, b"beside", &mut message).is_none());
            assert_eq!(message, before);
            message[at] ^= 1;
        }
        assert!(open(&key, 2, b"beside", &mut message.clone()).is_none());
        assert!(open(&key, 1, b"besides", &mut message.clone()).is_none());
        assert!(open(&key, 1, b"beside", &mut message[..TAG - 1]).is_none());
        assert!(open(&key, 1, b"beside", &mut message).is_some());
    }

    /// `cargo test --release -p wireguard -- --ignored --nocapture speed`
    #[test]
    #[ignore = "a measurement"]
    fn speed() {
        let key = Secret::with(|key| key.fill(9));
        for length in [64, 512, 1440, 9000] {
            let mut message = vec![5; length + TAG];
            let start = std::time::Instant::now();
            let rounds = (200_000_000 / length) as u64;
            for counter in 0..rounds {
                seal(&key, counter, &[], &mut message);
            }
            let bytes = rounds as f64 * length as f64;
            let rate = bytes / start.elapsed().as_secs_f64() / f64::from(1 << 20);
            std::println!("{length} bytes: {rate:.0} MiB/s");
        }
    }
}
