//! XDR (RFC 4506): numbers in network order, and bytes with their length in
//! front, all of it in units of four bytes.

use alloc::vec::Vec;

use buffer::Bytes;

use crate::{Error, Result};

/// The size of a unit. Bytes that do not fill their last one have zeros
/// behind them.
pub const UNIT: usize = 4;

/// How many zeros follow `len` bytes.
pub const fn padding(len: usize) -> usize {
    len.wrapping_neg() % UNIT
}

/// Some bytes of a message, in the buffers that they arrived in.
#[derive(Clone, Copy, Debug)]
pub struct View<'a> {
    /// The first has at least one of them, if there are any.
    pieces: &'a [Bytes],
    /// Where they start in the first piece.
    start: usize,
    len: usize,
}

impl<'a> View<'a> {
    pub fn new(pieces: &'a [Bytes]) -> View<'a> {
        let len = pieces.iter().map(|piece| piece.len()).sum();
        View {
            pieces,
            start: 0,
            len,
        }
        .settled()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes in order, none of the slices empty.
    pub fn slices(&self) -> impl Iterator<Item = &'a [u8]> {
        let (mut start, mut left) = (self.start, self.len);
        self.pieces
            .iter()
            .map_while(move |piece| {
                if left == 0 {
                    return None;
                }
                let piece = &piece.as_slice()[start..];
                let slice = &piece[..piece.len().min(left)];
                start = 0;
                left -= slice.len();
                Some(slice)
            })
            .filter(|slice| !slice.is_empty())
    }

    /// Copies them to `out`, which is as long.
    pub fn copy_to(&self, mut out: &mut [u8]) {
        assert_eq!(out.len(), self.len);
        for slice in self.slices() {
            let (now, later) = out.split_at_mut(slice.len());
            now.copy_from_slice(slice);
            out = later;
        }
    }

    pub fn to_vec(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.try_reserve_exact(self.len)?;
        self.slices().for_each(|slice| out.extend_from_slice(slice));
        Ok(out)
    }

    /// Splits off the first `count` bytes, of which there are as many.
    pub fn split_front(&mut self, count: usize) -> View<'a> {
        let front = View {
            len: count,
            ..*self
        };
        self.start += count;
        self.len -= count;
        *self = self.settled();
        front
    }

    /// The same with `start` in the first piece.
    fn settled(mut self) -> View<'a> {
        while let Some((first, later)) = self.pieces.split_first() {
            if self.start < first.len() {
                break;
            }
            self.start -= first.len();
            self.pieces = later;
        }
        self
    }
}

/// Reads the values of a message one after the other.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    left: View<'a>,
}

impl<'a> Reader<'a> {
    pub fn new(pieces: &'a [Bytes]) -> Reader<'a> {
        View::new(pieces).into()
    }

    /// How many bytes are left.
    pub fn left(&self) -> usize {
        self.left.len()
    }

    /// The next `count` bytes, without a length in front or zeros behind.
    pub fn raw(&mut self, count: usize) -> Result<View<'a>> {
        if count > self.left.len() {
            return Err(Error::Garbled);
        }
        Ok(self.left.split_front(count))
    }

    fn word<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        let view = self.raw(N)?;
        // Most are in one piece.
        let first = view.pieces.first().map(|piece| piece.as_slice());
        match first.and_then(|piece| piece[view.start..].first_chunk()) {
            Some(word) => out = *word,
            None => view.copy_to(&mut out),
        }
        Ok(out)
    }

    pub fn u32(&mut self) -> Result<u32> {
        self.word().map(u32::from_be_bytes)
    }

    pub fn u64(&mut self) -> Result<u64> {
        self.word().map(u64::from_be_bytes)
    }

    pub fn i64(&mut self) -> Result<i64> {
        self.word().map(i64::from_be_bytes)
    }

    pub fn bool(&mut self) -> Result<bool> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Garbled),
        }
    }

    /// Bytes whose number both sides know.
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let bytes = self.word()?;
        self.raw(padding(N))?;
        Ok(bytes)
    }

    /// Bytes with their length, which is `most` at most.
    pub fn opaque(&mut self, most: usize) -> Result<View<'a>> {
        let len = self.u32()? as usize;
        if len > most {
            return Err(Error::Garbled);
        }
        let bytes = self.raw(len)?;
        self.raw(padding(len))?;
        Ok(bytes)
    }

    /// The length of a list whose items take `least` bytes each or more. It is
    /// no longer than what is left has room for, so `least` is not zero.
    pub fn count(&mut self, least: usize) -> Result<usize> {
        debug_assert!(least > 0);
        let count = self.u32()? as usize;
        match count.checked_mul(least) {
            Some(size) if size <= self.left() => Ok(count),
            _ => Err(Error::Garbled),
        }
    }

    /// Nothing may be left.
    pub fn finish(self) -> Result<()> {
        match self.left.is_empty() {
            true => Ok(()),
            false => Err(Error::Garbled),
        }
    }
}

impl<'a> From<View<'a>> for Reader<'a> {
    fn from(left: View<'a>) -> Reader<'a> {
        Reader { left }
    }
}

/// Puts a message together. Whether there was memory for all of it is asked
/// once, at the end.
#[derive(Debug, Default)]
pub struct Writer {
    bytes: Vec<u8>,
    data: Option<Data>,
    has_failed: bool,
}

/// Bytes that a message has but its writer does not: they stay where they are
/// until they are sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Data {
    /// How many of the writer's bytes come before.
    pub at: usize,
    pub len: usize,
}

impl Writer {
    pub fn new() -> Writer {
        Writer::default()
    }

    /// One that puts what it writes in `bytes`, and nothing else.
    pub fn reusing(mut bytes: Vec<u8>) -> Writer {
        bytes.clear();
        Writer {
            bytes,
            ..Writer::default()
        }
    }

    /// How long the message is so far, with the bytes that are elsewhere.
    pub fn len(&self) -> usize {
        self.bytes.len() + self.data.map_or(0, |data| data.len)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn raw(&mut self, bytes: &[u8]) {
        match self.bytes.try_reserve(bytes.len()) {
            Ok(()) => self.bytes.extend_from_slice(bytes),
            Err(_) => self.has_failed = true,
        }
    }

    pub fn u32(&mut self, value: u32) {
        self.raw(&value.to_be_bytes());
    }

    pub fn u64(&mut self, value: u64) {
        self.raw(&value.to_be_bytes());
    }

    pub fn i64(&mut self, value: i64) {
        self.raw(&value.to_be_bytes());
    }

    pub fn bool(&mut self, value: bool) {
        self.u32(value.into());
    }

    pub fn fixed(&mut self, bytes: &[u8]) {
        self.raw(bytes);
        self.raw(&[0; UNIT][..padding(bytes.len())]);
    }

    pub fn opaque(&mut self, bytes: &[u8]) {
        self.length(bytes.len());
        self.fixed(bytes);
    }

    /// `len` bytes that whoever sends the message puts in here. A message has
    /// them in one place at most.
    pub fn data(&mut self, len: usize) {
        debug_assert!(self.data.is_none());
        self.has_failed |= self.data.is_some();
        self.length(len);
        self.data = Some(Data {
            at: self.bytes.len(),
            len,
        });
        self.raw(&[0; UNIT][..padding(len)]);
    }

    /// The length of something. One that no message can have fails it.
    pub fn length(&mut self, len: usize) {
        self.has_failed |= len > u32::MAX as usize;
        self.u32(len as u32);
    }

    /// A number that is known later. Returns its place for [`Writer::fill`].
    pub fn later(&mut self) -> Place {
        let place = Place(self.bytes.len());
        self.u32(0);
        place
    }

    /// What is written so far, without the bytes that are elsewhere.
    pub fn written(&self) -> &[u8] {
        &self.bytes
    }

    /// Takes back all but the first `len` bytes. What is elsewhere stays.
    pub fn truncate(&mut self, len: usize) {
        self.bytes.truncate(len);
    }

    pub fn fill(&mut self, place: Place, value: u32) {
        if let Some(bytes) = self.bytes.get_mut(place.0..place.0 + UNIT) {
            bytes.copy_from_slice(&value.to_be_bytes());
        }
    }

    pub fn finish(self) -> Result<Written> {
        if self.has_failed {
            return Err(Error::NoMemory);
        }
        Ok(Written {
            bytes: self.bytes,
            data: self.data,
        })
    }
}

/// Where a number goes that was not known yet.
#[derive(Clone, Copy, Debug)]
pub struct Place(usize);

/// A message that is ready to go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub bytes: Vec<u8>,
    /// What goes in between.
    pub data: Option<Data>,
}

impl Written {
    /// The length of all of it.
    pub fn len(&self) -> usize {
        self.bytes.len() + self.data.map_or(0, |data| data.len)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// What goes before the data, and what goes after it.
    pub fn around(&self) -> (&[u8], &[u8]) {
        let at = self.data.map_or(self.bytes.len(), |data| data.at);
        self.bytes.split_at(at)
    }
}
