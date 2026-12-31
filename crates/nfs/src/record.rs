//! Records in a stream (RFC 5531, section 11). Each goes in fragments, which
//! have their length in front with a bit that says whether it is the last.

use alloc::vec::Vec;

use buffer::{Buffer, Bytes};

use crate::{
    xdr::{Place, Reader, Writer, Written, UNIT},
    Error, Result,
};

/// In the length of a fragment: it is the last of its record.
const LAST: u32 = 1 << 31;
/// More fragments than servers cut a record into. One that sends empty ones
/// without end would keep a connection busy for nothing.
const MOST_FRAGMENTS: usize = 1024;
/// How many pieces a record may be in, whatever their size.
const FREE_PIECES: usize = 64;
/// Past those, shorter ones are copied into buffers of [`GATHERED`] bytes. A
/// short one keeps all of the buffer that it arrived in, so many of them would
/// take far more memory than the record has bytes.
const SHORT: usize = 1024;
const GATHERED: usize = 4000;

/// Begins a message that goes in one fragment. [`end`] takes the place.
pub fn begin(writer: &mut Writer) -> Place {
    writer.later()
}

/// Ends a message that began at the start of `writer`.
pub fn end(mut writer: Writer, place: Place) -> Result<Written> {
    // Not even the length is there if there was no memory for it.
    let head = last_fragment(writer.len()).ok_or(Error::NoMemory)?;
    writer.fill(place, head);
    writer.finish()
}

/// What goes in front of a message of one fragment. `len` counts that, too.
/// `None` if a fragment cannot be as long.
pub fn last_fragment(len: usize) -> Option<u32> {
    let len = u32::try_from(len.checked_sub(UNIT)?).ok()?;
    (len & LAST == 0).then_some(len | LAST)
}

/// A whole record, in the buffers that it arrived in.
#[derive(Debug, Default)]
pub struct Record {
    pieces: Vec<Bytes>,
    len: usize,
}

impl Record {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn pieces(&self) -> &[Bytes] {
        &self.pieces
    }

    pub fn reader(&self) -> Reader<'_> {
        Reader::new(&self.pieces)
    }

    fn push(&mut self, piece: Bytes) -> Result<()> {
        self.len += piece.len();
        if self.pieces.len() >= FREE_PIECES && piece.len() < SHORT {
            return self.gather(&piece);
        }
        self.pieces.try_reserve(1)?;
        self.pieces.push(piece);
        Ok(())
    }

    /// Copies a short piece behind the others.
    fn gather(&mut self, piece: &[u8]) -> Result<()> {
        // Only a buffer from here has room behind the last piece.
        let done = self.pieces.last_mut().map_or(0, |last| last.append(piece));
        let rest = &piece[done..];
        if rest.is_empty() {
            return Ok(());
        }
        self.pieces.try_reserve(1)?;
        let mut buffer = Buffer::try_new(GATHERED).ok_or(Error::NoMemory)?;
        buffer.extend(rest);
        self.pieces.push(buffer.freeze());
        Ok(())
    }
}

/// Finds the records in what arrives on a connection. After an error nothing
/// that follows makes sense, and the connection has to end.
#[derive(Debug, Default)]
pub struct Records {
    record: Record,
    /// The part of the next fragment's length that has arrived.
    head: [u8; UNIT],
    head_len: usize,
    fragments: usize,
    /// What the fragment under way still lacks. `None` between two.
    left: Option<usize>,
    is_last: bool,
}

impl Records {
    pub fn new() -> Records {
        Records::default()
    }

    /// Whether a record has begun and not ended.
    pub fn is_amid(&self) -> bool {
        self.head_len > 0 || self.fragments > 0
    }

    /// How many bytes have to come at least before there can be a record. No more
    /// than one is sure between two fragments.
    pub fn lacks(&self) -> usize {
        self.left.unwrap_or(1)
    }

    /// Hands out bytes after which another one is where this one is: those of the
    /// record that has not ended, in as few fragments as there can be.
    pub fn begun(&self, mut each: impl FnMut(&[u8])) {
        if self.fragments > 0 {
            let last = if self.is_last { LAST } else { 0 };
            // Of the fragment under way, all goes in one with those before.
            let head = match self.left {
                Some(left) => (self.record.len + left) as u32 | last,
                None => self.record.len as u32,
            };
            each(&head.to_be_bytes());
            self.record.pieces.iter().for_each(|piece| each(piece));
        }
        each(&self.head[..self.head_len]);
    }

    /// Takes bytes off the front of `piece`, up to the end of a record if there
    /// is one, which is returned. A record of more than `most` bytes is an
    /// error as soon as it says so.
    pub fn take(&mut self, piece: &mut Bytes, most: usize) -> Result<Option<Record>> {
        loop {
            let left = match self.left {
                Some(left) => left,
                None => match self.begin_fragment(piece, most)? {
                    Some(left) => left,
                    None => return Ok(None),
                },
            };
            let count = left.min(piece.len());
            if count > 0 {
                self.record.push(piece.slice(0..count))?;
                piece.advance(count);
            }
            if count < left {
                self.left = Some(left - count);
                return Ok(None);
            }
            self.left = None;
            if self.is_last {
                self.fragments = 0;
                return Ok(Some(core::mem::take(&mut self.record)));
            }
        }
    }

    /// Reads the length of a fragment. `None` if not all of it is there.
    fn begin_fragment(&mut self, piece: &mut Bytes, most: usize) -> Result<Option<usize>> {
        let count = (UNIT - self.head_len).min(piece.len());
        self.head[self.head_len..self.head_len + count].copy_from_slice(&piece[..count]);
        self.head_len += count;
        piece.advance(count);
        if self.head_len < UNIT {
            return Ok(None);
        }
        self.head_len = 0;
        self.fragments += 1;
        let head = u32::from_be_bytes(self.head);
        self.is_last = head & LAST != 0;
        let len = (head & !LAST) as usize;
        if len > most.saturating_sub(self.record.len) || self.fragments > MOST_FRAGMENTS {
            return Err(Error::Garbled);
        }
        self.left = Some(len);
        Ok(self.left)
    }
}
