//! The frame around each object: a kind, a version and a length.

use alloc::vec::Vec;
use core::fmt;

use crate::{
    wire::{Field, Input, Output, Passing},
    Error, Why,
};

/// A kernel that does not know the kind of section must not go on without it.
/// One without this flag is left out, so it holds only what no program can
/// notice.
const REQUIRED: u16 = 1;

/// The most bytes of an object. They are in one piece of memory while they
/// are written, and what is read from them may be. The next kernel reads when
/// there is no way back, so it must not need a piece that is hard to find.
pub const MOST_BYTES: usize = 1 << 20;

pub(crate) const TOO_LONG: Why = Why::Value("longer than a section may be");

/// An object with a section of its own.
pub trait Section: Field + PartialEq {
    const KIND: u32;
    const NAME: &'static str;
    /// Goes up when the bytes change, or when they may say what a kernel that
    /// reads the version before refuses or takes for something else. At no
    /// other time.
    const VERSION: u16;
    /// The first version that [`Section::older`] reads, if it reads any.
    const OLDEST: u16 = Self::VERSION;
    /// The least that [`Section::version`] gives.
    const WRITTEN: u16 = Self::VERSION;

    /// The version that this object needs. One that says nothing which is new has
    /// an older version, if the bytes are the same, so that older kernels take it.
    fn version(&self) -> u16 {
        Self::VERSION
    }

    /// Reads an older version, and gives what it did not have the value that
    /// says so.
    fn older(version: u16, _input: &mut Input<'_>) -> Result<Self, Why> {
        Err(Why::Version(version.into()))
    }

    const READS: Reads = Reads {
        kind: Self::KIND,
        name: Self::NAME,
        oldest: Self::OLDEST,
        written: Self::WRITTEN,
        newest: Self::VERSION,
    };
}

/// The versions of a section that this kernel reads. It writes those from
/// `written` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reads {
    pub kind: u32,
    pub name: &'static str,
    pub oldest: u16,
    pub written: u16,
    pub newest: u16,
}

/// Where a record goes, piece by piece.
pub trait Sink {
    fn add(&mut self, bytes: &[u8]) -> Result<(), Why>;
}

/// What a kernel must know to find a record whole.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sum {
    pub len: u64,
    /// The CRC-32C of all its bytes.
    pub checksum: u32,
}

impl Sum {
    pub fn of(bytes: &[u8]) -> Self {
        let mut sum = Self::default();
        sum.add(bytes);
        sum
    }

    pub fn add(&mut self, bytes: &[u8]) {
        self.len += bytes.len() as u64;
        self.checksum = !checksum::crc32c(!self.checksum, bytes);
    }
}

/// Writes one section after the other.
pub struct Writer<S> {
    sink: S,
    sum: Sum,
    body: Output,
}

impl<S: Sink> Writer<S> {
    pub fn new(sink: S) -> Self {
        Self {
            sink,
            sum: Sum::default(),
            body: Output::new(),
        }
    }

    /// Adds a section, which may only name objects in those before it.
    pub fn add<T: Section>(&mut self, section: &T) -> Result<(), Error> {
        self.frame(section).map_err(|why| why.of(T::NAME))
    }

    fn frame<T: Section>(&mut self, section: &T) -> Result<(), Why> {
        self.body.clear();
        section.put(&mut self.body)?;
        let mut head = [0; Head::LEAST];
        head[0..4].copy_from_slice(&T::KIND.to_le_bytes());
        head[4..6].copy_from_slice(&section.version().to_le_bytes());
        head[6..8].copy_from_slice(&REQUIRED.to_le_bytes());
        head[8..].copy_from_slice(&(self.body.len() as u64).to_le_bytes());
        for bytes in [&head[..], self.body.bytes()] {
            self.sink.add(bytes)?;
            self.sum.add(bytes);
        }
        Ok(())
    }

    pub fn finish(self) -> (S, Sum) {
        (self.sink, self.sum)
    }
}

/// How many bytes `section` takes in a record.
pub(crate) fn len_of<T: Section>(section: &T) -> Result<u64, Error> {
    let mut body = Output::default();
    section.put(&mut body).map_err(|why| why.of(T::NAME))?;
    Ok((Head::LEAST + body.len()) as u64)
}

crate::wire::fields! {
    pub struct Head {
        pub kind: u32,
        pub version: u16,
        pub flags: u16,
        pub len: u64,
    }
}

/// The bytes of a record that are yet to read, in the pieces of memory that
/// they are in.
pub struct Source<'a, I> {
    pieces: I,
    piece: &'a [u8],
    /// The part that was read last, if it is in more than one of them.
    joined: Passing,
}

impl<'a, I: Iterator<Item = &'a [u8]>> Source<'a, I> {
    pub fn new(pieces: I) -> Self {
        Self {
            pieces,
            piece: &[],
            joined: Passing::default(),
        }
    }

    /// Whether there are no more bytes.
    pub fn is_at_end(&mut self) -> bool {
        while self.piece.is_empty() {
            let Some(piece) = self.pieces.next() else {
                return true;
            };
            self.piece = piece;
        }
        false
    }

    fn take(&mut self, len: usize) -> Result<&[u8], Why> {
        if len != 0 && self.is_at_end() {
            return Err(Why::CutOff);
        }
        if let Some((taken, rest)) = self.piece.split_at_checked(len) {
            self.piece = rest;
            return Ok(taken);
        }
        self.joined.clear();
        loop {
            let read = self.joined.bytes().len();
            if read == len {
                return Ok(self.joined.bytes());
            }
            if self.is_at_end() {
                return Err(Why::CutOff);
            }
            let count = self.piece.len().min(len - read);
            let (part, rest) = self.piece.split_at(count);
            // At most twice what is there, whatever the length says, and never
            // more than that.
            let more = read.max(count).min(len - read);
            self.joined.add(part, more)?;
            self.piece = rest;
        }
    }
}

/// One section of a record, whose body nobody has read yet.
pub struct Found<'a> {
    pub kind: u32,
    version: u16,
    is_required: bool,
    body: Input<'a>,
}

impl<'a> Found<'a> {
    /// Takes the next section off `record`.
    pub fn next<'b>(
        record: &'a mut Source<'b, impl Iterator<Item = &'b [u8]>>,
    ) -> Result<Self, Error> {
        Self::take(record).map_err(|why| why.of("a section's head"))
    }

    fn take<'b>(record: &'a mut Source<'b, impl Iterator<Item = &'b [u8]>>) -> Result<Self, Why> {
        let head = Head::get(&mut Input::new(record.take(Head::LEAST)?))?;
        if head.flags & !REQUIRED != 0 {
            return Err(Why::Value("unknown flags"));
        }
        let len = usize::try_from(head.len).map_err(|_| TOO_LONG)?;
        if len > MOST_BYTES {
            return Err(TOO_LONG);
        }
        Ok(Self {
            kind: head.kind,
            version: head.version,
            is_required: head.flags & REQUIRED != 0,
            body: Input::new(record.take(len)?),
        })
    }

    /// Reads the section into `list`, as an object may be large and those who
    /// read have little on the stack. If it has more than an object, that is in
    /// the list and the section is refused.
    pub fn read_into<T: Section>(self, list: &mut Vec<T>) -> Result<(), Error> {
        self.add_to(list).map_err(|why| why.of(T::NAME))
    }

    /// Never inlined, or whoever reads any kind has room on its stack for one of
    /// each.
    #[inline(never)]
    fn add_to<T: Section>(mut self, list: &mut Vec<T>) -> Result<(), Why> {
        if !self.is_required {
            return Err(Why::Value("not marked as required"));
        }
        list.try_reserve(1).map_err(|_| Why::NoMemory)?;
        list.push(match self.version {
            version if version == T::VERSION => T::get(&mut self.body)?,
            version if (T::READS.oldest..T::VERSION).contains(&version) => {
                T::older(version, &mut self.body)?
            }
            version => return Err(Why::Version(version.into())),
        });
        match self.body.is_empty() {
            true => Ok(()),
            false => Err(Why::Rest),
        }
    }

    /// Goes on without a section of a kind that this kernel does not know,
    /// if it may.
    pub fn skip(self) -> Result<(), Error> {
        match self.is_required {
            true => Err(Why::Kind(self.kind).of("a section's head")),
            false => Ok(()),
        }
    }
}

impl fmt::Display for Reads {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} to {}", self.name, self.oldest, self.newest)
    }
}
