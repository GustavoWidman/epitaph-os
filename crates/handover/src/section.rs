//! The frame around each object: a kind, a version and a length.

use core::fmt;

use crate::{
    wire::{Field, Input, Output},
    Error, Why,
};

/// A kernel that does not know the kind of section must not go on without it.
/// One without this flag is left out, so it holds only what no program can
/// notice.
const REQUIRED: u16 = 1;

/// How many versions before the present one a kernel reads.
const OLDER: u16 = 2;

/// The most bytes of an object. They are in one piece of memory while they
/// are written, and what is read from them may be. The next kernel reads when
/// there is no way back, so it must not need a piece that is hard to find.
pub const MOST_BYTES: usize = 1 << 20;

pub(crate) const TOO_LONG: Why = Why::Value("longer than a section may be");

/// An object with a section of its own.
pub trait Section: Field {
    const KIND: u32;
    const NAME: &'static str;
    /// Goes up when the bytes change, and at no other time.
    const VERSION: u16;

    /// Reads an older version, and gives what it did not have the value that
    /// says so.
    fn older(version: u16, _input: &mut Input<'_>) -> Result<Self, Why> {
        Err(Why::Version(version.into()))
    }

    const READS: Reads = Reads {
        kind: Self::KIND,
        name: Self::NAME,
        oldest: match Self::VERSION > OLDER {
            true => Self::VERSION - OLDER,
            false => 1,
        },
        newest: Self::VERSION,
    };
}

/// The versions of a section that this kernel reads. It writes the newest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reads {
    pub kind: u32,
    pub name: &'static str,
    pub oldest: u16,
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
            body: Output::default(),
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
        head[4..6].copy_from_slice(&T::VERSION.to_le_bytes());
        head[6..8].copy_from_slice(&REQUIRED.to_le_bytes());
        head[8..].copy_from_slice(&(self.body.bytes().len() as u64).to_le_bytes());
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

crate::wire::fields! {
    pub struct Head {
        pub kind: u32,
        pub version: u16,
        pub flags: u16,
        pub len: u64,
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
    pub fn next(record: &mut Input<'a>) -> Result<Self, Error> {
        Self::take(record).map_err(|why| why.of("a section's head"))
    }

    fn take(record: &mut Input<'a>) -> Result<Self, Why> {
        let head = Head::get(record)?;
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

    pub fn read<T: Section>(self) -> Result<T, Error> {
        self.whole().map_err(|why| why.of(T::NAME))
    }

    fn whole<T: Section>(mut self) -> Result<T, Why> {
        if !self.is_required {
            return Err(Why::Value("not marked as required"));
        }
        let section = match self.version {
            version if version == T::VERSION => T::get(&mut self.body)?,
            version if (T::READS.oldest..T::VERSION).contains(&version) => {
                T::older(version, &mut self.body)?
            }
            version => return Err(Why::Version(version.into())),
        };
        match self.body.is_empty() {
            true => Ok(section),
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
