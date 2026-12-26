//! The attributes of nfnetlink messages, whose numbers are big-endian, and
//! why a request is refused.

use alloc::{boxed::Box, vec::Vec};

use abi::Errno;
use net::netlink::{AttributeWriter, Attributes, Body, Header, Room, Writer};

/// Why a request fails: the error, the attribute it is about and more of it
/// for a person to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    pub errno: Errno,
    /// Where the value of that attribute lies in memory, from which
    /// [`Refused::offset`] makes its place in the message.
    at: Option<usize>,
    pub why: Option<&'static str>,
}

pub type Result<T> = core::result::Result<T, Refused>;

impl From<Errno> for Refused {
    fn from(errno: Errno) -> Refused {
        Refused {
            errno,
            at: None,
            why: None,
        }
    }
}

impl Refused {
    /// Blames the attribute with `value`, unless one is blamed already.
    pub fn at(mut self, value: Option<&[u8]>) -> Refused {
        if self.at.is_none() {
            self.at = value.map(|value| value.as_ptr() as usize);
        }
        self
    }

    /// Where the header of the attribute starts in `message`, which it is
    /// part of.
    pub fn offset(&self, message: &[u8]) -> Option<u32> {
        let at = self
            .at?
            .checked_sub(message.as_ptr() as usize)?
            .checked_sub(net::netlink::ATTRIBUTE)?;
        (at < message.len()).then_some(at as u32)
    }
}

/// Fails with `errno` for the attribute with `value`.
pub fn blame<T>(errno: Errno, value: Option<&[u8]>) -> Result<T> {
    Err(Refused::from(errno).at(value))
}

/// `struct nfgenmsg`, the fixed body of every nfnetlink message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Generic {
    pub family: u8,
    pub version: u8,
    /// Big-endian in the message.
    pub resource: u16,
}

impl Body for Generic {
    const LEN: usize = 4;

    fn parse(bytes: &[u8]) -> Generic {
        Generic {
            family: bytes[0],
            version: bytes[1],
            resource: u16::from_be_bytes([bytes[2], bytes[3]]),
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.family, self.version]);
        out.extend(self.resource.to_be_bytes());
    }
}

/// The attributes of a message or of one of its attributes.
#[derive(Clone, Copy, Debug)]
pub struct Attrs<'a>(Attributes<'a>);

impl<'a> Attrs<'a> {
    pub fn new(bytes: &'a [u8]) -> Attrs<'a> {
        Attrs(Attributes::new(bytes))
    }

    pub fn get(&self, kind: u16) -> Option<&'a [u8]> {
        self.0.get(kind)
    }

    pub fn has(&self, kind: u16) -> bool {
        self.get(kind).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = (u16, &'a [u8])> {
        self.0.iter()
    }

    pub fn nested(&self, kind: u16) -> Option<Attrs<'a>> {
        self.get(kind).map(Attrs::new)
    }

    fn array<const N: usize>(&self, kind: u16) -> Result<Option<[u8; N]>> {
        match self.get(kind) {
            None => Ok(None),
            Some(value) => match value.first_chunk() {
                Some(bytes) => Ok(Some(*bytes)),
                None => blame(Errno::ERANGE, Some(value)),
            },
        }
    }

    pub fn u8(&self, kind: u16) -> Result<Option<u8>> {
        Ok(self.array::<1>(kind)?.map(|[byte]| byte))
    }

    pub fn be16(&self, kind: u16) -> Result<Option<u16>> {
        Ok(self.array(kind)?.map(u16::from_be_bytes))
    }

    pub fn be32(&self, kind: u16) -> Result<Option<u32>> {
        Ok(self.array(kind)?.map(u32::from_be_bytes))
    }

    pub fn be64(&self, kind: u16) -> Result<Option<u64>> {
        Ok(self.array(kind)?.map(u64::from_be_bytes))
    }

    /// Two numbers in one attribute.
    pub fn words64(&self, kind: u16) -> Result<Option<[u64; 2]>> {
        let Some(both) = self.array::<16>(kind)? else {
            return Ok(None);
        };
        let (words, _) = both.as_chunks();
        Ok(Some([words[0], words[1]].map(u64::from_be_bytes)))
    }

    /// A number that the request cannot do without.
    pub fn need32(&self, kind: u16) -> Result<u32> {
        self.be32(kind)?.ok_or(Errno::EINVAL.into())
    }

    /// A string of at most `most` bytes with the zero that may end it.
    pub fn string(&self, kind: u16, most: usize) -> Result<Option<&'a [u8]>> {
        let Some(value) = self.get(kind) else {
            return Ok(None);
        };
        let text = value.split(|&byte| byte == 0).next().unwrap_or(value);
        if text.len() >= most {
            return blame(Errno::ERANGE, Some(value));
        }
        Ok(Some(text))
    }
}

/// Adds attributes with big-endian numbers.
pub trait Put {
    fn be16(&mut self, kind: u16, value: u16);
    fn be32(&mut self, kind: u16, value: u32);
    fn be64(&mut self, kind: u16, value: u64);
    fn words64(&mut self, kind: u16, values: &[u64; 2]);
}

impl Put for AttributeWriter<'_> {
    fn be16(&mut self, kind: u16, value: u16) {
        self.bytes(kind, &value.to_be_bytes());
    }

    fn be32(&mut self, kind: u16, value: u32) {
        self.bytes(kind, &value.to_be_bytes());
    }

    fn be64(&mut self, kind: u16, value: u64) {
        self.bytes(kind, &value.to_be_bytes());
    }

    fn words64(&mut self, kind: u16, values: &[u64; 2]) {
        let mut bytes = [0; 16];
        for (bytes, value) in bytes.as_chunks_mut().0.iter_mut().zip(values) {
            *bytes = value.to_be_bytes();
        }
        self.bytes(kind, &bytes);
    }
}

/// `NLA_F_NESTED`, which newer messages set on an attribute of attributes.
pub const NESTED: u16 = 0x8000;

/// Writes the messages of a dump that fit, of what there is in `S` by then.
/// It is true when all are written, and fails when what it is about is gone.
pub type Fill<S> =
    Box<dyn FnMut(&S, &mut Writer, Header) -> core::result::Result<bool, Errno> + Send>;

/// What answers a request about an `S`.
pub enum Answer<S = ()> {
    /// Only an acknowledgment, if it was asked for.
    Done,
    /// One message, then that.
    Reply(Vec<u8>),
    /// Several, which a message of their own ends.
    Dump(Header, Fill<S>),
}

/// The type of a message: the part of netfilter it is for, and what it
/// means there.
pub const fn message_type(subsystem: u8, kind: u8) -> u16 {
    (subsystem as u16) << 8 | kind as u16
}

/// Who asks: what its answers need.
#[derive(Clone, Copy, Debug)]
pub struct Asker {
    pub port: u32,
    pub pid: u32,
    /// The name of the program, which `NFTA_GEN_PROC_NAME` tells.
    pub name: [u8; 16],
}
