//! Reading and writing bytes of the packet.

use alloc::sync::Arc;

use abi::Errno;
use net::{netlink::AttributeWriter, wire::protocol};

use super::{need_length, Build, Expression, Keeps, Op};
use crate::{
    context::{fix, Context},
    data::{Reg, Registers, Verdict},
    ruleset::Table,
    wire::{Attrs, Put, Result},
};

/// From where an offset counts, `NFT_PAYLOAD_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    Link = 0,
    Network = 1,
    Transport = 2,
    /// Past the header of TCP or UDP.
    Inner = 3,
}

impl Base {
    fn parse(raw: u32) -> Result<Base> {
        Ok(match raw {
            0 => Base::Link,
            1 => Base::Network,
            2 => Base::Transport,
            3 => Base::Inner,
            _ => return Err(Errno::EOPNOTSUPP.into()),
        })
    }

    /// Where it is in the packet, for all but the link's header.
    #[inline]
    fn at(self, context: &Context) -> Option<usize> {
        match self {
            Base::Network => Some(0),
            Base::Transport if context.has_upper() => Some(context.datagram.upper),
            Base::Inner => {
                let (proto, upper) = context.upper()?;
                let header = match proto {
                    protocol::TCP => usize::from(upper.get(12)? >> 4) * 4,
                    protocol::UDP => 8,
                    _ => return None,
                };
                Some(context.datagram.upper + header)
            }
            _ => None,
        }
    }
}

mod attribute {
    pub const DESTINATION: u16 = 1;
    pub const BASE: u16 = 2;
    pub const OFFSET: u16 = 3;
    pub const LENGTH: u16 = 4;
    pub const SOURCE: u16 = 5;
    pub const CHECKSUM: u16 = 6;
    pub const CHECKSUM_OFFSET: u16 = 7;
    pub const CHECKSUM_FLAGS: u16 = 8;
}
use attribute::*;

#[derive(Clone, Copy, Debug)]
pub struct Payload {
    base: Base,
    offset: usize,
    length: usize,
    reg: Reg,
}

pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Arc<dyn Expression>> {
    let base = Base::parse(attrs.need32(BASE)?)?;
    let offset = attrs.need32(OFFSET)?;
    if offset > u16::MAX.into() {
        return crate::wire::blame(Errno::ERANGE, attrs.get(OFFSET));
    }
    let offset = offset as usize;
    let length = need_length(attrs, LENGTH)?;
    if attrs.has(SOURCE) {
        if attrs.has(DESTINATION) {
            return Err(Errno::EINVAL.into());
        }
        let checksum = attrs.be32(CHECKSUM)?.unwrap_or(0);
        let at = attrs.be32(CHECKSUM_OFFSET)?.unwrap_or(0) as usize;
        let flags = attrs.be32(CHECKSUM_FLAGS)?.unwrap_or(0);
        if checksum > INTERNET
            || flags & !PSEUDO != 0
            || (base == Base::Link && (checksum != 0 || flags != 0))
        {
            return Err(Errno::EOPNOTSUPP.into());
        }
        return Ok(Arc::new(Write {
            base,
            offset,
            length,
            reg: build.stored.load(attrs, SOURCE, length)?,
            checksum,
            at,
            flags,
        }));
    }
    Ok(Arc::new(Payload {
        base,
        offset,
        length,
        reg: build.stored.store(attrs, DESTINATION, length)?,
    }))
}

impl Payload {
    /// Byte offset from the network header, for a fixed network load.
    pub(crate) fn network_offset(&self) -> Option<usize> {
        (self.base == Base::Network).then_some(self.offset)
    }

    /// Reads the bytes to the front of `out`, which has room for them.
    #[inline]
    fn read(&self, context: &Context, out: &mut [u8]) -> bool {
        let Some(out) = out.get_mut(..self.length) else {
            return false;
        };
        if self.base == Base::Link {
            let from = self.offset..self.offset + self.length;
            let Some(bytes) = context
                .ethernet
                .as_deref()
                .and_then(|header| header.get(from))
            else {
                return false;
            };
            out.copy_from_slice(bytes);
            return true;
        }
        match self.base.at(context) {
            Some(at) => context.load(at + self.offset, out),
            None => false,
        }
    }

    pub fn length(&self) -> usize {
        self.length
    }

    /// The bytes, when there are at most 16 of them.
    #[inline]
    pub fn short(&self, context: &Context) -> Option<[u8; 16]> {
        let mut bytes = [0; 16];
        self.read(context, &mut bytes).then_some(bytes)
    }

    #[inline]
    pub fn load(&self, registers: &mut Registers, context: &Context) -> bool {
        let mut bytes = [0; crate::data::MOST_DATA];
        if !self.read(context, &mut bytes) {
            return false;
        }
        registers.put(self.reg, &bytes[..self.length.min(bytes.len())]);
        true
    }

    /// Whether `reg` holds just these bytes after it.
    pub fn fills(&self, reg: Reg, length: usize) -> bool {
        self.reg == reg && self.length == length && length <= 16
    }
}

impl Expression for Payload {
    fn name(&self) -> &'static str {
        "payload"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(DESTINATION, self.reg.raw());
        out.be32(BASE, self.base as u32);
        out.be32(OFFSET, self.offset as u32);
        out.be32(LENGTH, self.length as u32);
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        match self.load(registers, context) {
            true => Verdict::Continue,
            false => Verdict::Break,
        }
    }

    fn op(&self) -> Option<Op> {
        Some(Op::Payload(*self))
    }
}

/// `NFT_PAYLOAD_CSUM_INET`
const INTERNET: u32 = 1;
/// `NFT_PAYLOAD_L4CSUM_PSEUDOHDR`: the bytes count in the checksum of the
/// upper layer as well.
const PSEUDO: u32 = 1;

struct Write {
    base: Base,
    offset: usize,
    length: usize,
    reg: Reg,
    checksum: u32,
    at: usize,
    flags: u32,
}

impl Write {
    fn write_to(&self, registers: &Registers, context: &mut Context) -> Option<()> {
        if self.base == Base::Link {
            let header = context.ethernet.as_deref_mut()?;
            let target = header.get_mut(self.offset..self.offset + self.length)?;
            target.copy_from_slice(registers.value(self.reg, self.length).as_slice());
            return Some(());
        }
        let base = self.base.at(context)?;
        let at = base + self.offset;
        let end = at + self.length;
        let checksum = (self.checksum == INTERNET).then_some(base + self.at);
        let missing = context.datagram.packet.checksum == net::bytes::Checksum::Missing;
        let checksum = checksum.filter(|_| !(missing && self.base == Base::Transport));
        let last = checksum.map_or(end, |at| end.max(at + 2));
        if last > context.datagram.packet.len() {
            return None;
        }
        let upper = match self.flags & PSEUDO {
            0 => None,
            _ => context.upper_checksum(),
        };
        let optional = context.datagram.protocol == protocol::UDP;
        let new = registers.value(self.reg, self.length);
        let front = context.front_mut(last.max(upper.map_or(0, |(at, _)| at + 2)));
        // Both checksums count words from an even offset.
        let from = at & !1;
        let to = end.next_multiple_of(2).min(front.len());
        let mut before = [0; crate::data::MOST_DATA + 2];
        let mut after = before;
        let old = &mut before[..to - from];
        old.copy_from_slice(&front[from..to]);
        front[at..end].copy_from_slice(new.as_slice());
        let new = &mut after[..to - from];
        new.copy_from_slice(&front[from..to]);
        if let Some(checksum) = checksum {
            let optional = optional && self.base == Base::Transport;
            fix(front, checksum, old, new, optional);
        }
        if let Some((checksum, optional)) = upper {
            fix(front, checksum, old, new, optional);
        }
        context.refresh();
        Some(())
    }
}

impl Expression for Write {
    fn name(&self) -> &'static str {
        "payload"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(SOURCE, self.reg.raw());
        out.be32(BASE, self.base as u32);
        out.be32(OFFSET, self.offset as u32);
        out.be32(LENGTH, self.length as u32);
        out.be32(CHECKSUM, self.checksum);
        out.be32(CHECKSUM_OFFSET, self.at as u32);
        out.be32(CHECKSUM_FLAGS, self.flags);
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        match self.write_to(registers, context) {
            Some(()) => Verdict::Continue,
            None => Verdict::Break,
        }
    }
}
