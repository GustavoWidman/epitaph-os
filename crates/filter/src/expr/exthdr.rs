//! Extension headers of IPv6, and options of IPv4 and TCP.

use abi::Errno;
use net::{netlink::AttributeWriter, wire::protocol};

use super::{Build, Expression};
use crate::{
    context::{find_extension, fix, Context},
    data::{Reg, Registers, Value, Verdict, MOST_DATA},
    ruleset::Table,
    wire::{Attrs, Put, Result},
};

/// `NFT_EXTHDR_OP_*`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Of {
    V6 = 0,
    Tcp = 1,
    V4 = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Load(Reg),
    /// Stores whether it is there.
    Present(Reg),
    Write(Reg),
    /// Puts padding in its place.
    Strip,
}

pub struct Exthdr {
    of: Of,
    kind: u8,
    offset: usize,
    length: usize,
    action: Action,
}

const END: u8 = 0;
const PADDING: u8 = 1;
/// The maximum segment size, which only ever gets smaller.
const SEGMENT_SIZE: u8 = 2;

impl Exthdr {
    const DESTINATION: u16 = 1;
    const KIND: u16 = 2;
    const OFFSET: u16 = 3;
    const LENGTH: u16 = 4;
    const FLAGS: u16 = 5;
    const OF: u16 = 6;
    const SOURCE: u16 = 7;
    const PRESENT: u32 = 1;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Exthdr> {
        let of = match attrs.be32(Self::OF)?.unwrap_or(0) {
            0 => Of::V6,
            1 => Of::Tcp,
            2 => Of::V4,
            _ => return Err(Errno::EOPNOTSUPP.into()),
        };
        let kind = attrs.u8(Self::KIND)?.ok_or(Errno::EINVAL)?;
        let number = |kind: u16| -> Result<usize> {
            match attrs.be32(kind)?.unwrap_or(0) {
                value if value > 255 => Err(Errno::ERANGE.into()),
                value => Ok(value as usize),
            }
        };
        let (offset, length) = (number(Self::OFFSET)?, number(Self::LENGTH)?);
        let flags = attrs.be32(Self::FLAGS)?.unwrap_or(0);
        if flags & !Self::PRESENT != 0 {
            return Err(Errno::EINVAL.into());
        }
        let action = if attrs.has(Self::SOURCE) {
            if attrs.has(Self::DESTINATION) || flags != 0 {
                return Err(Errno::EINVAL.into());
            }
            if of != Of::Tcp || !matches!(length, 2 | 4) {
                return Err(Errno::EOPNOTSUPP.into());
            }
            Action::Write(build.stored.load(attrs, Self::SOURCE, length)?)
        } else if attrs.has(Self::DESTINATION) {
            match flags {
                0 => Action::Load(build.stored.store(attrs, Self::DESTINATION, length)?),
                _ => Action::Present(build.stored.store(
                    attrs,
                    Self::DESTINATION,
                    length.max(1),
                )?),
            }
        } else if of == Of::Tcp {
            Action::Strip
        } else {
            return Err(Errno::EOPNOTSUPP.into());
        };
        Ok(Exthdr {
            of,
            kind,
            offset,
            length,
            action,
        })
    }

    /// Where it starts in the packet, and its length if it says so itself.
    fn find(&self, context: &Context) -> Option<(usize, usize)> {
        match self.of {
            Of::V6 => {
                if !context.is_v6() {
                    return None;
                }
                let at = find_extension(context.datagram.packet.front(), self.kind)?;
                Some((at, usize::MAX))
            }
            Of::V4 => {
                let front = context.is_v4().then(|| context.datagram.packet.front())?;
                let header = front.get(20..context.datagram.upper)?;
                let (at, length) = option(header, self.kind)?;
                Some((20 + at, length))
            }
            Of::Tcp => {
                let (proto, upper) = context.upper()?;
                let header = usize::from(upper.get(12)? >> 4) * 4;
                if proto != protocol::TCP {
                    return None;
                }
                let (at, length) = option(upper.get(20..header)?, self.kind)?;
                Some((context.datagram.upper + 20 + at, length))
            }
        }
    }

    /// Makes the largest segment that a SYN asks for no larger than `size`.
    pub fn limit_segments(context: &mut Context, size: Value) {
        let Ok(Some(reg)) = Reg::parse(1) else {
            return;
        };
        let option = Exthdr {
            of: Of::Tcp,
            kind: SEGMENT_SIZE,
            offset: 2,
            length: 2,
            action: Action::Write(reg),
        };
        let _ = option.change(context, Some(size));
    }

    fn change(&self, context: &mut Context, new: Option<Value>) -> Option<()> {
        let (at, size) = self.find(context)?;
        let mut start = at + self.offset;
        let mut length = self.length;
        let padding = [PADDING; 40];
        let new = match &new {
            Some(new) => new.as_slice(),
            None => {
                (start, length) = (at, size);
                padding.get(..size)?
            }
        };
        if start + length > at + size {
            return None;
        }
        let checksum = context.upper_checksum();
        let front = context.front_mut(start + length);
        let mut old = [0; 40];
        let old = old.get_mut(..length)?;
        old.copy_from_slice(&front[start..start + length]);
        if self.kind == SEGMENT_SIZE && self.offset == 2 && length == 2 && &*old <= new {
            return Some(());
        }
        // The words of the checksum start at even bytes.
        let from = start & !1;
        let to = (start + length).next_multiple_of(2).min(front.len());
        let mut before = [0; 42];
        before[..to - from].copy_from_slice(&front[from..to]);
        front[start..start + length].copy_from_slice(new);
        let mut after = [0; 42];
        after[..to - from].copy_from_slice(&front[from..to]);
        if let Some((checksum, optional)) = checksum {
            fix(
                front,
                checksum,
                &before[..to - from],
                &after[..to - from],
                optional,
            );
        }
        Some(())
    }
}

/// Where the option of a kind starts in `options`, and its length.
pub fn option(options: &[u8], wanted: u8) -> Option<(usize, usize)> {
    let mut at = 0;
    while at < options.len() {
        let length = match options[at] {
            END => return None,
            PADDING => 1,
            _ => usize::from(*options.get(at + 1)?),
        };
        if length == 0 || length == 1 && options[at] != PADDING || at + length > options.len() {
            return None;
        }
        if options[at] == wanted {
            return Some((at, length));
        }
        at += length;
    }
    None
}

impl Expression for Exthdr {
    fn name(&self) -> &'static str {
        "exthdr"
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        let flags = match self.action {
            Action::Present(_) => Self::PRESENT,
            _ => 0,
        };
        match self.action {
            Action::Load(reg) | Action::Present(reg) => {
                out.be32(Self::DESTINATION, reg.raw());
            }
            Action::Write(reg) => out.be32(Self::SOURCE, reg.raw()),
            Action::Strip => {}
        }
        out.u8(Self::KIND, self.kind);
        out.be32(Self::OFFSET, self.offset as u32);
        out.be32(Self::LENGTH, self.length as u32);
        out.be32(Self::FLAGS, flags);
        out.be32(Self::OF, self.of as u32);
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        match self.action {
            Action::Present(reg) => {
                let there = self.find(context).is_some();
                registers.set(reg, there.into());
            }
            Action::Load(reg) => {
                let Some((at, size)) = self.find(context) else {
                    return Verdict::Break;
                };
                let mut bytes = [0; MOST_DATA];
                let fits = self.offset + self.length <= size && self.length <= MOST_DATA;
                if !fits || !context.load(at + self.offset, &mut bytes[..self.length]) {
                    return Verdict::Break;
                }
                registers.put(reg, &bytes[..self.length]);
            }
            Action::Write(reg) => {
                let new = registers.value(reg, self.length);
                if self.change(context, Some(new)).is_none() {
                    return Verdict::Break;
                }
            }
            Action::Strip => {
                let _ = self.change(context, None);
            }
        }
        Verdict::Continue
    }
}
