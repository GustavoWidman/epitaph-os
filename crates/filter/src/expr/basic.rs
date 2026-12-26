//! Expressions on the registers alone.

use abi::Errno;
use net::netlink::AttributeWriter;

use super::{need_length, need_value, Build, Expression, Keeps, Op, Use};
use crate::{
    context::Context,
    data::{write_value, Data, Reg, Registers, Value, Verdict},
    ruleset::Table,
    wire::{Attrs, Put, Result},
};

/// Stores a value, or ends the rule with a verdict.
pub struct Immediate {
    reg: Option<Reg>,
    data: Data,
}

impl Immediate {
    const REGISTER: u16 = 1;
    const DATA: u16 = 2;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Immediate> {
        let raw = attrs.need32(Self::REGISTER)?;
        let data = attrs.nested(Self::DATA).ok_or(Errno::EINVAL)?;
        let data = Data::parse(&data, &build.batch.chains(build.table))
            .map_err(|refused| refused.at(attrs.get(Self::DATA)))?;
        let is_verdict = Reg::parse(raw)?.is_none();
        match data {
            Data::Verdict(_) if is_verdict => Ok(Immediate { reg: None, data }),
            Data::Value(value) if !is_verdict => Ok(Immediate {
                reg: Some(build.stored.store(attrs, Self::REGISTER, value.len())?),
                data,
            }),
            _ => Err(Errno::EINVAL.into()),
        }
    }
}

impl Expression for Immediate {
    fn name(&self) -> &'static str {
        "immediate"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, table: &Table, _: bool) {
        out.be32(Self::REGISTER, self.reg.map_or(0, Reg::raw));
        self.data.write(out, Self::DATA, table);
    }

    fn run(&self, registers: &mut Registers, _: &mut Context, _: &Table) -> Verdict {
        match (self.data, self.reg) {
            (Data::Verdict(verdict), _) => return verdict,
            (Data::Value(value), Some(reg)) => registers.put(reg, value.as_slice()),
            _ => {}
        }
        Verdict::Continue
    }

    fn op(&self) -> Option<Op> {
        self.verdict().map(Op::Verdict)
    }

    fn uses(&self, visit: &mut dyn FnMut(Use)) {
        if let Some(chain) = self.verdict().and_then(Verdict::chain) {
            visit(Use::Chain(chain));
        }
    }

    fn verdict(&self) -> Option<Verdict> {
        match self.data {
            Data::Verdict(verdict) => Some(verdict),
            Data::Value(_) => None,
        }
    }
}

/// `NFT_CMP_*`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    Equal = 0,
    Different = 1,
    Less = 2,
    LessOrEqual = 3,
    Greater = 4,
    GreaterOrEqual = 5,
}

impl Relation {
    fn parse(raw: u32) -> Result<Relation> {
        Ok(match raw {
            0 => Relation::Equal,
            1 => Relation::Different,
            2 => Relation::Less,
            3 => Relation::LessOrEqual,
            4 => Relation::Greater,
            5 => Relation::GreaterOrEqual,
            _ => return Err(Errno::EINVAL.into()),
        })
    }

    #[inline]
    fn holds<T: Ord>(self, a: T, b: T) -> bool {
        match self {
            Relation::Equal => a == b,
            Relation::Different => a != b,
            Relation::Less => a < b,
            Relation::LessOrEqual => a <= b,
            Relation::Greater => a > b,
            Relation::GreaterOrEqual => a >= b,
        }
    }
}

/// A comparison with up to 16 bytes, as a big-endian number.
#[derive(Clone, Copy, Debug)]
pub struct Compare {
    relation: Relation,
    length: u8,
    value: u128,
}

/// The first `length` bytes of `bytes` as a big-endian number.
#[inline]
pub fn number(bytes: &[u8; 16], length: usize) -> u128 {
    if length >= 16 {
        return u128::from_be_bytes(*bytes);
    }
    u128::from_be_bytes(*bytes) >> (128 - length * 8)
}

impl Compare {
    /// First four bytes required by an equality test, in network order.
    pub(crate) fn required_word(&self) -> Option<u32> {
        if self.relation != Relation::Equal || self.length < 4 {
            return None;
        }
        Some((self.value >> (8 * (self.length - 4))) as u32)
    }

    #[inline]
    pub fn holds(&self, bytes: &[u8; 16]) -> bool {
        let value = number(bytes, self.length.into());
        self.relation.holds(value, self.value)
    }

    #[inline]
    pub fn length(&self) -> usize {
        self.length.into()
    }
}

pub struct Cmp {
    reg: Reg,
    relation: Relation,
    value: Value,
}

impl Cmp {
    const REGISTER: u16 = 1;
    const RELATION: u16 = 2;
    const DATA: u16 = 3;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Cmp> {
        let data = attrs.nested(Self::DATA).ok_or(Errno::EINVAL)?;
        let value = Data::value(Some(data), 0).map_err(|r| r.at(attrs.get(Self::DATA)))?;
        Ok(Cmp {
            relation: Relation::parse(attrs.need32(Self::RELATION)?)?,
            reg: build.stored.load(attrs, Self::REGISTER, value.len())?,
            value,
        })
    }
}

impl Expression for Cmp {
    fn name(&self) -> &'static str {
        "cmp"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::REGISTER, self.reg.raw());
        out.be32(Self::RELATION, self.relation as u32);
        write_value(out, Self::DATA, self.value.as_slice());
    }

    fn run(&self, registers: &mut Registers, _: &mut Context, _: &Table) -> Verdict {
        let found = registers.value(self.reg, self.value.len());
        match self.relation.holds(found, self.value) {
            true => Verdict::Continue,
            false => Verdict::Break,
        }
    }

    fn op(&self) -> Option<Op> {
        let length = self.value.len();
        if length > 16 {
            return None;
        }
        let mut bytes = [0; 16];
        bytes[..length].copy_from_slice(self.value.as_slice());
        let compare = Compare {
            relation: self.relation,
            length: length as u8,
            value: number(&bytes, length),
        };
        Some(Op::Compare(self.reg, compare))
    }
}

/// Whether a value lies between two others.
pub struct Range {
    reg: Reg,
    inverted: bool,
    from: Value,
    to: Value,
}

impl Range {
    const REGISTER: u16 = 1;
    const RELATION: u16 = 2;
    const FROM: u16 = 3;
    const TO: u16 = 4;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Range> {
        let from = Data::value(attrs.nested(Self::FROM), 0)?;
        let to = Data::value(attrs.nested(Self::TO), 0)?;
        if from.len() != to.len() {
            return Err(Errno::EINVAL.into());
        }
        let inverted = match attrs.need32(Self::RELATION)? {
            0 => false,
            1 => true,
            _ => return Err(Errno::EINVAL.into()),
        };
        Ok(Range {
            reg: build.stored.load(attrs, Self::REGISTER, from.len())?,
            inverted,
            from,
            to,
        })
    }
}

impl Expression for Range {
    fn name(&self) -> &'static str {
        "range"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::REGISTER, self.reg.raw());
        out.be32(Self::RELATION, self.inverted.into());
        write_value(out, Self::FROM, self.from.as_slice());
        write_value(out, Self::TO, self.to.as_slice());
    }

    fn run(&self, registers: &mut Registers, _: &mut Context, _: &Table) -> Verdict {
        let found = registers.value(self.reg, self.from.len());
        let within = self.from <= found && found <= self.to;
        match within != self.inverted {
            true => Verdict::Continue,
            false => Verdict::Break,
        }
    }
}

enum Operation {
    /// `value & mask ^ xor`
    Mask {
        mask: Value,
        xor: Value,
    },
    Shift {
        left: bool,
        by: u32,
    },
    /// With a second register: `NFT_BITWISE_AND`, `OR` or `XOR`.
    Both {
        kind: u32,
        other: Reg,
    },
}

pub struct Bitwise {
    from: Reg,
    to: Reg,
    length: usize,
    operation: Operation,
}

impl Bitwise {
    const SOURCE: u16 = 1;
    const DESTINATION: u16 = 2;
    const LENGTH: u16 = 3;
    const MASK: u16 = 4;
    const XOR: u16 = 5;
    const OPERATION: u16 = 6;
    const DATA: u16 = 7;
    const SECOND: u16 = 8;

    const BOOL: u32 = 0;
    const LEFT: u32 = 1;
    const RIGHT: u32 = 2;
    const AND: u32 = 3;
    const OR: u32 = 4;
    const EITHER: u32 = 5;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Bitwise> {
        let length = need_length(attrs, Self::LENGTH)?;
        let from = build.stored.load(attrs, Self::SOURCE, length)?;
        let kind = attrs.be32(Self::OPERATION)?.unwrap_or(Self::BOOL);
        let operation = match kind {
            Self::BOOL => {
                if attrs.has(Self::DATA) || attrs.has(Self::SECOND) {
                    return Err(Errno::EINVAL.into());
                }
                Operation::Mask {
                    mask: need_value(attrs, Self::MASK, length)?,
                    xor: need_value(attrs, Self::XOR, length)?,
                }
            }
            Self::LEFT | Self::RIGHT => {
                if attrs.has(Self::MASK) || attrs.has(Self::XOR) {
                    return Err(Errno::EINVAL.into());
                }
                let by = need_value(attrs, Self::DATA, 4)?;
                let by = u32::from_ne_bytes(by.as_slice().try_into().expect("4 bytes"));
                if by == 0 || by >= 32 {
                    return Err(Errno::EINVAL.into());
                }
                Operation::Shift {
                    left: kind == Self::LEFT,
                    by,
                }
            }
            Self::AND | Self::OR | Self::EITHER => Operation::Both {
                kind,
                other: build.stored.load(attrs, Self::SECOND, length)?,
            },
            _ => return Err(Errno::EOPNOTSUPP.into()),
        };
        let to = build.stored.store(attrs, Self::DESTINATION, length)?;
        Ok(Bitwise {
            from,
            to,
            length,
            operation,
        })
    }

    fn mask(&self) -> Option<(u32, u32)> {
        match &self.operation {
            Operation::Mask { mask, xor } if self.length <= 4 => {
                Some((mask.words()[0], xor.words()[0]))
            }
            _ => None,
        }
    }
}

impl Expression for Bitwise {
    fn name(&self) -> &'static str {
        "bitwise"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::SOURCE, self.from.raw());
        out.be32(Self::DESTINATION, self.to.raw());
        out.be32(Self::LENGTH, self.length as u32);
        match &self.operation {
            Operation::Mask { mask, xor } => {
                out.be32(Self::OPERATION, Self::BOOL);
                write_value(out, Self::MASK, mask.as_slice());
                write_value(out, Self::XOR, xor.as_slice());
            }
            Operation::Shift { left, by } => {
                let kind = if *left { Self::LEFT } else { Self::RIGHT };
                out.be32(Self::OPERATION, kind);
                write_value(out, Self::DATA, &by.to_ne_bytes());
            }
            Operation::Both { kind, other } => {
                out.be32(Self::OPERATION, *kind);
                out.be32(Self::SECOND, other.raw());
            }
        }
    }

    fn run(&self, registers: &mut Registers, _: &mut Context, _: &Table) -> Verdict {
        let mut words = registers.value(self.from, self.length).words();
        let count = self.length.div_ceil(4);
        match &self.operation {
            Operation::Mask { mask, xor } => {
                let (mask, xor) = (mask.words(), xor.words());
                for index in 0..count {
                    words[index] = words[index] & mask[index] ^ xor[index];
                }
            }
            // Each word is a number in the machine's order, the first one
            // with the highest bits.
            Operation::Shift { left: true, by } => {
                let mut carry = 0;
                for word in words[..count].iter_mut().rev() {
                    let out = *word >> (32 - by);
                    *word = *word << by | carry;
                    carry = out;
                }
            }
            Operation::Shift { left: false, by } => {
                let mut carry = 0;
                for word in &mut words[..count] {
                    let out = *word << (32 - by);
                    *word = *word >> by | carry;
                    carry = out;
                }
            }
            Operation::Both { kind, other } => {
                let other = registers.value(*other, self.length).words();
                for (word, other) in words.iter_mut().zip(other) {
                    *word = match *kind {
                        Self::AND => *word & other,
                        Self::OR => *word | other,
                        _ => *word ^ other,
                    };
                }
            }
        }
        for (index, word) in words[..count].iter().enumerate() {
            registers.0[(self.to.word() + index) % registers.0.len()] = *word;
        }
        Verdict::Continue
    }

    fn op(&self) -> Option<Op> {
        let (mask, xor) = self.mask()?;
        Some(Op::Mask(self.from, self.to, mask, xor))
    }
}

/// Turns numbers between the machine's order and the network's.
pub struct ByteOrder {
    from: Reg,
    to: Reg,
    /// `NFT_BYTEORDER_*`
    kind: u32,
    length: usize,
    size: usize,
}

impl ByteOrder {
    const SOURCE: u16 = 1;
    const DESTINATION: u16 = 2;
    const KIND: u16 = 3;
    const LENGTH: u16 = 4;
    const SIZE: u16 = 5;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<ByteOrder> {
        let kind = attrs.need32(Self::KIND)?;
        let size = attrs.need32(Self::SIZE)? as usize;
        if kind > 1 || !matches!(size, 2 | 4 | 8) {
            return Err(Errno::EINVAL.into());
        }
        let length = need_length(attrs, Self::LENGTH)?;
        let from = build.stored.load(attrs, Self::SOURCE, length)?;
        let to = build.stored.store(attrs, Self::DESTINATION, length)?;
        Ok(ByteOrder {
            from,
            to,
            kind,
            length,
            size,
        })
    }
}

impl Expression for ByteOrder {
    fn name(&self) -> &'static str {
        "byteorder"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::SOURCE, self.from.raw());
        out.be32(Self::DESTINATION, self.to.raw());
        out.be32(Self::KIND, self.kind);
        out.be32(Self::LENGTH, self.length as u32);
        out.be32(Self::SIZE, self.size as u32);
    }

    fn run(&self, registers: &mut Registers, _: &mut Context, _: &Table) -> Verdict {
        let mut value = registers.value(self.from, self.length);
        for number in value.bytes_mut().chunks_exact_mut(self.size) {
            number.reverse();
        }
        registers.put(self.to, value.as_slice());
        Verdict::Continue
    }
}
