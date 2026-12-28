//! What rules compute with: the registers, the values that go in them and
//! the verdicts that end a rule.

use abi::Errno;
use net::netlink::AttributeWriter;

use crate::wire::{blame, Attrs, Put, Refused, Result};

/// The most bytes of one value, `NFT_DATA_VALUE_MAXLEN`, which all the
/// registers hold together. It never gets lower, for the sake of
/// [records](crate::record).
pub const MOST_DATA: usize = 64;
/// The registers, in words of 32 bits.
pub const WORDS: usize = MOST_DATA / 4;

/// `NFTA_DATA_*`
pub const DATA_VALUE: u16 = 1;
pub const DATA_VERDICT: u16 = 2;
/// `NFTA_VERDICT_*`
const VERDICT_CODE: u16 = 1;
const VERDICT_CHAIN: u16 = 2;
const VERDICT_CHAIN_ID: u16 = 3;

/// The 32-bit word a value in the registers starts at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg(u8);

/// The words of `length` bytes.
pub const fn words(length: usize) -> usize {
    length.div_ceil(4)
}

impl Reg {
    /// The register an attribute names; `None` for the one of the verdict.
    pub fn parse(raw: u32) -> Result<Option<Reg>> {
        /// `NFT_REG32_00` and the last one.
        const FIRST_WORD: u32 = 8;
        const LAST_WORD: u32 = 23;
        match raw {
            0 => Ok(None),
            1..=4 => Ok(Some(Reg((raw as u8 - 1) * 4))),
            FIRST_WORD..=LAST_WORD => Ok(Some(Reg((raw - FIRST_WORD) as u8))),
            _ => Err(Errno::ERANGE.into()),
        }
    }

    /// The register as a message names it: by 16 bytes where it can.
    pub fn raw(self) -> u32 {
        match self.0 % 4 {
            0 => u32::from(self.0) / 4 + 1,
            _ => u32::from(self.0) + 8,
        }
    }

    #[inline]
    pub fn word(self) -> usize {
        usize::from(self.0)
    }

    fn fits(self, length: usize) -> Result<()> {
        if length == 0 {
            return Err(Errno::EINVAL.into());
        }
        if self.word() * 4 + length > MOST_DATA {
            return Err(Errno::ERANGE.into());
        }
        Ok(())
    }

    /// The bits of the words that `length` bytes from here on take.
    fn mask(self, length: usize) -> u32 {
        ((1u32 << words(length)) - 1) << self.0
    }
}

/// Which registers something was stored to by the rule so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stored(u32);

impl Stored {
    /// The register that attribute `kind` names, to read `length` bytes of.
    pub fn load(&self, attrs: &Attrs, kind: u16, length: usize) -> Result<Reg> {
        let value = attrs.get(kind);
        let named = Reg::parse(attrs.need32(kind)?).map_err(|e| e.at(value))?;
        let reg = match named {
            Some(reg) => reg,
            None => return blame(Errno::EINVAL, value),
        };
        reg.fits(length).map_err(|e| e.at(value))?;
        if self.0 & reg.mask(length) != reg.mask(length) {
            return blame(Errno::ENODATA, value);
        }
        Ok(reg)
    }

    /// The register that attribute `kind` names, to store `length` bytes to.
    pub fn store(&mut self, attrs: &Attrs, kind: u16, length: usize) -> Result<Reg> {
        let value = attrs.get(kind);
        let named = Reg::parse(attrs.need32(kind)?).map_err(|e| e.at(value))?;
        let reg = match named {
            Some(reg) => reg,
            None => return blame(Errno::EINVAL, value),
        };
        reg.fits(length).map_err(|e| e.at(value))?;
        self.0 |= reg.mask(length);
        Ok(reg)
    }
}

/// The registers of one packet in one chain.
#[derive(Clone, Copy, Debug, Default)]
pub struct Registers(pub [u32; WORDS]);

impl Registers {
    #[inline]
    pub fn word(&self, reg: Reg) -> u32 {
        self.0[reg.word() % WORDS]
    }

    #[inline]
    pub fn set(&mut self, reg: Reg, value: u32) {
        self.0[reg.word() % WORDS] = value;
    }

    /// Stores one byte, and zeros the rest of its word.
    #[inline]
    pub fn set8(&mut self, reg: Reg, value: u8) {
        self.set(reg, u32::from_ne_bytes([value, 0, 0, 0]));
    }

    #[inline]
    pub fn set16(&mut self, reg: Reg, value: u16) {
        let [a, b] = value.to_ne_bytes();
        self.set(reg, u32::from_ne_bytes([a, b, 0, 0]));
    }

    pub fn word8(&self, reg: Reg) -> u8 {
        self.word(reg).to_ne_bytes()[0]
    }

    pub fn word16(&self, reg: Reg) -> u16 {
        let [a, b, ..] = self.word(reg).to_ne_bytes();
        u16::from_ne_bytes([a, b])
    }

    /// Stores `bytes`, and zeros the rest of their last word.
    #[inline]
    pub fn put(&mut self, reg: Reg, bytes: &[u8]) {
        let at = reg.word();
        for (word, chunk) in self.0[at..].iter_mut().zip(bytes.chunks(4)) {
            let mut raw = [0; 4];
            raw[..chunk.len()].copy_from_slice(chunk);
            *word = u32::from_ne_bytes(raw);
        }
    }

    /// The 16 bytes from `reg` on, or those there are.
    #[inline]
    pub fn short(&self, reg: Reg) -> [u8; 16] {
        let mut bytes = [0; 16];
        let from = &self.0[reg.word()..];
        for (chunk, word) in bytes.as_chunks_mut().0.iter_mut().zip(from) {
            *chunk = word.to_ne_bytes();
        }
        bytes
    }

    /// Stores 64 bits in the machine's order.
    pub fn put64(&mut self, reg: Reg, value: u64) {
        self.put(reg, &value.to_ne_bytes());
    }

    /// The `length` bytes at `reg`.
    #[inline]
    pub fn value(&self, reg: Reg, length: usize) -> Value {
        let mut value = Value {
            length: length.min(MOST_DATA) as u8,
            bytes: [0; MOST_DATA],
        };
        let from = &self.0[reg.word()..];
        let room = &mut value.bytes[..words(length).min(WORDS) * 4];
        for (chunk, word) in room.as_chunks_mut().0.iter_mut().zip(from) {
            *chunk = word.to_ne_bytes();
        }
        value.bytes[length.min(MOST_DATA)..].fill(0);
        value
    }
}

/// Up to [`MOST_DATA`] bytes. What is past the length is zero, so that equal
/// values are equal as they lie.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Value {
    length: u8,
    bytes: [u8; MOST_DATA],
}

impl Value {
    pub fn new(bytes: &[u8]) -> Option<Value> {
        let mut value = Value {
            length: u8::try_from(bytes.len()).ok()?,
            bytes: [0; MOST_DATA],
        };
        value.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(value)
    }

    pub fn zero(length: usize) -> Value {
        Value {
            length: length.min(MOST_DATA) as u8,
            bytes: [0; MOST_DATA],
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..usize::from(self.length)]
    }

    pub fn len(&self) -> usize {
        usize::from(self.length)
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// The value as the registers hold it.
    pub fn words(&self) -> [u32; WORDS] {
        let mut registers = Registers::default();
        registers.put(Reg(0), self.as_slice());
        registers.0
    }
}

impl core::fmt::Debug for Value {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:02x?}", self.as_slice())
    }
}

impl PartialOrd for Value {
    fn partial_cmp(&self, other: &Value) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Values compare as big-endian numbers, as intervals of them do.
impl Ord for Value {
    fn cmp(&self, other: &Value) -> core::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

/// How a rule, or an element of a map, says that the packet goes on. A chain
/// goes by its place in the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Drop,
    Accept,
    /// With the next expression.
    Continue,
    /// With the next rule.
    Break,
    Jump(u32),
    Goto(u32),
    Return,
    /// As the program says that listens at a [queue](crate::queue). Without
    /// one the packet is dropped, or goes on behind the chain if `bypass`.
    Queue {
        number: u16,
        bypass: bool,
    },
}

/// `NF_QUEUE`, which has the number of the queue in its upper half.
const QUEUE: i32 = 3;
/// `NF_VERDICT_FLAG_QUEUE_BYPASS`
const BYPASS: i32 = 0x8000;

impl Verdict {
    /// Its number: `NF_*` or `NFT_*`.
    pub fn code(self) -> i32 {
        match self {
            Verdict::Drop => 0,
            Verdict::Accept => 1,
            Verdict::Continue => -1,
            Verdict::Break => -2,
            Verdict::Jump(_) => -3,
            Verdict::Goto(_) => -4,
            Verdict::Return => -5,
            Verdict::Queue { number, bypass } => {
                i32::from(number) << 16 | if bypass { BYPASS } else { 0 } | QUEUE
            }
        }
    }

    pub fn chain(self) -> Option<u32> {
        match self {
            Verdict::Jump(chain) | Verdict::Goto(chain) => Some(chain),
            _ => None,
        }
    }
}

/// The chains a verdict may name.
pub trait Chains {
    /// The place of the chain of this name, or of the one the batch knows
    /// by this id.
    fn find_chain(&self, name: Option<&[u8]>, id: Option<u32>) -> Result<u32>;
    fn chain_name(&self, place: u32) -> Option<&[u8]>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Data {
    Value(Value),
    Verdict(Verdict),
}

impl Data {
    /// Reads the value or verdict in `attrs`.
    pub fn parse(attrs: &Attrs, chains: &dyn Chains) -> Result<Data> {
        if let Some(bytes) = attrs.get(DATA_VALUE) {
            if bytes.is_empty() {
                return Err(Errno::EINVAL.into());
            }
            let value = Value::new(bytes).ok_or(Refused::from(Errno::EOVERFLOW))?;
            return Ok(Data::Value(value));
        }
        let Some(verdict) = attrs.nested(DATA_VERDICT) else {
            return Err(Errno::EINVAL.into());
        };
        let code = verdict.need32(VERDICT_CODE)? as i32;
        let chain = || {
            let name = verdict.string(VERDICT_CHAIN, usize::MAX)?;
            let id = verdict.be32(VERDICT_CHAIN_ID)?;
            if name.is_none() && id.is_none() {
                return Err(Errno::EINVAL.into());
            }
            chains.find_chain(name, id)
        };
        Ok(Data::Verdict(match code {
            0 => Verdict::Drop,
            1 => Verdict::Accept,
            -1 => Verdict::Continue,
            -2 => Verdict::Break,
            -3 => Verdict::Jump(chain()?),
            -4 => Verdict::Goto(chain()?),
            -5 => Verdict::Return,
            // Only the expression `queue` names another one.
            QUEUE => Verdict::Queue {
                number: 0,
                bypass: false,
            },
            _ => return Err(Errno::EINVAL.into()),
        }))
    }

    /// Reads a value of exactly `length` bytes, or of any for zero.
    pub fn value(attrs: Option<Attrs>, length: usize) -> Result<Value> {
        let bytes = attrs.and_then(|attrs| attrs.get(DATA_VALUE));
        let bytes = bytes.ok_or(Refused::from(Errno::EINVAL))?;
        if bytes.is_empty() || length != 0 && bytes.len() != length {
            return Err(Errno::EINVAL.into());
        }
        Value::new(bytes).ok_or(Errno::EOVERFLOW.into())
    }

    /// Writes it as attribute `kind`.
    pub fn write(&self, out: &mut AttributeWriter, kind: u16, chains: &dyn Chains) {
        out.nested(kind, |out| match self {
            Data::Value(value) => out.bytes(DATA_VALUE, value.as_slice()),
            Data::Verdict(verdict) => out.nested(DATA_VERDICT, |out| {
                out.be32(VERDICT_CODE, verdict.code() as u32);
                if let Some(name) = verdict.chain().and_then(|chain| chains.chain_name(chain)) {
                    out.string(VERDICT_CHAIN, name);
                }
            }),
        });
    }
}

/// Writes `value` as attribute `kind`.
pub fn write_value(out: &mut AttributeWriter, kind: u16, value: &[u8]) {
    out.nested(kind, |out| out.bytes(DATA_VALUE, value));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_have_two_names() {
        for raw in 0..40 {
            let found = Reg::parse(raw);
            match raw {
                0 => assert_eq!(found, Ok(None)),
                1..=4 => assert_eq!(found.unwrap().unwrap().raw(), raw),
                8 | 12 | 16 | 20 => assert_eq!(found.unwrap().unwrap().raw(), raw / 4 - 1),
                9..=23 => assert_eq!(found.unwrap().unwrap().raw(), raw),
                _ => assert!(found.is_err()),
            }
        }
    }

    #[test]
    fn values_go_through_the_registers() {
        let mut registers = Registers::default();
        let reg = Reg::parse(9).unwrap().unwrap();
        registers.put(reg, &[1, 2, 3, 4, 5, 6]);
        assert_eq!(registers.value(reg, 6).as_slice(), [1, 2, 3, 4, 5, 6]);
        assert_eq!(registers.value(reg, 8).as_slice(), [1, 2, 3, 4, 5, 6, 0, 0]);
        assert_eq!(registers.value(reg, 3), Value::new(&[1, 2, 3]).unwrap());
        assert_eq!(registers.word8(reg), 1);
        registers.set16(reg, u16::from_ne_bytes([7, 8]));
        assert_eq!(registers.value(reg, 4).as_slice(), [7, 8, 0, 0]);
    }
}
