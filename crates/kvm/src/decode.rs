//! Reads an instruction of a guest that wants something of a device: the ones
//! with which compilers, kernels and firmware load, store and change registers
//! of devices, and the ones for ports that take their data from memory. The
//! CPU has checked before that the guest may run it.

use Operation::{Add, AddCarry, And, Compare, Or, Sub, SubBorrow, Test, Xor};

/// No instruction is longer.
pub const LONGEST: usize = 15;

/// The kind of segment that the code is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    Bits16,
    Bits32,
    Bits64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    /// The instruction goes on after the bytes.
    Short,
    /// It is none of the ones above.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Segment {
    Es,
    Cs,
    Ss,
    Ds,
    Fs,
    Gs,
}

/// A general register, or a part of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    pub number: u8,
    /// In bytes.
    pub size: u8,
    /// The second byte, as `ah` is.
    pub is_high: bool,
}

/// Where the memory of an instruction is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub segment: Segment,
    pub base: Option<u8>,
    /// With the logarithm of what it is multiplied by.
    pub index: Option<(u8, u8)>,
    pub displacement: i64,
    /// From the instruction after this one.
    pub is_relative: bool,
    /// The bytes that the sum has.
    pub size: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Register(Register),
    /// As long as the operand, with the sign repeated above.
    Immediate(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Add,
    Or,
    AddCarry,
    SubBorrow,
    And,
    Sub,
    Xor,
    /// Like `Sub`, but keeps only the flags.
    Compare,
    /// Like `And`, but keeps only the flags.
    Test,
}

const OPERATIONS: [Operation; 8] = [Add, Or, AddCarry, SubBorrow, And, Sub, Xor, Compare];

/// What happens to a bit once the carry flag has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitOperation {
    Test,
    Set,
    Reset,
    Complement,
}

const BIT_OPERATIONS: [BitOperation; 4] = [
    BitOperation::Test,
    BitOperation::Set,
    BitOperation::Reset,
    BitOperation::Complement,
];

/// The instructions that go through memory with RSI and RDI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringOperation {
    Move,
    Store,
    Load,
    /// From the port in DX to memory.
    In,
    Out,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// The register gets what is in memory, with zeros or the sign above.
    Load {
        to: Register,
        is_signed: bool,
    },
    Store(Source),
    /// Memory gets the result of itself and the source.
    Change(Operation, Source),
    /// The register gets the result of itself and memory.
    Combine(Operation, Register),
    Exchange(Register),
    Bit(BitOperation, Source),
    /// The vector register gets what is in memory, and zeros above.
    LoadVector(u8),
    StoreVector(u8),
    String {
        operation: StringOperation,
        /// As often as RCX says.
        repeats: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub length: u8,
    /// How many bytes of memory it wants, or each time that it repeats.
    pub size: u8,
    pub what: What,
    /// Of a string, where it loads from.
    pub address: Address,
}

/// Reads the instruction that `bytes` start with.
pub fn decode(bytes: &[u8], code: Code) -> Result<Instruction, Unread> {
    let mut reader = Reader {
        bytes: &bytes[..bytes.len().min(LONGEST)],
        at: 0,
        may_go_on: bytes.len() < LONGEST,
    };
    let prefixes = Prefixes::read(&mut reader, code)?;
    let (what, size, address) = Decoder {
        reader: &mut reader,
        prefixes,
        code,
    }
    .instruction()?;
    Ok(Instruction {
        length: reader.at as u8,
        size,
        what,
        address,
    })
}

/// An instruction that writes a register that the guest has only with the
/// kernel's help.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlWrite {
    /// `CR0` to `CR15` gets all of a general register.
    All { control: u8, from: u8 },
    /// `lmsw`: the first four bits of `CR0` get those of a general register,
    /// but nothing turns protected mode off so.
    Word { from: u8 },
}

impl ControlWrite {
    /// What `CR0` gets, which has `old`, with `value` in the register.
    pub fn new_cr0(self, old: u64, value: u64) -> u64 {
        match self {
            Self::All { .. } => value,
            Self::Word { .. } => old & !0b1110 | value & 0b1111,
        }
    }
}

/// Reads an instruction that the guest was left for as it writes a control
/// register. Returns its length as well.
pub fn decode_control_write(bytes: &[u8], code: Code) -> Result<(ControlWrite, u8), Unread> {
    let mut reader = Reader {
        bytes: &bytes[..bytes.len().min(LONGEST)],
        at: 0,
        may_go_on: bytes.len() < LONGEST,
    };
    let prefixes = Prefixes::read(&mut reader, code)?;
    if reader.byte()? != 0x0f {
        return Err(Unread::Unknown);
    }
    let above = |bit: u8| if prefixes.rex & bit != 0 { 8 } else { 0 };
    let (opcode, operands) = (reader.byte()?, reader.byte()?);
    let (kind, number, from) = (operands >> 6, operands >> 3 & 7, operands & 7);
    let from = from | above(REX_B);
    let write = match (opcode, number, kind) {
        // It takes a register, whatever the first bits say.
        (0x22, ..) => ControlWrite::All {
            control: number | above(REX_R),
            from,
        },
        (0x01, 6, 3) => ControlWrite::Word { from },
        _ => return Err(Unread::Unknown),
    };
    Ok((write, reader.at as u8))
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    may_go_on: bool,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, Unread> {
        let byte = self.bytes.get(self.at).copied();
        self.at += 1;
        byte.ok_or(match self.may_go_on {
            true => Unread::Short,
            false => Unread::Unknown,
        })
    }

    /// A number of `size` bytes with its sign.
    fn number(&mut self, size: u8) -> Result<i64, Unread> {
        let mut value = 0;
        for at in 0..size {
            value |= u64::from(self.byte()?) << (8 * at);
        }
        Ok(sign_extended(value, size))
    }
}

/// The last `size` bytes of `value`, and their sign above.
pub fn sign_extended(value: u64, size: u8) -> i64 {
    let above = 64 - 8 * u32::from(size);
    (value << above) as i64 >> above
}

#[derive(Clone, Copy, Default)]
struct Prefixes {
    has_operand_size: bool,
    has_address_size: bool,
    segment: Option<Segment>,
    /// 0xf2 or 0xf3, the last of them.
    repeat: Option<u8>,
    /// The byte with the fourth bits of registers, or 0.
    rex: u8,
}

const REX_W: u8 = 1 << 3;
const REX_R: u8 = 1 << 2;
const REX_X: u8 = 1 << 1;
const REX_B: u8 = 1 << 0;

impl Prefixes {
    /// Goes up to the first byte that is none.
    fn read(reader: &mut Reader<'_>, code: Code) -> Result<Prefixes, Unread> {
        let mut prefixes = Prefixes::default();
        let is_long = code == Code::Bits64;
        loop {
            let byte = reader.byte()?;
            match byte {
                0x66 => prefixes.has_operand_size = true,
                0x67 => prefixes.has_address_size = true,
                0xf0 => {}
                0xf2 | 0xf3 => prefixes.repeat = Some(byte),
                // These have the base 0 there, whatever a program says.
                0x26 | 0x2e | 0x36 | 0x3e if is_long => {}
                0x26 => prefixes.segment = Some(Segment::Es),
                0x2e => prefixes.segment = Some(Segment::Cs),
                0x36 => prefixes.segment = Some(Segment::Ss),
                0x3e => prefixes.segment = Some(Segment::Ds),
                0x64 => prefixes.segment = Some(Segment::Fs),
                0x65 => prefixes.segment = Some(Segment::Gs),
                0x40..=0x4f if is_long => {
                    prefixes.rex = byte;
                    continue;
                }
                _ => {
                    reader.at -= 1;
                    return Ok(prefixes);
                }
            }
            // It only counts right before the instruction.
            prefixes.rex = 0;
        }
    }
}

struct Decoder<'r, 'b> {
    reader: &'r mut Reader<'b>,
    prefixes: Prefixes,
    code: Code,
}

/// The register and the memory that the byte after an instruction names.
struct Operands {
    /// As it is there, which for some instructions says more of what they do.
    number: u8,
    address: Address,
}

type Read = Result<(What, u8, Address), Unread>;

impl Decoder<'_, '_> {
    fn has_rex(&self, bit: u8) -> bool {
        self.prefixes.rex & bit != 0
    }

    /// Of an instruction for more than a byte.
    fn operand_size(&self) -> u8 {
        let is_short = (self.code == Code::Bits16) != self.prefixes.has_operand_size;
        match (self.has_rex(REX_W), is_short) {
            (true, _) => 8,
            (false, true) => 2,
            (false, false) => 4,
        }
    }

    /// An even instruction is for a byte, the next for more.
    fn size_of(&self, opcode: u8) -> u8 {
        match opcode & 1 {
            0 => 1,
            _ => self.operand_size(),
        }
    }

    fn address_size(&self) -> u8 {
        match (self.code, self.prefixes.has_address_size) {
            (Code::Bits64, false) => 8,
            (Code::Bits16, false) | (Code::Bits32, true) => 2,
            _ => 4,
        }
    }

    fn register(&self, number: u8, size: u8) -> Register {
        let is_high = size == 1 && self.prefixes.rex == 0 && number >= 4;
        Register {
            number: if is_high { number - 4 } else { number },
            size,
            is_high,
        }
    }

    fn immediate(&mut self, size: u8) -> Result<Source, Unread> {
        let value = self.reader.number(size.min(4))?;
        Ok(Source::Immediate(value as u64))
    }

    fn instruction(mut self) -> Read {
        let opcode = self.reader.byte()?;
        let size = self.size_of(opcode);
        match opcode {
            0x0f => self.second_table(),
            // Eight operations in eight rows, of which the last is a compare.
            0x00..=0x3f if opcode & 7 < 4 => {
                let operation = OPERATIONS[usize::from(opcode >> 3)];
                let operands = self.operands()?;
                let register = self.register(operands.number, size);
                let what = match opcode & 2 {
                    0 => What::Change(operation, Source::Register(register)),
                    _ => What::Combine(operation, register),
                };
                Ok((what, size, operands.address))
            }
            0x63 if self.code == Code::Bits64 && size != 2 => {
                let operands = self.operands()?;
                let what = What::Load {
                    to: self.register(operands.number, size),
                    is_signed: true,
                };
                Ok((what, 4, operands.address))
            }
            0x82 if self.code == Code::Bits64 => Err(Unread::Unknown),
            0x80..=0x83 => {
                let immediate = if opcode == 0x83 { 1 } else { size.min(4) };
                let operands = self.operands()?;
                let operation = OPERATIONS[usize::from(operands.number & 7)];
                let source = self.immediate(immediate)?;
                Ok((What::Change(operation, source), size, operands.address))
            }
            0x84..=0x8b => {
                let operands = self.operands()?;
                let register = self.register(operands.number, size);
                let what = match opcode {
                    0x84 | 0x85 => What::Change(Test, Source::Register(register)),
                    0x86 | 0x87 => What::Exchange(register),
                    0x88 | 0x89 => What::Store(Source::Register(register)),
                    _ => What::Load {
                        to: register,
                        is_signed: false,
                    },
                };
                Ok((what, size, operands.address))
            }
            0xa0..=0xa3 => {
                let address = self.offset()?;
                let accumulator = self.register(0, size);
                let what = match opcode {
                    0xa0 | 0xa1 => What::Load {
                        to: accumulator,
                        is_signed: false,
                    },
                    _ => What::Store(Source::Register(accumulator)),
                };
                Ok((what, size, address))
            }
            0x6c | 0x6d => self.string(StringOperation::In, size.min(4)),
            0x6e | 0x6f => self.string(StringOperation::Out, size.min(4)),
            0xa4 | 0xa5 => self.string(StringOperation::Move, size),
            0xaa | 0xab => self.string(StringOperation::Store, size),
            0xac | 0xad => self.string(StringOperation::Load, size),
            0xc6 | 0xc7 | 0xf6 | 0xf7 => {
                let operands = self.operands()?;
                if operands.number & 7 != 0 {
                    return Err(Unread::Unknown);
                }
                let source = self.immediate(size)?;
                let what = match opcode {
                    0xc6 | 0xc7 => What::Store(source),
                    _ => What::Change(Test, source),
                };
                Ok((what, size, operands.address))
            }
            _ => Err(Unread::Unknown),
        }
    }

    /// Those after the byte 0x0f.
    fn second_table(&mut self) -> Read {
        let opcode = self.reader.byte()?;
        let size = self.operand_size();
        let bit = |opcode: u8| BIT_OPERATIONS[usize::from(opcode >> 3 & 3)];
        match opcode {
            0xa3 | 0xab | 0xb3 | 0xbb => {
                let operands = self.operands()?;
                let source = Source::Register(self.register(operands.number, size));
                Ok((What::Bit(bit(opcode), source), size, operands.address))
            }
            0xba => {
                let operands = self.operands()?;
                if operands.number & 7 < 4 {
                    return Err(Unread::Unknown);
                }
                let operation = bit(operands.number << 3);
                let source = self.immediate(1)?;
                Ok((What::Bit(operation, source), size, operands.address))
            }
            0xb6 | 0xb7 | 0xbe | 0xbf => {
                let operands = self.operands()?;
                let what = What::Load {
                    to: self.register(operands.number, size),
                    is_signed: opcode & 8 != 0,
                };
                Ok((what, 1 + (opcode & 1), operands.address))
            }
            0xc3 if self.vector_prefix() == 0 => {
                let operands = self.operands()?;
                let size = size.max(4);
                let register = self.register(operands.number, size);
                let what = What::Store(Source::Register(register));
                Ok((what, size, operands.address))
            }
            _ => self.vector(opcode),
        }
    }

    /// What tells instructions for vectors apart: 0xf3, 0xf2, 0x66 or 0.
    fn vector_prefix(&self) -> u8 {
        let operand_size = if self.prefixes.has_operand_size {
            0x66
        } else {
            0
        };
        self.prefixes.repeat.unwrap_or(operand_size)
    }

    fn vector(&mut self, opcode: u8) -> Read {
        let word = if self.has_rex(REX_W) { 8 } else { 4 };
        let (is_load, size) = match (opcode, self.vector_prefix()) {
            (0x10 | 0x11, prefix) => {
                let size = match prefix {
                    0xf3 => 4,
                    0xf2 => 8,
                    _ => 16,
                };
                (opcode == 0x10, size)
            }
            (0x28 | 0x29, 0 | 0x66) => (opcode == 0x28, 16),
            (0x2b, 0 | 0x66) | (0xe7, 0x66) => (false, 16),
            (0x6e | 0x7e, 0x66) => (opcode == 0x6e, word),
            (0x6f | 0x7f, 0x66 | 0xf3) => (opcode == 0x6f, 16),
            (0x7e, 0xf3) => (true, 8),
            (0xd6, 0x66) => (false, 8),
            _ => return Err(Unread::Unknown),
        };
        let operands = self.operands()?;
        let what = match is_load {
            true => What::LoadVector(operands.number),
            false => What::StoreVector(operands.number),
        };
        Ok((what, size, operands.address))
    }

    fn string(&mut self, operation: StringOperation, size: u8) -> Read {
        let what = What::String {
            operation,
            repeats: self.prefixes.repeat.is_some(),
        };
        const RSI: u8 = 6;
        let address = Address {
            base: Some(RSI),
            ..self.address(Segment::Ds)
        };
        Ok((what, size, address))
    }

    /// An address without anything in it.
    fn address(&self, segment: Segment) -> Address {
        Address {
            segment: self.prefixes.segment.unwrap_or(segment),
            base: None,
            index: None,
            displacement: 0,
            is_relative: false,
            size: self.address_size(),
        }
    }

    /// The address as a number, right after the instruction.
    fn offset(&mut self) -> Result<Address, Unread> {
        let address = self.address(Segment::Ds);
        let displacement = self.reader.number(address.size)?;
        Ok(Address {
            displacement,
            ..address
        })
    }

    /// The byte that names a register and memory, and what belongs to it.
    fn operands(&mut self) -> Result<Operands, Unread> {
        let byte = self.reader.byte()?;
        let (kind, number, place) = (byte >> 6, byte >> 3 & 7, byte & 7);
        if kind == 3 {
            // Another register, so no device.
            return Err(Unread::Unknown);
        }
        let address = match self.address_size() {
            2 => self.short_address(kind, place)?,
            _ => self.long_address(kind, place)?,
        };
        let above = if self.has_rex(REX_R) { 8 } else { 0 };
        Ok(Operands {
            number: number | above,
            address,
        })
    }

    fn short_address(&mut self, kind: u8, place: u8) -> Result<Address, Unread> {
        const BX: u8 = 3;
        const BP: u8 = 5;
        const SI: u8 = 6;
        const DI: u8 = 7;
        let (base, index) = match place {
            0 => (Some(BX), Some(SI)),
            1 => (Some(BX), Some(DI)),
            2 => (Some(BP), Some(SI)),
            3 => (Some(BP), Some(DI)),
            4 => (Some(SI), None),
            5 => (Some(DI), None),
            6 if kind == 0 => (None, None),
            6 => (Some(BP), None),
            _ => (Some(BX), None),
        };
        let displacement = match (kind, base) {
            (0, Some(_)) => 0,
            (1, _) => self.reader.number(1)?,
            _ => self.reader.number(2)?,
        };
        let segment = match base {
            Some(BP) => Segment::Ss,
            _ => Segment::Ds,
        };
        Ok(Address {
            base,
            index: index.map(|index| (index, 0)),
            displacement,
            ..self.address(segment)
        })
    }

    fn long_address(&mut self, kind: u8, place: u8) -> Result<Address, Unread> {
        const NONE: u8 = 4;
        const BP: u8 = 5;
        let above = |bit: u8| if self.has_rex(bit) { 8 } else { 0 };
        let (above_index, above_base) = (above(REX_X), above(REX_B));
        let mut index = None;
        let mut low = place;
        let has_index = place == NONE;
        if has_index {
            let byte = self.reader.byte()?;
            let number = byte >> 3 & 7 | above_index;
            index = (number != NONE).then_some((number, byte >> 6));
            low = byte & 7;
        }
        let has_no_base = kind == 0 && low == BP;
        let base = (!has_no_base).then_some(low | above_base);
        let displacement = match kind {
            1 => self.reader.number(1)?,
            0 if !has_no_base => 0,
            _ => self.reader.number(4)?,
        };
        // SP and BP, but not the registers with the fourth bit.
        let segment = match base {
            Some(4 | 5) => Segment::Ss,
            _ => Segment::Ds,
        };
        Ok(Address {
            base,
            index,
            displacement,
            is_relative: has_no_base && !has_index && self.code == Code::Bits64,
            ..self.address(segment)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{CodeSize, Decoder as Other, DecoderOptions, MemorySize, Mnemonic, OpKind};
    use std::vec::Vec;

    fn number_of(register: iced_x86::Register) -> Option<u8> {
        (register != iced_x86::Register::None).then(|| register.number() as u8)
    }

    /// Whether both name the same segment. In 64 bits four of them are the
    /// same.
    fn is_segment(own: Segment, other: &iced_x86::Instruction) -> bool {
        use Segment::{Cs, Ds, Es, Fs, Gs, Ss};
        let is_flat = |segment| !matches!(segment, Fs | Gs);
        let other_one = [Es, Cs, Ss, Ds, Fs, Gs][other.memory_segment().number()];
        let is_long = other.code_size() == CodeSize::Code64;
        own == other_one || is_long && is_flat(own) && is_flat(other_one)
    }

    /// Whether `register` is the other decoder's `named`, which counts the
    /// second bytes of four registers after the first four.
    fn is_same(register: Register, named: iced_x86::Register) -> bool {
        let (number, size) = (named.number() as u8, named.size() as u8);
        let is_high = size == 1 && (4..8).contains(&number);
        let number = match size == 1 && number >= 4 {
            true => number - 4,
            false => number,
        };
        register
            == Register {
                number,
                size,
                is_high,
            }
    }

    fn name(operation: Operation) -> Mnemonic {
        match operation {
            Add => Mnemonic::Add,
            Or => Mnemonic::Or,
            AddCarry => Mnemonic::Adc,
            SubBorrow => Mnemonic::Sbb,
            And => Mnemonic::And,
            Sub => Mnemonic::Sub,
            Xor => Mnemonic::Xor,
            Compare => Mnemonic::Cmp,
            Test => Mnemonic::Test,
        }
    }

    /// What the other decoder says differently of the same bytes.
    fn difference(own: &Instruction, other: &iced_x86::Instruction) -> Option<&'static str> {
        let is_source = |source: Source, operand: u32| match source {
            Source::Register(register) => is_same(register, other.op_register(operand)),
            Source::Immediate(value) => {
                let mask = !0 >> (64 - 8 * u32::from(own.size));
                value & mask == other.immediate(operand) & mask
            }
        };
        let vector = |number: u8, operand: u32| {
            other.op_register(operand) == iced_x86::Register::XMM0 + u32::from(number)
        };
        let mnemonic = other.mnemonic();
        let is_right = match own.what {
            What::Load { to, is_signed } => {
                let wanted = match is_signed {
                    true => [Mnemonic::Movsx, Mnemonic::Movsxd],
                    false => [Mnemonic::Mov, Mnemonic::Movzx],
                };
                wanted.contains(&mnemonic) && is_same(to, other.op0_register())
            }
            What::Store(source) => {
                matches!(mnemonic, Mnemonic::Mov | Mnemonic::Movnti) && is_source(source, 1)
            }
            What::Change(operation, source) => mnemonic == name(operation) && is_source(source, 1),
            What::Combine(operation, register) => {
                mnemonic == name(operation) && is_same(register, other.op0_register())
            }
            What::Exchange(register) => {
                mnemonic == Mnemonic::Xchg && is_same(register, other.op1_register())
            }
            What::Bit(operation, source) => {
                let wanted = match operation {
                    BitOperation::Test => Mnemonic::Bt,
                    BitOperation::Set => Mnemonic::Bts,
                    BitOperation::Reset => Mnemonic::Btr,
                    BitOperation::Complement => Mnemonic::Btc,
                };
                mnemonic == wanted
                    && match source {
                        Source::Register(_) => is_source(source, 1),
                        Source::Immediate(value) => value as u8 == other.immediate8(),
                    }
            }
            What::LoadVector(number) => VECTORS.contains(&mnemonic) && vector(number, 0),
            What::StoreVector(number) => VECTORS.contains(&mnemonic) && vector(number, 1),
            What::String { operation, repeats } => {
                let names: &[Mnemonic] = match operation {
                    StringOperation::Move => &MOVES,
                    StringOperation::Store => &STORES,
                    StringOperation::Load => &LOADS,
                    StringOperation::In => &INS,
                    StringOperation::Out => &OUTS,
                };
                names.get(own.size.ilog2() as usize) == Some(&mnemonic)
                    && repeats == (other.has_rep_prefix() || other.has_repne_prefix())
            }
        };
        let address = own.address;
        let mask = !0 >> (64 - 8 * u32::from(address.size));
        if !is_right {
            return Some("the operation or a register");
        }
        if own.length as usize != other.len() {
            return Some("the length");
        }
        if let What::String { operation, .. } = own.what {
            let kinds = (0..other.op_count()).map(|at| other.op_kind(at));
            let size = kinds.map(|kind| match kind {
                OpKind::MemorySegSI | OpKind::MemoryESDI => 2,
                OpKind::MemorySegESI | OpKind::MemoryESEDI => 4,
                OpKind::MemorySegRSI | OpKind::MemoryESRDI => 8,
                _ => 0,
            });
            let loads = !matches!(operation, StringOperation::Store | StringOperation::In);
            let is_right =
                size.max() == Some(address.size) && (!loads || is_segment(address.segment, other));
            return (!is_right).then_some("where the string is");
        }
        if own.size as usize != other.memory_size().size() {
            return Some("how much memory");
        }
        let start = match address.is_relative {
            true => other.next_ip(),
            false => 0,
        };
        let base = (!address.is_relative).then(|| number_of(other.memory_base()));
        let index = number_of(other.memory_index());
        let scale = other.memory_index_scale().ilog2() as u8;
        let is_right = is_segment(address.segment, other)
            && address.is_relative == other.is_ip_rel_memory_operand()
            && start.wrapping_add_signed(address.displacement) & mask
                == other.memory_displacement64() & mask
            && address.base == base.flatten()
            && address.index == index.map(|index| (index, scale));
        (!is_right).then_some("the address")
    }

    const VECTORS: [Mnemonic; 14] = [
        Mnemonic::Movups,
        Mnemonic::Movupd,
        Mnemonic::Movss,
        Mnemonic::Movsd,
        Mnemonic::Movaps,
        Mnemonic::Movapd,
        Mnemonic::Movdqa,
        Mnemonic::Movdqu,
        Mnemonic::Movntps,
        Mnemonic::Movntpd,
        Mnemonic::Movntdq,
        Mnemonic::Movd,
        Mnemonic::Movq,
        Mnemonic::Movnti,
    ];
    const MOVES: [Mnemonic; 4] = [
        Mnemonic::Movsb,
        Mnemonic::Movsw,
        Mnemonic::Movsd,
        Mnemonic::Movsq,
    ];
    const STORES: [Mnemonic; 4] = [
        Mnemonic::Stosb,
        Mnemonic::Stosw,
        Mnemonic::Stosd,
        Mnemonic::Stosq,
    ];
    const LOADS: [Mnemonic; 4] = [
        Mnemonic::Lodsb,
        Mnemonic::Lodsw,
        Mnemonic::Lodsd,
        Mnemonic::Lodsq,
    ];
    const INS: [Mnemonic; 3] = [Mnemonic::Insb, Mnemonic::Insw, Mnemonic::Insd];
    const OUTS: [Mnemonic; 3] = [Mnemonic::Outsb, Mnemonic::Outsw, Mnemonic::Outsd];

    /// Whether the kernel promises to know it, with memory as one operand.
    fn is_ours(other: &iced_x86::Instruction) -> bool {
        use Mnemonic as M;
        let one = [
            M::Mov,
            M::Movzx,
            M::Movsx,
            M::Movsxd,
            M::Movnti,
            M::Add,
            M::Or,
            M::Adc,
            M::Sbb,
            M::And,
            M::Sub,
            M::Xor,
            M::Cmp,
            M::Test,
            M::Xchg,
            M::Bt,
            M::Bts,
            M::Btr,
            M::Btc,
        ];
        let strings = [&MOVES[..], &STORES, &LOADS, &INS, &OUTS].concat();
        let mnemonic = other.mnemonic();
        let has_memory = (0..other.op_count()).any(|at| other.op_kind(at) == OpKind::Memory);
        let is_string = other.is_string_instruction() && strings.contains(&mnemonic);
        // Those of MMX and of segments are not.
        let is_other = (0..other.op_count()).any(|at| {
            let register = other.op_register(at);
            register.is_mm() || register.is_segment_register()
        });
        // This one is not the same on all CPUs.
        let is_odd = mnemonic == M::Movsxd && other.memory_size() != MemorySize::Int32
            || mnemonic == M::Movsxd && other.op0_register().size() == 2;
        // The second number for the same instruction, which nobody writes.
        let is_twin = matches!(
            other.code(),
            iced_x86::Code::Test_rm8_imm8_F6r1
                | iced_x86::Code::Test_rm16_imm16_F7r1
                | iced_x86::Code::Test_rm32_imm32_F7r1
                | iced_x86::Code::Test_rm64_imm32_F7r1
        );
        let is_named = one.contains(&mnemonic) || VECTORS.contains(&mnemonic);
        is_string || has_memory && is_named && !is_other && !is_odd && !is_twin
    }

    /// Every instruction with every byte for its operands, with prefixes, in
    /// all kinds of code. Both decoders have to say the same, or this one
    /// nothing if it does not know the instruction.
    #[test]
    fn agrees_with_another_decoder() {
        let prefixes: [&[u8]; 18] = [
            &[],
            &[0x66],
            &[0x67],
            &[0xf0],
            &[0xf2],
            &[0xf3],
            &[0x64],
            &[0x2e],
            &[0x36, 0x66],
            &[0x26, 0x67],
            &[0x66, 0xf3],
            &[0xf3, 0x66, 0x65],
            &[0xf2, 0xf3],
            &[0x40],
            &[0x48],
            &[0x4f],
            &[0x66, 0x45],
            &[0x4a, 0x66],
        ];
        let mut random = 0x1234_5678_9abc_def1u64;
        let mut counts = [0; 2];
        for (code, bits) in [(Code::Bits16, 16), (Code::Bits32, 32), (Code::Bits64, 64)] {
            for prefix in prefixes {
                for opcode in 0..0x200u32 {
                    for operands in 0..=0xffu8 {
                        let mut bytes: Vec<u8> = prefix.into();
                        if opcode >= 0x100 {
                            bytes.push(0x0f);
                        }
                        bytes.extend([opcode as u8, operands]);
                        while bytes.len() < LONGEST {
                            random ^= random << 13;
                            random ^= random >> 7;
                            random ^= random << 17;
                            bytes.push(random as u8);
                        }
                        // Also `lock` where the CPU does not take it.
                        let options = DecoderOptions::AMD | DecoderOptions::NO_INVALID_CHECK;
                        let other = Other::with_ip(bits, &bytes, 0x1000, options).decode();
                        match decode(&bytes, code) {
                            Ok(own) => {
                                let what = difference(&own, &other);
                                assert_eq!(what, None, "{bytes:x?}: {own:?}, {other:?}");
                                counts[0] += 1;
                                let end = own.length as usize - 1;
                                let short = decode(&bytes[..end], code);
                                assert_eq!(short, Err(Unread::Short), "{bytes:x?}");
                            }
                            Err(Unread::Short) => panic!("{bytes:x?}"),
                            Err(Unread::Unknown) => {
                                assert!(!is_ours(&other), "{bytes:x?}: {other:?}");
                                counts[1] += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(counts[0] > 500_000 && counts[1] > 500_000, "{counts:?}");
    }

    #[test]
    fn an_instruction_has_an_end() {
        // One that is as long as may be, and one byte too much.
        let mut bytes = [0x66; 17];
        bytes[13..15].copy_from_slice(&[0x89, 0x08]);
        assert_eq!(decode(&bytes, Code::Bits64).map(|own| own.length), Ok(15));
        bytes[13..].copy_from_slice(&[0x66, 0x89, 0x08, 0]);
        assert_eq!(decode(&bytes, Code::Bits64), Err(Unread::Unknown));
        assert_eq!(decode(&bytes[..14], Code::Bits64), Err(Unread::Short));
        assert_eq!(decode(&[], Code::Bits32), Err(Unread::Short));
    }

    #[test]
    fn writes_of_control_registers() {
        let all = |control, from, length| Ok((ControlWrite::All { control, from }, length));
        let read = |bytes: &[u8]| decode_control_write(bytes, Code::Bits64);
        // `mov cr0, rax`, `mov cr4, r9`, `mov cr8, rcx` and `lmsw dx`.
        assert_eq!(read(&[0x0f, 0x22, 0xc0]), all(0, 0, 3));
        assert_eq!(read(&[0x41, 0x0f, 0x22, 0xe1, 0x90]), all(4, 9, 4));
        assert_eq!(read(&[0x44, 0x0f, 0x22, 0xc1]), all(8, 1, 4));
        let word = ControlWrite::Word { from: 2 };
        assert_eq!(read(&[0x0f, 0x01, 0xf2]), Ok((word, 3)));
        // `lmsw [rdx]`, `mov rax, cr0`, `nop`, and half of the first.
        for bytes in [&[0x0f, 0x01, 0x32][..], &[0x0f, 0x20, 0xc0], &[0x90]] {
            assert_eq!(read(bytes), Err(Unread::Unknown));
        }
        assert_eq!(read(&[0x0f, 0x22]), Err(Unread::Short));

        assert_eq!(word.new_cr0(0x8000_0011, 0xfffe), 0x8000_001f);
        let write = ControlWrite::All {
            control: 0,
            from: 0,
        };
        assert_eq!(write.new_cr0(0x11, 0x10), 0x10);
    }
}
