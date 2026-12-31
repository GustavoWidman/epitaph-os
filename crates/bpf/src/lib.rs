//! Classic BPF: the little programs a process hands the kernel to judge
//! its system calls and a socket's packets with.
//!
//! [`Program::for_packets`] and [`Program::for_seccomp`] check the raw
//! instructions the way Linux does and decode them into a form that cannot
//! express a bad one: no operation outside the language, no jump past the
//! end, no read of scratch memory nothing stored to, and a return at the
//! end. Every jump goes forward, so a checked program ends.
//!
//! The extended programs of control groups have a module for each kind:
//! [`device`] for those that limit devices, [`skb`] for those that see
//! packets and [`socket`] for those that see sockets and their addresses.
//! [`map`] is what they know of maps.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod arithmetic;
pub mod device;
pub mod map;
pub mod skb;
pub mod socket;

use alloc::vec::Vec;

/// The most instructions one program has, `BPF_MAXINSNS`.
pub const MAX_INSTRUCTIONS: usize = 4096;
/// The words of scratch memory, `BPF_MEMWORDS`.
const MEMORY_WORDS: usize = 16;

/// A raw instruction, `struct sock_filter`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Instruction {
    pub code: u16,
    pub jump_true: u8,
    pub jump_false: u8,
    pub k: u32,
}

impl Instruction {
    /// The size of one instruction in a process's memory.
    pub const SIZE: usize = 8;

    pub fn decode(bytes: [u8; Instruction::SIZE]) -> Instruction {
        let [c0, c1, jump_true, jump_false, k @ ..] = bytes;
        Instruction {
            code: u16::from_ne_bytes([c0, c1]),
            jump_true,
            jump_false,
            k: u32::from_ne_bytes(k),
        }
    }

    pub fn encode(self) -> [u8; Instruction::SIZE] {
        let [c0, c1] = self.code.to_ne_bytes();
        let [k0, k1, k2, k3] = self.k.to_ne_bytes();
        [c0, c1, self.jump_true, self.jump_false, k0, k1, k2, k3]
    }
}

/// Why a program is refused. Linux answers `EINVAL` for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It has no instructions, or more than [`MAX_INSTRUCTIONS`].
    Length,
    /// An operation the language, or this use of it, does not have.
    Operation(usize),
    /// A constant divisor of zero, or a constant shift of 32 or more.
    Constant(usize),
    /// A jump past the last instruction.
    Jump(usize),
    /// Scratch memory that is out of range, or that some way to the
    /// instruction stores nothing to.
    Memory(usize),
    /// A load at an offset the data does not have.
    Load(usize),
    /// The last instruction is not a return.
    NoReturn,
    /// There is no memory for the program.
    NoRoom,
}

/// How much a load takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    Word,
    Half,
    Byte,
}

impl Size {
    pub(crate) fn bytes(self) -> usize {
        match self {
            Size::Word => 4,
            Size::Half => 2,
            Size::Byte => 1,
        }
    }
}

/// What a program looks at.
pub trait Data {
    fn len(&self) -> u32;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The value at `offset`, or `None` if it does not lie within the data.
    fn load(&self, offset: u32, size: Size) -> Option<u32>;

    /// What is known about the data besides its bytes. A program that asks
    /// for what is not ends with 0.
    fn ancillary(&self, _what: Ancillary) -> Option<u32> {
        None
    }
}

/// What a program may ask about a packet besides its bytes, with a load at
/// an offset from `SKF_AD_OFF` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ancillary {
    /// The ethertype the packet came with.
    Protocol,
    /// `PACKET_HOST` and its kin.
    PacketType,
    /// The index of the interface it passed.
    Interface,
    /// The VLAN tag it came with besides its bytes: priority, drop hint and
    /// number.
    VlanTag,
    /// Whether it came with one.
    VlanTagPresent,
    /// The ethertype of the tag.
    VlanProtocol,
}

impl Ancillary {
    /// `SKF_AD_OFF`.
    const START: u32 = 0xffff_f000;

    fn at(offset: u32) -> Option<Ancillary> {
        match offset.checked_sub(Ancillary::START)? {
            0 => Some(Ancillary::Protocol),
            4 => Some(Ancillary::PacketType),
            8 => Some(Ancillary::Interface),
            44 => Some(Ancillary::VlanTag),
            48 => Some(Ancillary::VlanTagPresent),
            60 => Some(Ancillary::VlanProtocol),
            _ => None,
        }
    }

    fn offset(self) -> u32 {
        let from_start = match self {
            Ancillary::Protocol => 0,
            Ancillary::PacketType => 4,
            Ancillary::Interface => 8,
            Ancillary::VlanTag => 44,
            Ancillary::VlanTagPresent => 48,
            Ancillary::VlanProtocol => 60,
        };
        Ancillary::START + from_start
    }
}

impl<D: Data + ?Sized> Data for &D {
    fn len(&self) -> u32 {
        (**self).len()
    }

    fn load(&self, offset: u32, size: Size) -> Option<u32> {
        (**self).load(offset, size)
    }

    fn ancillary(&self, what: Ancillary) -> Option<u32> {
        (**self).ancillary(what)
    }
}

/// A packet, whose values are in network order.
impl Data for [u8] {
    fn len(&self) -> u32 {
        <[u8]>::len(self) as u32
    }

    fn load(&self, offset: u32, size: Size) -> Option<u32> {
        let rest = self.get(offset as usize..)?;
        Some(match size {
            Size::Word => u32::from_be_bytes(*rest.first_chunk()?),
            Size::Half => u16::from_be_bytes(*rest.first_chunk()?).into(),
            Size::Byte => (*rest.first()?).into(),
        })
    }
}

/// `struct seccomp_data` as words: the call's number, the architecture,
/// the instruction pointer and six arguments, the last two in halves with
/// the low one first.
pub type SeccompData = [u32; SECCOMP_WORDS];

const SECCOMP_WORDS: usize = 16;

impl Data for SeccompData {
    fn len(&self) -> u32 {
        (SECCOMP_WORDS * 4) as u32
    }

    fn load(&self, offset: u32, size: Size) -> Option<u32> {
        if size != Size::Word || !offset.is_multiple_of(4) {
            return None;
        }
        self.get(offset as usize / 4).copied()
    }
}

/// The second operand of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// The constant of the instruction.
    K(u32),
    /// The index register.
    X,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arithmetic {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    ShiftLeft,
    ShiftRight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Test {
    Equal,
    Greater,
    GreaterOrEqual,
    AnyBit,
}

/// A checked instruction. `A` is the accumulator, `X` the index register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    LoadA(Size, u32),
    LoadAncillary(Ancillary),
    /// At `X` plus the constant.
    LoadIndirect(Size, u32),
    /// `X` becomes the length of the IP header at the offset.
    LoadHeaderLength(u32),
    SetA(u32),
    SetX(u32),
    LengthToA,
    LengthToX,
    MemoryToA(u8),
    MemoryToX(u8),
    StoreA(u8),
    StoreX(u8),
    Compute(Arithmetic, Source),
    Negate,
    /// How many instructions to skip.
    Jump(u32),
    Branch(Test, Source, u8, u8),
    Return(u32),
    ReturnA,
    AToX,
    XToA,
}

/// A program that passed the checks.
#[derive(Debug, PartialEq, Eq)]
pub struct Program(Vec<Op>);

impl Program {
    /// The memory that each instruction of a checked program takes, in bytes.
    pub const INSTRUCTION_SIZE: usize = size_of::<Op>();

    /// Checks a program that looks at packets, as `SO_ATTACH_FILTER` does.
    /// Of Linux's loads of what is not in the packet it has those of
    /// [`Ancillary`] and refuses the others, so that a process learns that
    /// it has to filter by itself.
    pub fn for_packets(raw: &[Instruction]) -> Result<Program, Refused> {
        let mut program = Program::check(raw)?;
        for (at, op) in program.0.iter_mut().enumerate() {
            match *op {
                Op::LoadA(_, offset) if offset >= Ancillary::START => {
                    let what = Ancillary::at(offset).ok_or(Refused::Load(at))?;
                    *op = Op::LoadAncillary(what);
                }
                _ => {}
            }
        }
        Ok(program)
    }

    /// Checks a program that looks at system calls: it loads only aligned
    /// words of [`SeccompData`], and takes no remainders.
    pub fn for_seccomp(raw: &[Instruction]) -> Result<Program, Refused> {
        let program = Program::check(raw)?;
        let loads_word =
            |offset: u32| offset.is_multiple_of(4) && offset < (SECCOMP_WORDS * 4) as u32;
        for (at, op) in program.0.iter().enumerate() {
            match *op {
                Op::LoadA(Size::Word, offset) if loads_word(offset) => {}
                Op::LoadA(Size::Word, _) => return Err(Refused::Load(at)),
                Op::LoadA(..)
                | Op::LoadIndirect(..)
                | Op::LoadHeaderLength(_)
                | Op::Compute(Arithmetic::Mod, _) => return Err(Refused::Operation(at)),
                _ => {}
            }
        }
        Ok(program)
    }

    fn check(raw: &[Instruction]) -> Result<Program, Refused> {
        if raw.is_empty() || raw.len() > MAX_INSTRUCTIONS {
            return Err(Refused::Length);
        }
        let mut ops = room(raw.len())?;
        for (at, instruction) in raw.iter().enumerate() {
            ops.push(decode(*instruction, at)?);
        }
        check_jumps(&ops)?;
        check_memory(&ops)?;
        match ops.last() {
            Some(Op::Return(_) | Op::ReturnA) => Ok(Program(ops)),
            _ => Err(Refused::NoReturn),
        }
    }

    /// How many instructions the program has.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Instructions that the same check makes this program of. What had no
    /// meaning in those that it was made of is 0.
    pub fn instructions(&self) -> impl ExactSizeIterator<Item = Instruction> + '_ {
        self.0.iter().map(|op| encode(*op))
    }

    /// Runs the program on `data`. A load past the end and a division by
    /// zero end it with 0, as on Linux.
    pub fn run<D: Data + ?Sized>(&self, data: &D) -> u32 {
        self.steps(data).unwrap_or(0)
    }

    fn steps<D: Data + ?Sized>(&self, data: &D) -> Option<u32> {
        let (mut a, mut x) = (0u32, 0u32);
        let mut memory = [0u32; MEMORY_WORDS];
        let mut at = 0usize;
        loop {
            let op = *self.0.get(at)?;
            at += 1;
            match op {
                Op::LoadA(size, offset) => a = data.load(offset, size)?,
                Op::LoadAncillary(what) => a = data.ancillary(what)?,
                Op::LoadIndirect(size, offset) => a = data.load(x.checked_add(offset)?, size)?,
                Op::LoadHeaderLength(offset) => {
                    x = (data.load(offset, Size::Byte)? & 0xf) * 4;
                }
                Op::SetA(value) => a = value,
                Op::SetX(value) => x = value,
                Op::LengthToA => a = data.len(),
                Op::LengthToX => x = data.len(),
                Op::MemoryToA(word) => a = memory[usize::from(word)],
                Op::MemoryToX(word) => x = memory[usize::from(word)],
                Op::StoreA(word) => memory[usize::from(word)] = a,
                Op::StoreX(word) => memory[usize::from(word)] = x,
                Op::Compute(how, source) => a = compute(how, a, source.value(x))?,
                Op::Negate => a = a.wrapping_neg(),
                Op::Jump(skip) => at += skip as usize,
                Op::Branch(test, source, then, otherwise) => {
                    let value = source.value(x);
                    let holds = match test {
                        Test::Equal => a == value,
                        Test::Greater => a > value,
                        Test::GreaterOrEqual => a >= value,
                        Test::AnyBit => a & value != 0,
                    };
                    at += usize::from(if holds { then } else { otherwise });
                }
                Op::Return(value) => return Some(value),
                Op::ReturnA => return Some(a),
                Op::AToX => x = a,
                Op::XToA => a = x,
            }
        }
    }
}

impl Source {
    fn value(self, x: u32) -> u32 {
        match self {
            Source::K(value) => value,
            Source::X => x,
        }
    }
}

/// `None` for a division by zero. A shift counts modulo 32.
fn compute(how: Arithmetic, a: u32, value: u32) -> Option<u32> {
    Some(match how {
        Arithmetic::Add => a.wrapping_add(value),
        Arithmetic::Sub => a.wrapping_sub(value),
        Arithmetic::Mul => a.wrapping_mul(value),
        Arithmetic::Div => a.checked_div(value)?,
        Arithmetic::Mod => a.checked_rem(value)?,
        Arithmetic::And => a & value,
        Arithmetic::Or => a | value,
        Arithmetic::Xor => a ^ value,
        Arithmetic::ShiftLeft => a.wrapping_shl(value),
        Arithmetic::ShiftRight => a.wrapping_shr(value),
    })
}

// The parts of an instruction's code.
const CLASS: u16 = 0x07;
const LD: u16 = 0x00;
const LDX: u16 = 0x01;
const ST: u16 = 0x02;
const STX: u16 = 0x03;
const ALU: u16 = 0x04;
const JMP: u16 = 0x05;
const RET: u16 = 0x06;
const MISC: u16 = 0x07;
const SOURCE_X: u16 = 0x08;
const IMM: u16 = 0x00;
const ABS: u16 = 0x20;
const IND: u16 = 0x40;
const MEM: u16 = 0x60;
const LEN: u16 = 0x80;
const MSH: u16 = 0xa0;
const HALF: u16 = 0x08;
const BYTE: u16 = 0x10;

fn decode(raw: Instruction, at: usize) -> Result<Op, Refused> {
    let Instruction { code, k, .. } = raw;
    let unknown = Refused::Operation(at);
    let memory = || match u8::try_from(k) {
        Ok(word) if usize::from(word) < MEMORY_WORDS => Ok(word),
        _ => Err(Refused::Memory(at)),
    };
    let size = || match code & 0x18 {
        0x00 => Ok(Size::Word),
        HALF => Ok(Size::Half),
        BYTE => Ok(Size::Byte),
        _ => Err(unknown),
    };
    let source = match code & SOURCE_X {
        0 => Source::K(k),
        _ => Source::X,
    };
    let rest = code & !CLASS;
    Ok(match code & CLASS {
        LD => match rest {
            IMM => Op::SetA(k),
            MEM => Op::MemoryToA(memory()?),
            LEN => Op::LengthToA,
            _ => match rest & !0x18 {
                ABS => Op::LoadA(size()?, k),
                IND => Op::LoadIndirect(size()?, k),
                _ => return Err(unknown),
            },
        },
        LDX => match rest {
            IMM => Op::SetX(k),
            MEM => Op::MemoryToX(memory()?),
            LEN => Op::LengthToX,
            rest if rest == MSH | BYTE => Op::LoadHeaderLength(k),
            _ => return Err(unknown),
        },
        ST if rest == 0 => Op::StoreA(memory()?),
        STX if rest == 0 => Op::StoreX(memory()?),
        ALU => {
            let how = match rest & !SOURCE_X {
                0x00 => Arithmetic::Add,
                0x10 => Arithmetic::Sub,
                0x20 => Arithmetic::Mul,
                0x30 => Arithmetic::Div,
                0x40 => Arithmetic::Or,
                0x50 => Arithmetic::And,
                0x60 => Arithmetic::ShiftLeft,
                0x70 => Arithmetic::ShiftRight,
                0x80 if source != Source::X => return Ok(Op::Negate),
                0x90 => Arithmetic::Mod,
                0xa0 => Arithmetic::Xor,
                _ => return Err(unknown),
            };
            match (how, source) {
                (Arithmetic::Div | Arithmetic::Mod, Source::K(0))
                | (Arithmetic::ShiftLeft | Arithmetic::ShiftRight, Source::K(32..)) => {
                    return Err(Refused::Constant(at))
                }
                _ => Op::Compute(how, source),
            }
        }
        JMP => {
            let test = match rest & !SOURCE_X {
                0x00 if rest == 0 => return Ok(Op::Jump(k)),
                0x10 => Test::Equal,
                0x20 => Test::Greater,
                0x30 => Test::GreaterOrEqual,
                0x40 => Test::AnyBit,
                _ => return Err(unknown),
            };
            Op::Branch(test, source, raw.jump_true, raw.jump_false)
        }
        RET => match rest {
            0x00 => Op::Return(k),
            0x10 => Op::ReturnA,
            _ => return Err(unknown),
        },
        MISC => match rest {
            0x00 => Op::AToX,
            0x80 => Op::XToA,
            _ => return Err(unknown),
        },
        _ => return Err(unknown),
    })
}

/// What [`decode`] makes `op` of.
fn encode(op: Op) -> Instruction {
    let of_size = |size| match size {
        Size::Word => 0x00,
        Size::Half => HALF,
        Size::Byte => BYTE,
    };
    let of_source = |source| match source {
        Source::K(k) => (0, k),
        Source::X => (SOURCE_X, 0),
    };
    let (mut jump_true, mut jump_false) = (0, 0);
    let (code, k) = match op {
        Op::LoadA(size, offset) => (LD | ABS | of_size(size), offset),
        Op::LoadAncillary(what) => (LD | ABS, what.offset()),
        Op::LoadIndirect(size, offset) => (LD | IND | of_size(size), offset),
        Op::LoadHeaderLength(offset) => (LDX | MSH | BYTE, offset),
        Op::SetA(value) => (LD | IMM, value),
        Op::SetX(value) => (LDX | IMM, value),
        Op::LengthToA => (LD | LEN, 0),
        Op::LengthToX => (LDX | LEN, 0),
        Op::MemoryToA(word) => (LD | MEM, word.into()),
        Op::MemoryToX(word) => (LDX | MEM, word.into()),
        Op::StoreA(word) => (ST, word.into()),
        Op::StoreX(word) => (STX, word.into()),
        Op::Compute(how, source) => {
            let how = match how {
                Arithmetic::Add => 0x00,
                Arithmetic::Sub => 0x10,
                Arithmetic::Mul => 0x20,
                Arithmetic::Div => 0x30,
                Arithmetic::Or => 0x40,
                Arithmetic::And => 0x50,
                Arithmetic::ShiftLeft => 0x60,
                Arithmetic::ShiftRight => 0x70,
                Arithmetic::Mod => 0x90,
                Arithmetic::Xor => 0xa0,
            };
            let (from, k) = of_source(source);
            (ALU | how | from, k)
        }
        Op::Negate => (ALU | 0x80, 0),
        Op::Jump(skip) => (JMP, skip),
        Op::Branch(test, source, then, otherwise) => {
            let test = match test {
                Test::Equal => 0x10,
                Test::Greater => 0x20,
                Test::GreaterOrEqual => 0x30,
                Test::AnyBit => 0x40,
            };
            (jump_true, jump_false) = (then, otherwise);
            let (from, k) = of_source(source);
            (JMP | test | from, k)
        }
        Op::Return(value) => (RET, value),
        Op::ReturnA => (RET | 0x10, 0),
        Op::AToX => (MISC, 0),
        Op::XToA => (MISC | 0x80, 0),
    };
    Instruction {
        code,
        jump_true,
        jump_false,
        k,
    }
}

/// Where each way out of the instruction at `at` leads.
fn targets(op: Op, at: usize) -> impl Iterator<Item = usize> {
    let skips = match op {
        Op::Jump(skip) => [Some(skip), None],
        Op::Branch(_, _, then, otherwise) => [Some(then.into()), Some(otherwise.into())],
        Op::Return(_) | Op::ReturnA => [None, None],
        _ => [Some(0), None],
    };
    skips
        .into_iter()
        .flatten()
        .map(move |skip| (at + 1).saturating_add(skip as usize))
}

/// An empty list with room for `count`.
fn room<T>(count: usize) -> Result<Vec<T>, Refused> {
    let mut list = Vec::new();
    let reserved = list.try_reserve_exact(count);
    reserved.map_err(|_| Refused::NoRoom)?;
    Ok(list)
}

fn check_jumps(ops: &[Op]) -> Result<(), Refused> {
    for (at, &op) in ops.iter().enumerate() {
        let jumps = matches!(op, Op::Jump(_) | Op::Branch(..));
        if jumps && targets(op, at).any(|target| target >= ops.len()) {
            return Err(Refused::Jump(at));
        }
    }
    Ok(())
}

/// Checks that every way to a read of scratch memory stores to it first.
fn check_memory(ops: &[Op]) -> Result<(), Refused> {
    // What has been stored on every way to each instruction, a bit a word.
    let mut stored = room(ops.len())?;
    stored.resize(ops.len(), u16::MAX);
    stored[0] = 0;
    for (at, &op) in ops.iter().enumerate() {
        let mut now = stored[at];
        match op {
            Op::StoreA(word) | Op::StoreX(word) => now |= 1 << word,
            Op::MemoryToA(word) | Op::MemoryToX(word) if now & (1 << word) == 0 => {
                return Err(Refused::Memory(at));
            }
            _ => {}
        }
        for target in targets(op, at) {
            if let Some(stored) = stored.get_mut(target) {
                *stored &= now;
            }
        }
    }
    Ok(())
}
