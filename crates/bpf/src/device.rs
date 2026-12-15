//! Extended BPF programs of one kind, `BPF_PROG_TYPE_CGROUP_DEVICE`, which
//! say what the processes of a control group may do with a device.
//!
//! Container runtimes generate these: they load the fields of the
//! [`Request`] into registers, compare them, and return whether to allow it.
//! [`Program::check`] takes that much of the language: arithmetic and
//! comparisons on registers, loads from the request and jumps forward. What
//! Linux offers beyond it is refused: maps, calls, a stack and loops. A
//! checked program reads only registers that hold a number on every way to
//! the instruction, and ends, because every jump goes forward.

use alloc::vec::Vec;

/// The most instructions a program has. Linux takes more, but no list of
/// devices is that long.
pub const MAX_INSTRUCTIONS: usize = 1 << 16;

const REGISTERS: usize = 11;
/// The size of `struct bpf_cgroup_dev_ctx`.
const REQUEST_SIZE: i16 = 12;

/// A raw instruction, `struct bpf_insn`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Instruction {
    pub code: u8,
    /// The register written to, and the first one compared.
    pub to: u8,
    pub from: u8,
    pub offset: i16,
    pub value: i32,
}

impl Instruction {
    /// The size of one instruction in a process's memory.
    pub const SIZE: usize = 8;

    pub fn decode(bytes: [u8; Instruction::SIZE]) -> Instruction {
        let [code, registers, o0, o1, value @ ..] = bytes;
        Instruction {
            code,
            to: registers & 0xf,
            from: registers >> 4,
            offset: i16::from_ne_bytes([o0, o1]),
            value: i32::from_ne_bytes(value),
        }
    }

    pub fn encode(self) -> [u8; Instruction::SIZE] {
        let [o0, o1] = self.offset.to_ne_bytes();
        let [v0, v1, v2, v3] = self.value.to_ne_bytes();
        let registers = self.to | self.from << 4;
        [self.code, registers, o0, o1, v0, v1, v2, v3]
    }
}

/// Why a program is refused, with the instruction that is at fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It has no instructions, or more than [`MAX_INSTRUCTIONS`].
    Length,
    /// An operation that these programs do not have, or one with something
    /// in a field it does not use.
    Operation(usize),
    /// A register there is none of, or the one that cannot be written.
    Register(usize),
    /// A constant divisor of zero, or a constant shift by all the bits or
    /// more.
    Constant(usize),
    /// A jump back or past the last instruction, or a last instruction that
    /// does not end the program.
    Jump(usize),
    /// No way leads to the instruction.
    Unreachable(usize),
    /// A register that holds no number on some way to the instruction.
    Unset(usize),
    /// A load from something other than the request, or at an offset it does
    /// not have.
    Load(usize),
}

/// What a process asks to do with a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub block: bool,
    pub make: bool,
    pub read: bool,
    pub write: bool,
    pub major: u32,
    pub minor: u32,
}

impl Request {
    /// What a program loads: `access_type`, `major` and `minor`.
    fn words(self) -> [u32; 3] {
        let kind = if self.block { 1 } else { 2 };
        let access = u32::from(self.make) | u32::from(self.read) << 1 | u32::from(self.write) << 2;
        [access << 16 | kind, self.major, self.minor]
    }
}

#[derive(Clone, Copy, Debug)]
enum Operand {
    Register(usize),
    Value(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Math {
    Add,
    Subtract,
    Multiply,
    Divide,
    Or,
    And,
    Left,
    Right,
    Negate,
    Remainder,
    Xor,
    Move,
    RightSigned,
}

#[derive(Clone, Copy, Debug)]
enum Test {
    Equal,
    Greater,
    GreaterEqual,
    AnyBit,
    NotEqual,
    GreaterSigned,
    GreaterEqualSigned,
    Less,
    LessEqual,
    LessSigned,
    LessEqualSigned,
}

/// `wide` operations are on 64 bits, the others on the low 32, and those
/// clear the rest of what they write.
#[derive(Clone, Copy, Debug)]
enum Operation {
    /// `bytes` of the request at `at`, which lie in one word of it.
    Load {
        to: usize,
        from: usize,
        at: usize,
        bytes: usize,
    },
    Math {
        what: Math,
        wide: bool,
        to: usize,
        with: Operand,
    },
    /// Jumps when the test holds of `left` and `right`.
    Branch {
        test: Test,
        wide: bool,
        left: usize,
        right: Operand,
        target: usize,
    },
    Jump(usize),
    Exit,
}

/// What a register holds where an instruction runs, whichever way led there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holds {
    Nothing,
    Number,
    Request,
}

type Registers = [Holds; REGISTERS];

/// A checked program.
#[derive(Debug)]
pub struct Program {
    raw: Vec<Instruction>,
    operations: Vec<Operation>,
}

impl Program {
    pub fn check(raw: Vec<Instruction>) -> Result<Program, Refused> {
        if raw.is_empty() || raw.len() > MAX_INSTRUCTIONS {
            return Err(Refused::Length);
        }
        let operations: Vec<Operation> = raw
            .iter()
            .enumerate()
            .map(|(at, instruction)| operation(at, instruction, raw.len()))
            .collect::<Result<_, _>>()?;
        if !operations.last().is_some_and(ends) {
            return Err(Refused::Jump(raw.len() - 1));
        }
        check_registers(&operations)?;
        Ok(Program { raw, operations })
    }

    pub fn instructions(&self) -> &[Instruction] {
        &self.raw
    }

    /// Whether the program allows `request`.
    pub fn allows(&self, request: Request) -> bool {
        let words = request.words();
        let mut registers = [0u64; REGISTERS];
        let mut at = 0;
        loop {
            let value = |operand: Operand| match operand {
                Operand::Register(register) => registers[register],
                Operand::Value(value) => value as u64,
            };
            let mut next = at + 1;
            match self.operations[at] {
                Operation::Load {
                    to,
                    at: from,
                    bytes,
                    ..
                } => {
                    let word = words[from / 4].to_le_bytes();
                    let mut loaded = [0; 8];
                    loaded[..bytes].copy_from_slice(&word[from % 4..][..bytes]);
                    registers[to] = u64::from_le_bytes(loaded);
                }
                Operation::Math {
                    what,
                    wide,
                    to,
                    with,
                } => registers[to] = math(what, wide, registers[to], value(with)),
                Operation::Branch {
                    test,
                    wide,
                    left,
                    right,
                    target,
                } => {
                    if holds(test, wide, registers[left], value(right)) {
                        next = target;
                    }
                }
                Operation::Jump(target) => next = target,
                Operation::Exit => return registers[0] as u32 != 0,
            }
            at = next;
        }
    }
}

fn math(what: Math, wide: bool, left: u64, right: u64) -> u64 {
    let bits = if wide { 64 } else { 32 };
    let (left, right) = match wide {
        true => (left, right),
        false => (u64::from(left as u32), u64::from(right as u32)),
    };
    let shift = (right % bits) as u32;
    let result = match what {
        Math::Add => left.wrapping_add(right),
        Math::Subtract => left.wrapping_sub(right),
        Math::Multiply => left.wrapping_mul(right),
        Math::Divide => left.checked_div(right).unwrap_or(0),
        Math::Remainder => left.checked_rem(right).unwrap_or(left),
        Math::Or => left | right,
        Math::And => left & right,
        Math::Xor => left ^ right,
        Math::Left => left << shift,
        Math::Right => left >> shift,
        Math::RightSigned if wide => (left as i64 >> shift) as u64,
        Math::RightSigned => (left as i32 >> shift) as u64,
        Math::Negate => left.wrapping_neg(),
        Math::Move => right,
    };
    match wide {
        true => result,
        false => u64::from(result as u32),
    }
}

fn holds(test: Test, wide: bool, left: u64, right: u64) -> bool {
    let (left, right) = match wide {
        true => (left as i64, right as i64),
        false => (i64::from(left as i32), i64::from(right as i32)),
    };
    // Extending the sign of both keeps their order without one too.
    let (bare_left, bare_right) = (left as u64, right as u64);
    match test {
        Test::Equal => left == right,
        Test::NotEqual => left != right,
        Test::AnyBit => left & right != 0,
        Test::Greater => bare_left > bare_right,
        Test::GreaterEqual => bare_left >= bare_right,
        Test::Less => bare_left < bare_right,
        Test::LessEqual => bare_left <= bare_right,
        Test::GreaterSigned => left > right,
        Test::GreaterEqualSigned => left >= right,
        Test::LessSigned => left < right,
        Test::LessEqualSigned => left <= right,
    }
}

/// Instruction `at` of a program of `length`, if the language has it.
fn operation(at: usize, raw: &Instruction, length: usize) -> Result<Operation, Refused> {
    const LOAD_FROM_REGISTER: u8 = 0x01;
    const MATH: u8 = 0x04;
    const JUMP: u8 = 0x05;
    const JUMP_NARROW: u8 = 0x06;
    const MATH_WIDE: u8 = 0x07;
    /// The second operand is a register and not the value.
    const REGISTER: u8 = 0x08;

    let unknown = Err(Refused::Operation(at));
    let (to, from) = (usize::from(raw.to), usize::from(raw.from));
    if to >= REGISTERS || from >= REGISTERS {
        return Err(Refused::Register(at));
    }
    let by_register = raw.code & REGISTER != 0;
    let with = match by_register {
        true => Operand::Register(from),
        false => Operand::Value(raw.value),
    };
    let unused_is_clear = match by_register {
        true => raw.value == 0,
        false => raw.from == 0,
    };
    let target = |offset: i64| {
        let target = at as i64 + 1 + offset;
        match usize::try_from(target) {
            Ok(target) if target > at && target < length => Ok(target),
            _ => Err(Refused::Jump(at)),
        }
    };
    // The last register, the frame pointer, is only read.
    let written = |operation| match to == REGISTERS - 1 {
        true => Err(Refused::Register(at)),
        false => Ok(operation),
    };
    match raw.code & 0x07 {
        LOAD_FROM_REGISTER => {
            // `BPF_MEM` with a word, a half or a byte.
            let bytes = match raw.code & 0xf8 {
                0x60 => 4,
                0x68 => 2,
                0x70 => 1,
                _ => return unknown,
            };
            if raw.value != 0 {
                return unknown;
            }
            let within = (0..REQUEST_SIZE).contains(&raw.offset);
            let start = usize::from(raw.offset.unsigned_abs());
            // Only the first field may be read in parts.
            if !within || !start.is_multiple_of(bytes) || start >= 4 && bytes != 4 {
                return Err(Refused::Load(at));
            }
            written(Operation::Load {
                to,
                from,
                at: start,
                bytes,
            })
        }
        class @ (MATH | MATH_WIDE) => {
            let wide = class == MATH_WIDE;
            let what = match raw.code >> 4 {
                0x0 => Math::Add,
                0x1 => Math::Subtract,
                0x2 => Math::Multiply,
                0x3 => Math::Divide,
                0x4 => Math::Or,
                0x5 => Math::And,
                0x6 => Math::Left,
                0x7 => Math::Right,
                0x8 => Math::Negate,
                0x9 => Math::Remainder,
                0xa => Math::Xor,
                0xb => Math::Move,
                0xc => Math::RightSigned,
                _ => return unknown,
            };
            if raw.offset != 0 || !unused_is_clear {
                return unknown;
            }
            if what == Math::Negate && (by_register || raw.value != 0) {
                return unknown;
            }
            if let Operand::Value(value) = with {
                let bits = if wide { 64 } else { 32 };
                let bad = match what {
                    Math::Divide | Math::Remainder => value == 0,
                    Math::Left | Math::Right | Math::RightSigned => !(0..bits).contains(&value),
                    _ => false,
                };
                if bad {
                    return Err(Refused::Constant(at));
                }
            }
            written(Operation::Math {
                what,
                wide,
                to,
                with,
            })
        }
        class @ (JUMP | JUMP_NARROW) => {
            let wide = class == JUMP;
            let test = match raw.code >> 4 {
                0x0 => {
                    // The narrow one has its distance in the value.
                    let (distance, unused) = match wide {
                        true => (i64::from(raw.offset), raw.value),
                        false => (i64::from(raw.value), i32::from(raw.offset)),
                    };
                    if by_register || unused != 0 || to != 0 || from != 0 {
                        return unknown;
                    }
                    return Ok(Operation::Jump(target(distance)?));
                }
                0x1 => Test::Equal,
                0x2 => Test::Greater,
                0x3 => Test::GreaterEqual,
                0x4 => Test::AnyBit,
                0x5 => Test::NotEqual,
                0x6 => Test::GreaterSigned,
                0x7 => Test::GreaterEqualSigned,
                0x9 if wide => {
                    let clear = (to, from, raw.offset, raw.value) == (0, 0, 0, 0);
                    return match clear && !by_register {
                        true => Ok(Operation::Exit),
                        false => unknown,
                    };
                }
                0xa => Test::Less,
                0xb => Test::LessEqual,
                0xc => Test::LessSigned,
                0xd => Test::LessEqualSigned,
                _ => return unknown,
            };
            if !unused_is_clear {
                return unknown;
            }
            Ok(Operation::Branch {
                test,
                wide,
                left: to,
                right: with,
                target: target(i64::from(raw.offset))?,
            })
        }
        _ => unknown,
    }
}

/// Whether no instruction has to follow.
fn ends(operation: &Operation) -> bool {
    matches!(operation, Operation::Exit | Operation::Jump(_))
}

/// Makes sure that every instruction can run, and finds in its registers
/// what it needs. One pass is enough, because all jumps go forward.
fn check_registers(operations: &[Operation]) -> Result<(), Refused> {
    let mut before: Vec<Option<Registers>> = alloc::vec![None; operations.len()];
    let mut start = [Holds::Nothing; REGISTERS];
    start[1] = Holds::Request;
    before[0] = Some(start);
    for (at, operation) in operations.iter().enumerate() {
        let mut registers = before[at].ok_or(Refused::Unreachable(at))?;
        let number = |registers: &Registers, operand: Operand| match operand {
            Operand::Register(register) if registers[register] != Holds::Number => {
                Err(Refused::Unset(at))
            }
            _ => Ok(()),
        };
        let (next, target) = match *operation {
            Operation::Load { to, from, .. } => {
                if registers[from] != Holds::Request {
                    return Err(Refused::Load(at));
                }
                registers[to] = Holds::Number;
                (true, None)
            }
            Operation::Math {
                what: Math::Move,
                wide: true,
                to,
                with: Operand::Register(from),
            } => {
                if registers[from] == Holds::Nothing {
                    return Err(Refused::Unset(at));
                }
                registers[to] = registers[from];
                (true, None)
            }
            Operation::Math { what, to, with, .. } => {
                number(&registers, with)?;
                if what != Math::Move {
                    number(&registers, Operand::Register(to))?;
                }
                registers[to] = Holds::Number;
                (true, None)
            }
            Operation::Branch {
                left,
                right,
                target,
                ..
            } => {
                number(&registers, Operand::Register(left))?;
                number(&registers, right)?;
                (true, Some(target))
            }
            Operation::Jump(target) => (false, Some(target)),
            Operation::Exit => {
                number(&registers, Operand::Register(0))?;
                (false, None)
            }
        };
        for to in next.then_some(at + 1).into_iter().chain(target) {
            let reached = before.get_mut(to).ok_or(Refused::Jump(at))?;
            *reached = Some(match *reached {
                None => registers,
                Some(other) => {
                    core::array::from_fn(|register| match other[register] == registers[register] {
                        true => registers[register],
                        false => Holds::Nothing,
                    })
                }
            });
        }
    }
    Ok(())
}
