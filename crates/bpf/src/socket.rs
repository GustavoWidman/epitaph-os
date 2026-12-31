//! Extended programs on sockets. Those of a control group are
//! `BPF_PROG_TYPE_CGROUP_SOCK`, which runs when a socket is made or closed,
//! and `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`, which runs when one is bound,
//! connected or sent from, and may rewrite the address. A
//! `BPF_PROG_TYPE_SOCKET_FILTER` is on one socket and says how much of each
//! packet that gets.
//!
//! [`Program::check`] follows every way through a program, loops included,
//! with what each register may hold: a number in a known range, or a pointer
//! to the context, the socket, the stack, a map or a value of one. It skips a
//! way that finds itself in a state no wider than one it has been through.
//! See [`verify`].
//!
//! No kernel address enters the registers of a running program. Its pointers
//! are values of their own, and one that the checks should have refused ends
//! the program with a denial.

mod decode;
mod fields;
mod verify;

use alloc::{sync::Arc, vec::Vec};
use core::fmt;

use crate::{
    arithmetic::{holds, math},
    device::{Instruction, MAX_INSTRUCTIONS},
    map::{self, Map},
    Data, Size,
};
use decode::{Helper, Op, Operand, FRAME, REGISTERS};
use fields::{encode_packet, Loads, ADDRESS_SIZE, SOCKET_SIZE};
pub use fields::{Address, Kind, Socket};

const STACK: usize = 512;

/// Why a program is refused, with the instruction that is at fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It has no instructions, or more than [`MAX_INSTRUCTIONS`].
    Length,
    /// An operation that these programs do not have, a jump that leads
    /// nowhere, or an instruction that no way leads to.
    Operation(usize),
    /// A read of what was never set, or an access that a pointer does not
    /// allow.
    Access(usize),
    /// A call that would write past either end of the stack.
    Room(usize),
    /// A map that the loader has no descriptor of.
    Descriptor(i32),
    /// A result that means nothing where the program runs.
    Result(usize),
    /// A loop that changes nothing, and so never ends.
    Loop(usize),
    /// There are too many ways through the program to look at.
    Complex,
}

/// What a program sees and changes. All programs of one event share it.
pub struct Context<'a> {
    fields: &'a mut [u8],
    /// The socket that the program finds behind the address.
    socket: &'a [u8; SOCKET_SIZE],
    /// What a filter is to judge.
    packet: Option<&'a dyn Data>,
    /// What the event ends with: zero, or an error number below zero.
    pub outcome: i32,
}

impl<'a> Context<'a> {
    pub fn new(fields: Fields<'a>, socket: &'a [u8; SOCKET_SIZE]) -> Context<'a> {
        let fields: &'a mut [u8] = match fields {
            Fields::Socket(fields) => fields,
            Fields::Address(fields) => fields,
        };
        Context {
            fields,
            socket,
            packet: None,
            outcome: 0,
        }
    }
}

/// The context itself: `struct bpf_sock` or `struct bpf_sock_addr`.
pub enum Fields<'a> {
    Socket(&'a mut [u8; SOCKET_SIZE]),
    Address(&'a mut [u8; ADDRESS_SIZE]),
}

/// A checked program.
pub struct Program {
    kind: Kind,
    raw: Vec<Instruction>,
    ops: Vec<Op>,
    maps: Vec<Arc<dyn Map>>,
}

impl fmt::Debug for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Program")
            .field("kind", &self.kind)
            .field("ops", &self.ops)
            .finish_non_exhaustive()
    }
}

/// A register of a running program.
#[derive(Clone)]
enum Register<'a> {
    Number(u64),
    Context,
    Socket,
    Stack(i64),
    Map(usize),
    Value(map::Value<'a>, i64),
}

impl Register<'_> {
    fn number(&self) -> Option<u64> {
        match self {
            Self::Number(number) => Some(*number),
            _ => None,
        }
    }

    /// What a comparison sees. No pointer is null, and the checks let one be
    /// compared with nothing else.
    fn compared(&self) -> u64 {
        self.number().unwrap_or(1)
    }

    fn moved(self, by: i64) -> Option<Self> {
        Some(match self {
            Self::Stack(at) => Self::Stack(at.checked_add(by)?),
            Self::Value(value, at) => Self::Value(value, at.checked_add(by)?),
            _ => return None,
        })
    }
}

struct Stack<'a> {
    bytes: [u8; STACK],
    /// The pointers that lie on it, by their first byte.
    pointers: Vec<(usize, Register<'a>)>,
}

impl<'a> Stack<'a> {
    fn load(&self, at: usize, size: usize) -> Option<Register<'a>> {
        if let Some((_, pointer)) = self.pointers.iter().find(|(start, _)| *start == at) {
            return (size == 8).then(|| pointer.clone());
        }
        Some(Register::Number(number(self.bytes.get(at..at + size)?)?))
    }

    fn store(&mut self, at: usize, size: usize, value: Register<'a>) -> Option<()> {
        self.pointers
            .retain(|(start, _)| start + 8 <= at || at + size <= *start);
        match value {
            Register::Number(number) => {
                let bytes = number.to_ne_bytes();
                self.bytes
                    .get_mut(at..at + size)?
                    .copy_from_slice(bytes.get(..size)?);
            }
            pointer if size == 8 => self.pointers.push((at, pointer)),
            _ => return None,
        }
        Some(())
    }
}

/// The number in up to eight bytes.
fn number(bytes: &[u8]) -> Option<u64> {
    let mut all = [0; 8];
    all.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(u64::from_ne_bytes(all))
}

fn place(at: i64, offset: i16) -> Option<usize> {
    usize::try_from(at.checked_add(offset.into())?).ok()
}

impl Program {
    /// Checks a program that is to run where `kind` says. `resolve` finds the
    /// map of a descriptor.
    pub fn check(
        mut raw: Vec<Instruction>,
        kind: Kind,
        resolve: impl FnMut(i32) -> Option<Arc<dyn Map>>,
    ) -> Result<Program, Refused> {
        if raw.is_empty() || raw.len() > MAX_INSTRUCTIONS {
            return Err(Refused::Length);
        }
        let (ops, maps) = decode::decode(&mut raw, resolve)?;
        verify::verify(kind, &ops, &maps)?;
        Ok(Program {
            kind,
            raw,
            ops,
            maps,
        })
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// They name each map by its number.
    pub fn instructions(&self) -> &[Instruction] {
        &self.raw
    }

    pub fn maps(&self) -> &[Arc<dyn Map>] {
        &self.maps
    }

    /// Runs the program and tells what it returns, whose lowest bit allows
    /// the event. A denial becomes [`Context::outcome`], unless the program
    /// or one before it left an error there.
    pub fn run(&self, context: &mut Context<'_>) -> u32 {
        const EPERM: i32 = 1;
        let result = self.steps(context).unwrap_or(0);
        if result & 1 == 0 && !(-4095..0).contains(&context.outcome) {
            context.outcome = -EPERM;
        }
        result
    }

    /// How many bytes of the packet `data` its socket is to get.
    pub fn keep(&self, data: &dyn Data) -> u32 {
        let mut context = Context {
            fields: &mut encode_packet(data),
            socket: &[0; SOCKET_SIZE],
            packet: Some(data),
            outcome: 0,
        };
        self.steps(&mut context).unwrap_or(0)
    }

    fn steps(&self, context: &mut Context<'_>) -> Option<u32> {
        let mut registers = [const { Register::Number(0) }; REGISTERS];
        registers[1] = Register::Context;
        registers[FRAME] = Register::Stack(STACK as i64);
        let mut stack = Stack {
            bytes: [0; STACK],
            pointers: Vec::new(),
        };
        let mut at = 0;
        // The checks leave no program that needs more. Should they be wrong
        // about one, it ends with a denial and does not keep its CPU.
        for _ in 0..verify::WORK {
            let op = self.ops.get(at)?;
            at += 1;
            match *op {
                Op::Second => {}
                Op::Set { to, value } => registers[to] = Register::Number(value),
                Op::Map { to, slot } => registers[to] = Register::Map(slot),
                Op::Value { to, slot, offset } => {
                    let value = self.maps.get(slot)?.only()?;
                    registers[to] = Register::Value(value, offset.into());
                }
                Op::Copy { to, from } => registers[to] = registers[from].clone(),
                Op::Math {
                    what,
                    wide,
                    to,
                    with,
                } => {
                    let by = match with {
                        Operand::Register(from) => registers[from].clone(),
                        Operand::Value(value) => Register::Number(value as u64),
                    };
                    registers[to] = match (registers[to].clone(), by) {
                        (Register::Number(left), Register::Number(right)) => {
                            Register::Number(math(what, wide, left, right))
                        }
                        // The checks let nothing but a move and these two
                        // near a pointer.
                        (_, by) if what == crate::arithmetic::Math::Move => {
                            Register::Number(math(what, wide, 0, by.number()?))
                        }
                        (Register::Number(by), pointer) => pointer.moved(by as i64)?,
                        (pointer, Register::Number(by)) => {
                            let by = by as i64;
                            pointer.moved(match what {
                                crate::arithmetic::Math::Subtract => by.checked_neg()?,
                                _ => by,
                            })?
                        }
                        _ => return None,
                    };
                }
                Op::Swap { to, bits, reverse } => {
                    let number = registers[to].number()?;
                    registers[to] = Register::Number(swap(number, bits, reverse));
                }
                Op::Load {
                    to,
                    from,
                    offset,
                    size,
                } => {
                    registers[to] = match &registers[from] {
                        Register::Context => {
                            let start = place(0, offset)?;
                            match self.kind.loads(start, size)? {
                                Loads::Socket => Register::Socket,
                                Loads::Number => {
                                    let bytes = context.fields.get(start..start + size)?;
                                    Register::Number(number(bytes)?)
                                }
                            }
                        }
                        Register::Socket => {
                            let start = place(0, offset)?;
                            let bytes = context.socket.get(start..start + size)?;
                            Register::Number(number(bytes)?)
                        }
                        Register::Stack(base) => stack.load(place(*base, offset)?, size)?,
                        Register::Value(value, base) => {
                            Register::Number(value.load(place(*base, offset)?, size)?)
                        }
                        _ => return None,
                    }
                }
                Op::Packet {
                    size,
                    index,
                    offset,
                } => {
                    let by = match index {
                        Some(index) => registers[index].number()? as u32,
                        None => 0,
                    };
                    let offset = by.wrapping_add(offset as u32);
                    let number = context.packet?.load(offset, size)?;
                    registers[0] = Register::Number(number.into());
                }
                Op::Store {
                    to,
                    offset,
                    size,
                    with,
                } => {
                    let with = match with {
                        Operand::Register(from) => registers[from].clone(),
                        Operand::Value(value) => Register::Number(value as u64),
                    };
                    match &registers[to] {
                        Register::Context => {
                            let start = place(0, offset)?;
                            let into = context.fields.get_mut(start..start + size)?;
                            into.copy_from_slice(with.number()?.to_ne_bytes().get(..size)?);
                            self.kind.settle(context.fields);
                        }
                        Register::Stack(base) => {
                            stack.store(place(*base, offset)?, size, with)?;
                        }
                        Register::Value(value, base) => {
                            value.store(place(*base, offset)?, size, with.number()?)?;
                        }
                        _ => return None,
                    }
                }
                Op::Add {
                    to,
                    offset,
                    size,
                    from,
                } => {
                    let by = registers[from].number()?;
                    match &registers[to] {
                        Register::Stack(base) => {
                            let start = place(*base, offset)?;
                            let sum = stack.load(start, size)?.number()?.wrapping_add(by);
                            stack.store(start, size, Register::Number(sum))?;
                        }
                        Register::Value(value, base) => {
                            value.add(place(*base, offset)?, size, by)?;
                        }
                        _ => return None,
                    }
                }
                Op::Branch {
                    test,
                    wide,
                    left,
                    right,
                    target,
                } => {
                    let right = match right {
                        Operand::Register(right) => registers[right].compared(),
                        Operand::Value(value) => value as u64,
                    };
                    if holds(test, wide, registers[left].compared(), right) {
                        at = target;
                    }
                }
                Op::Jump(target) => at = target,
                Op::Call(helper) => {
                    let result = match helper {
                        Helper::Lookup => self.lookup(&registers[1], &registers[2], &stack)?,
                        Helper::GetOutcome => Register::Number(context.outcome as u64),
                        Helper::SetOutcome => {
                            context.outcome = registers[1].number()? as i32;
                            Register::Number(0)
                        }
                        Helper::LoadBytes => {
                            let [_, _, offset, to, length, ..] = &registers;
                            let (offset, length) = (offset.number()? as u32, length.number()?);
                            load_bytes(context.packet?, offset, to, length as usize, &mut stack)?
                        }
                    };
                    registers[0] = result;
                }
                Op::Exit => return Some(registers[0].number()? as u32),
            }
        }
        None
    }

    fn lookup<'a>(
        &'a self,
        map: &Register<'a>,
        key: &Register<'a>,
        stack: &Stack<'a>,
    ) -> Option<Register<'a>> {
        let Register::Map(slot) = map else {
            return None;
        };
        let map = self.maps.get(*slot)?;
        let size = map.key_size();
        let found = match key {
            Register::Stack(base) => {
                let start = place(*base, 0)?;
                map.lookup(stack.bytes.get(start..start.checked_add(size)?)?)
            }
            Register::Value(value, base) => {
                let start = place(*base, 0)?;
                let bytes =
                    (start..start.checked_add(size)?).map(|at| Some(value.load(at, 1)? as u8));
                map.lookup(&bytes.collect::<Option<Vec<u8>>>()?)
            }
            _ => return None,
        };
        Some(match found {
            Some(value) => Register::Value(value, 0),
            None => Register::Number(0),
        })
    }
}

/// Copies `length` bytes at `offset` of `packet` to where `to` points, and
/// tells whether it has them. If not, there are zeros.
fn load_bytes<'a>(
    packet: &dyn Data,
    offset: u32,
    to: &Register<'a>,
    length: usize,
    stack: &mut Stack<'a>,
) -> Option<Register<'a>> {
    const EFAULT: i64 = 14;
    let is_there = u64::from(offset) + length as u64 <= packet.len().into();
    for done in 0..length {
        let byte = match is_there {
            true => packet.load(offset + done as u32, Size::Byte)?,
            false => 0,
        };
        match to {
            Register::Stack(base) => {
                let at = place(base.checked_add(done as i64)?, 0)?;
                stack.store(at, 1, Register::Number(byte.into()))?;
            }
            Register::Value(value, base) => {
                value.store(place(base.checked_add(done as i64)?, 0)?, 1, byte.into())?;
            }
            _ => return None,
        }
    }
    Some(Register::Number(match is_there {
        true => 0,
        false => -EFAULT as u64,
    }))
}

/// The low `bits` of `number`, in the other order if `reverse`.
fn swap(number: u64, bits: u32, reverse: bool) -> u64 {
    match (bits, reverse) {
        (16, true) => (number as u16).swap_bytes().into(),
        (32, true) => (number as u32).swap_bytes().into(),
        (_, true) => number.swap_bytes(),
        (16, false) => u64::from(number as u16),
        (32, false) => u64::from(number as u32),
        (_, false) => number,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_without_an_end_is_a_denial() {
        let program = Program {
            kind: Kind::Create,
            raw: Vec::new(),
            ops: alloc::vec![Op::Jump(0)],
            maps: Vec::new(),
        };
        let mut fields = [0; SOCKET_SIZE];
        let own = fields;
        let mut context = Context::new(Fields::Socket(&mut fields), &own);
        assert_eq!(program.run(&mut context), 0);
        assert_eq!(context.outcome, -1);
    }
}
