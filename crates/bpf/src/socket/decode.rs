//! From raw instructions to operations that cannot name a register there is
//! none of, a jump out of the program, or a map that is not known.

use alloc::{sync::Arc, vec::Vec};

use super::Refused;
use crate::{
    arithmetic::{Math, Test},
    device::Instruction,
    map::Map,
    Size,
};

pub(super) const REGISTERS: usize = 11;
/// The register that holds the end of the stack, and is only read.
pub(super) const FRAME: usize = 10;

#[derive(Clone, Copy, Debug)]
pub(super) enum Operand {
    Register(usize),
    Value(i32),
}

/// What the kernel does for a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Helper {
    /// `bpf_map_lookup_elem`
    Lookup,
    /// `bpf_get_retval`
    GetOutcome,
    /// `bpf_set_retval`
    SetOutcome,
    /// `bpf_skb_load_bytes`
    LoadBytes,
}

/// Sizes are in bytes. `wide` operations are on 64 bits, the others on the
/// low 32, and those clear the rest of what they write.
#[derive(Clone, Copy, Debug)]
pub(super) enum Op {
    Set {
        to: usize,
        value: u64,
    },
    Map {
        to: usize,
        slot: usize,
    },
    /// Byte `offset` of the only value of a map.
    Value {
        to: usize,
        slot: usize,
        offset: u32,
    },
    /// The other half of one of the three above. Nothing leads to it.
    Second,
    Copy {
        to: usize,
        from: usize,
    },
    Math {
        what: Math,
        wide: bool,
        to: usize,
        with: Operand,
    },
    Swap {
        to: usize,
        bits: u32,
        reverse: bool,
    },
    Load {
        to: usize,
        from: usize,
        offset: i16,
        size: usize,
    },
    /// `size` bytes of the packet at `offset`, and further by what is in
    /// `index`, as a number in network order. They go to register 0. The
    /// packet has to be in register 6, and one that ends before them ends the
    /// program with 0.
    Packet {
        size: Size,
        index: Option<usize>,
        offset: i32,
    },
    Store {
        to: usize,
        offset: i16,
        size: usize,
        with: Operand,
    },
    /// An addition that nothing can come between.
    Add {
        to: usize,
        offset: i16,
        size: usize,
        from: usize,
    },
    Branch {
        test: Test,
        wide: bool,
        left: usize,
        right: Operand,
        target: usize,
    },
    Jump(usize),
    Call(Helper),
    Exit,
}

impl Op {
    /// Where the instruction at `at` leads.
    pub(super) fn next(&self, at: usize) -> impl Iterator<Item = usize> {
        let next = match *self {
            Op::Exit => [None, None],
            Op::Jump(target) => [Some(target), None],
            Op::Branch { target, .. } => [Some(at + 1), Some(target)],
            Op::Set { .. } | Op::Map { .. } | Op::Value { .. } => [Some(at + 2), None],
            _ => [Some(at + 1), None],
        };
        next.into_iter().flatten()
    }
}

/// The operations of a program and its maps, which they name by their place.
type Decoded = (Vec<Op>, Vec<Arc<dyn Map>>);

/// Puts the number of each map in place of its descriptor.
pub(super) fn decode(
    raw: &mut [Instruction],
    mut resolve: impl FnMut(i32) -> Option<Arc<dyn Map>>,
) -> Result<Decoded, Refused> {
    let mut ops = Vec::with_capacity(raw.len());
    let mut maps: Vec<Arc<dyn Map>> = Vec::new();
    while let Some(&one) = raw.get(ops.len()) {
        let at = ops.len();
        if usize::from(one.to) >= REGISTERS || usize::from(one.from) >= REGISTERS {
            return Err(Refused::Operation(at));
        }
        if one.code != WIDE_LOAD {
            ops.push(operation(at, &one, raw.len()).ok_or(Refused::Operation(at))?);
            continue;
        }
        let second = *raw.get(at + 1).ok_or(Refused::Operation(at))?;
        let clear = Instruction {
            value: second.value,
            ..Instruction::default()
        };
        if second != clear || one.offset != 0 || usize::from(one.to) == FRAME {
            return Err(Refused::Operation(at));
        }
        let to = one.to.into();
        ops.push(match one.from {
            0 => Op::Set {
                to,
                value: u64::from(one.value as u32) | u64::from(second.value as u32) << 32,
            },
            from @ (1 | 2) => {
                let map = resolve(one.value).ok_or(Refused::Descriptor(one.value))?;
                raw[at].value = map.id() as i32;
                let known = maps.iter().position(|known| known.id() == map.id());
                let slot = known.unwrap_or_else(|| {
                    maps.push(map);
                    maps.len() - 1
                });
                match from {
                    1 if second.value == 0 => Op::Map { to, slot },
                    1 => return Err(Refused::Operation(at)),
                    _ => Op::Value {
                        to,
                        slot,
                        offset: second.value as u32,
                    },
                }
            }
            _ => return Err(Refused::Operation(at)),
        });
        ops.push(Op::Second);
    }
    check_ways(&ops)?;
    Ok((ops, maps))
}

/// Makes sure that every jump leads to an instruction, that none is the last
/// without ending the program, and that something leads to each.
fn check_ways(ops: &[Op]) -> Result<(), Refused> {
    let mut reached = alloc::vec![false; ops.len()];
    let mut left = alloc::vec![0];
    reached[0] = true;
    while let Some(at) = left.pop() {
        for next in ops[at].next(at) {
            match ops.get(next) {
                None | Some(Op::Second) => return Err(Refused::Operation(at)),
                Some(_) if !reached[next] => {
                    reached[next] = true;
                    left.push(next);
                }
                Some(_) => {}
            }
        }
    }
    let missed = |(op, reached): (&Op, &bool)| !reached && !matches!(op, Op::Second);
    match ops.iter().zip(&reached).position(missed) {
        Some(at) => Err(Refused::Operation(at)),
        None => Ok(()),
    }
}

/// `BPF_LD | BPF_IMM | BPF_DW`, which takes two instructions.
const WIDE_LOAD: u8 = 0x18;

fn operation(at: usize, raw: &Instruction, length: usize) -> Option<Op> {
    const LOAD_PACKET: u8 = 0;
    const LOAD: u8 = 1;
    const STORE_VALUE: u8 = 2;
    const STORE: u8 = 3;
    const MATH: u8 = 4;
    const JUMP: u8 = 5;
    const JUMP_NARROW: u8 = 6;
    const MATH_WIDE: u8 = 7;
    /// The second operand is a register and not the value.
    const REGISTER: u8 = 0x08;
    const ABSOLUTE: u8 = 0x20;
    const INDEXED: u8 = 0x40;
    const MEMORY: u8 = 0x60;
    const ATOMIC: u8 = 0xc0;

    let (to, from) = (usize::from(raw.to), usize::from(raw.from));
    let offset = raw.offset;
    let class = raw.code & 0x07;
    let size = match raw.code & 0x18 {
        0x00 => 4,
        0x08 => 2,
        0x10 => 1,
        _ => 8,
    };
    let by_register = raw.code & REGISTER != 0;
    let with = match by_register {
        true => Operand::Register(from),
        false => Operand::Value(raw.value),
    };
    let unused_is_clear = match by_register {
        true => raw.value == 0,
        false => raw.from == 0,
    };
    let target = |distance: i64| {
        let target = usize::try_from(at as i64 + 1 + distance).ok()?;
        (target < length).then_some(target)
    };
    match (class, raw.code & 0xe0) {
        (LOAD, MEMORY) if raw.value == 0 && to != FRAME => Some(Op::Load {
            to,
            from,
            offset,
            size,
        }),
        (LOAD_PACKET, mode @ (ABSOLUTE | INDEXED)) if to == 0 && offset == 0 => {
            let index = (mode == INDEXED).then_some(from);
            Some(Op::Packet {
                size: match size {
                    4 => Size::Word,
                    2 => Size::Half,
                    1 => Size::Byte,
                    _ => return None,
                },
                index: match index {
                    None if from != 0 => return None,
                    index => index,
                },
                offset: raw.value,
            })
        }
        (STORE_VALUE, MEMORY) if raw.from == 0 => Some(Op::Store {
            to,
            offset,
            size,
            with: Operand::Value(raw.value),
        }),
        (STORE, MEMORY) if raw.value == 0 => Some(Op::Store {
            to,
            offset,
            size,
            with: Operand::Register(from),
        }),
        // Of the atomic operations there is `BPF_ADD` alone.
        (STORE, ATOMIC) if raw.value == 0 && size >= 4 => Some(Op::Add {
            to,
            offset,
            size,
            from,
        }),
        (MATH | MATH_WIDE, _) if to != FRAME && offset == 0 => {
            let wide = class == MATH_WIDE;
            if raw.code >> 4 == 0xd {
                // A swap to an order, or in the wide class to the other one.
                let reverse = by_register || wide;
                let known = matches!(raw.value, 16 | 32 | 64) && from == 0;
                return (known && !(wide && by_register)).then_some(Op::Swap {
                    to,
                    bits: raw.value as u32,
                    reverse,
                });
            }
            let what = Math::decode(raw.code)?;
            if !unused_is_clear || what == Math::Negate && (by_register || raw.value != 0) {
                return None;
            }
            match with {
                Operand::Value(value) if !what.takes(wide, value) => None,
                Operand::Register(from) if what == Math::Move && wide => {
                    Some(Op::Copy { to, from })
                }
                with => Some(Op::Math {
                    what,
                    wide,
                    to,
                    with,
                }),
            }
        }
        (JUMP | JUMP_NARROW, _) => {
            let wide = class == JUMP;
            match raw.code >> 4 {
                0x0 => {
                    // The narrow one has its distance in the value.
                    let (distance, unused) = match wide {
                        true => (i64::from(offset), raw.value),
                        false => (i64::from(raw.value), i32::from(offset)),
                    };
                    let clear = !by_register && unused == 0 && to == 0 && from == 0;
                    clear.then_some(Op::Jump(target(distance)?))
                }
                0x8 if wide && !by_register && to == 0 && from == 0 && offset == 0 => {
                    Some(Op::Call(match raw.value {
                        1 => Helper::Lookup,
                        26 => Helper::LoadBytes,
                        186 => Helper::GetOutcome,
                        187 => Helper::SetOutcome,
                        _ => return None,
                    }))
                }
                0x9 if wide => {
                    let clear = (to, from, offset, raw.value) == (0, 0, 0, 0);
                    (clear && !by_register).then_some(Op::Exit)
                }
                _ => {
                    let test = Test::decode(raw.code).filter(|_| unused_is_clear)?;
                    Some(Op::Branch {
                        test,
                        wide,
                        left: to,
                        right: with,
                        target: target(offset.into())?,
                    })
                }
            }
        }
        _ => None,
    }
}
