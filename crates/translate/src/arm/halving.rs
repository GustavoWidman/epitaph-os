//! Halving additions and subtractions, and absolute differences. Every
//! intermediate fits the 64 bits of a temporary.

use super::lanes::{count, get, write};
use super::*;

/// The width of a lane in a three-same instruction.
fn lanes(i: &Word) -> Option<(u8, u8)> {
    let width = 8 << i.field(22, 2);
    if width > 32 {
        return None;
    }
    Some((width, count(i, width)?))
}

pub(super) fn extended(b: &Builder, v: Value, width: u8, unsigned: bool) -> Value {
    if unsigned {
        v
    } else {
        b.signed(v, width)
    }
}

/// The distance between two extended lanes.
pub(super) fn difference(b: &Builder, x: Value, y: Value) -> Value {
    let d = b.alu(Sub, x, y);
    b.select(b.bit(d, 63), b.alu(Sub, Imm(0), d), d)
}

pub(super) fn decode(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    if i.0 & 0x9f20_0400 != 0x0e20_0400 {
        return None;
    }
    let opcode = i.field(11, 5);
    let unsigned = i.bit(29);
    let (width, n) = lanes(i)?;
    let read = |r, k| extended(b, get(b, r, k, width), width, unsigned);
    match opcode {
        // SHADD, SRHADD, SHSUB and the unsigned forms.
        0x00 | 0x02 | 0x04 => write(b, dst, width, n, |k| {
            let (a, c) = (read(x, k), read(y, k));
            let v = match opcode {
                0x00 => b.alu(Add, a, c),
                0x02 => b.alu(Add, b.alu(Add, a, c), Imm(1)),
                _ => b.alu(Sub, a, c),
            };
            b.alu(Sar, v, Imm(1))
        }),
        // SABD and SABA.
        0x0e | 0x0f => write(b, dst, width, n, |k| {
            let v = difference(b, read(x, k), read(y, k));
            if opcode == 0x0f {
                b.alu(Add, get(b, dst, k, width), v)
            } else {
                v
            }
        }),
        _ => return None,
    }
    Some(())
}
