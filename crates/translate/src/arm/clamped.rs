//! SQABS and SQNEG, and SUQADD and USQADD, which add lanes of the other
//! signedness to the destination.

use super::lanes::{count, get, write};
use super::saturating::saturated;
use super::*;

/// SQABS, or SQNEG when `negate`. Only the minimum has no opposite.
fn opposite(b: &Builder, v: Value, width: u8, negate: bool) -> Value {
    let overflow = b.alu(Eq, v, Imm(1 << (width - 1)));
    saturated(b, overflow);
    let negated = b.low(b.alu(Sub, Imm(0), v), width);
    let result = if negate {
        negated
    } else {
        b.select(b.bit(v, width - 1), negated, v)
    };
    b.select(overflow, Imm(mask(width - 1)), result)
}

/// A signed lane plus an unsigned one, clamped to the signed range.
fn add_unsigned(b: &Builder, old: Value, v: Value, width: u8) -> Value {
    // With its sign flipped the signed lane counts from the minimum, so
    // the sum leaves the range exactly when it carries.
    let offset = b.alu(Xor, old, Imm(1 << (width - 1)));
    let overflow = b.alu(Less, b.low(b.alu(Add, offset, v), width), v);
    saturated(b, overflow);
    let sum = b.low(b.alu(Add, old, v), width);
    b.select(overflow, Imm(mask(width - 1)), sum)
}

/// An unsigned lane plus a signed one, clamped to the unsigned range.
fn add_signed(b: &Builder, old: Value, v: Value, width: u8) -> Value {
    let sum = b.low(b.alu(Add, old, v), width);
    let negative = b.bit(v, width - 1);
    let above = b.alu(Less, sum, old);
    let below = b.alu(Less, old, b.low(b.alu(Sub, Imm(0), v), width));
    let overflow = b.select(negative, below, above);
    saturated(b, overflow);
    let limit = b.select(negative, Imm(0), Imm(mask(width)));
    b.select(overflow, limit, sum)
}

pub(super) fn decode(b: &Builder, i: &Word, dst: u8, x: u8) -> Option<()> {
    let accumulate = match i.0 & 0x8f3f_fc00 {
        0x0e20_7800 => false,
        0x0e20_3800 => true,
        _ => return None,
    };
    let width: u8 = 8 << i.field(22, 2);
    write(b, dst, width, count(i, width)?, |k| {
        let v = get(b, x, k, width);
        if !accumulate {
            return opposite(b, v, width, i.bit(29));
        }
        let old = get(b, dst, k, width);
        if i.bit(29) {
            add_signed(b, old, v, width)
        } else {
            add_unsigned(b, old, v, width)
        }
    });
    Some(())
}
