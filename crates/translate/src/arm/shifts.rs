//! Shifts that round, saturate, narrow or insert. A right shift never
//! needs more than the 64 bits of a temporary, since rounding adds the
//! last bit shifted out afterwards.

use super::halving::extended;
use super::lanes::{count, get, narrow, write};
use super::saturating::{clamp, saturated};
use super::*;

/// `v`, extended to 64 bits as `signed` says, shifted right by `n`, which
/// is from 1 to 128.
fn right(b: &Builder, v: Value, n: Value, signed: bool, round: bool) -> Value {
    let far = b.alu(Less, Imm(63), n);
    let shifted = if signed {
        b.alu(Sar, v, b.select(far, Imm(63), n))
    } else {
        b.select(far, Imm(0), b.alu(Shr, v, n))
    };
    if !round {
        return shifted;
    }
    let last = b.alu(Sub, n, Imm(1));
    let past = b.alu(Less, Imm(63), last);
    let bit = b.low(b.alu(Shr, v, b.select(past, Imm(63), last)), 1);
    let bit = if signed {
        bit
    } else {
        b.select(past, Imm(0), bit)
    };
    b.alu(Add, shifted, bit)
}

/// A left shift of a lane by `n` below 128, and the lane it came from
/// extended to 64 bits.
#[derive(Clone, Copy)]
struct Left {
    v: Value,
    n: Value,
    width: u8,
}

impl Left {
    /// Whether every bit of the lane is shifted out.
    fn past(self, b: &Builder) -> Value {
        b.invert(b.alu(Less, self.n, Imm(self.width.into())))
    }

    fn truncated(self, b: &Builder) -> Value {
        let shifted = b.low(b.alu(Shl, self.v, self.n), self.width);
        b.select(self.past(b), Imm(0), shifted)
    }

    /// The shifted lane clamped to a signed or unsigned range, and
    /// whether it had to be.
    fn saturated(self, b: &Builder, signed: bool, signed_lane: bool) -> (Value, Value) {
        let Left { v, n, width } = self;
        let shifted = b.low(b.alu(Shl, v, n), width);
        let back = if signed_lane {
            b.alu(Sar, b.signed(shifted, width), n)
        } else {
            b.alu(Shr, shifted, n)
        };
        let nonzero = b.invert(b.alu(Eq, v, Imm(0)));
        let lost = b.alu(
            Or,
            b.alu(And, self.past(b), nonzero),
            b.invert(b.alu(Eq, back, v)),
        );
        let negative = if signed { b.bit(v, 63) } else { Imm(0) };
        let (overflow, limit) = if signed_lane {
            (lost, b.alu(Add, Imm(mask(width - 1)), negative))
        } else {
            (
                b.alu(Or, lost, negative),
                b.select(negative, Imm(0), Imm(mask(width))),
            )
        };
        (b.select(overflow, limit, shifted), overflow)
    }
}

/// SSHL, USHL and their rounding and saturating forms. The signed low byte
/// of the second lane says how far to shift, to the right when negative.
fn by_register(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let opcode = i.field(11, 5);
    let width = 8 << i.field(22, 2);
    let signed = !i.bit(29);
    let (saturate, round) = (opcode & 1 != 0, opcode & 2 != 0);
    // Vector SSHL and USHL have a form of their own.
    if opcode == 0x08 && !i.bit(28) || !saturate && i.bit(28) && width != 64 {
        return None;
    }
    write(b, dst, width, count(i, width)?, |k| {
        let v = extended(b, get(b, x, k, width), width, !signed);
        let amount = b.signed(get(b, y, k, width), 8);
        let negative = b.bit(amount, 63);
        let down = right(b, v, b.alu(Sub, Imm(0), amount), signed, round);
        let left = Left {
            v,
            n: amount,
            width,
        };
        let up = if saturate {
            let (up, overflow) = left.saturated(b, signed, signed);
            saturated(b, b.alu(And, overflow, b.invert(negative)));
            up
        } else {
            left.truncated(b)
        };
        b.select(negative, down, up)
    });
    Some(())
}

/// SQSHRN, UQSHRN, SQSHRUN and their rounding forms.
fn narrowing(b: &Builder, i: &Word, dst: u8, x: u8, width: u8, shift: u8) -> Option<()> {
    if width == 64 {
        return None;
    }
    let unsigned = i.bit(29);
    // Only UQSHRN and UQRSHRN read unsigned lanes.
    let signed_value = !(unsigned && i.bit(12));
    let mut packed = Imm(0);
    for k in 0..if i.bit(28) { 1 } else { 64 / width } {
        let v = extended(b, get(b, x, k, 2 * width), 2 * width, !signed_value);
        let v = right(b, v, Imm(shift.into()), signed_value, i.bit(11));
        let v = clamp(b, v, signed_value, !unsigned, width);
        packed = b.alu(Or, packed, b.alu(Shl, v, Imm(u64::from(k * width))));
    }
    narrow(b, i, dst, packed);
    Some(())
}

/// SRI and SLI of a doubleword. The bits the shift leaves empty keep
/// those of the destination.
fn insert(b: &Builder, dst: u8, x: u8, left: bool, shift: u8) {
    let (moved, keep) = match (left, shift) {
        (true, 0) => (Reg(x), 0),
        (true, _) => (b.alu(Shl, Reg(x), Imm(shift.into())), mask(shift)),
        (false, 64) => (Imm(0), u64::MAX),
        (false, _) => (b.alu(Shr, Reg(x), Imm(shift.into())), !(u64::MAX >> shift)),
    };
    let kept = b.alu(And, Reg(dst), Imm(keep));
    b.write(dst, b.alu(Or, kept, moved));
    b.write(dst + 1, Imm(0));
}

fn by_immediate(b: &Builder, i: &Word, dst: u8, x: u8) -> Option<()> {
    let immediate = i.field(16, 7) as u8;
    // The highest set bit of the upper four bits gives the lane width.
    if immediate < 8 {
        return None;
    }
    let width: u8 = 1 << (7 - immediate.leading_zeros());
    let (scalar, unsigned) = (i.bit(28), i.bit(29));
    let opcode = i.field(11, 5);
    let down = || 2 * width - immediate;
    let up = immediate - width;
    let each = |f: &dyn Fn(u8) -> Value| {
        write(b, dst, width, count(i, width)?, f);
        Some(())
    };
    let lane = |k| get(b, x, k, width);
    match opcode {
        // SRSHR, URSHR, SRSRA and URSRA.
        0x04 | 0x06 if !scalar || width == 64 => each(&|k| {
            let v = extended(b, lane(k), width, unsigned);
            let v = right(b, v, Imm(down().into()), !unsigned, true);
            if opcode == 0x06 {
                b.alu(Add, get(b, dst, k, width), v)
            } else {
                v
            }
        }),
        0x08 | 0x0a if unsigned && scalar && width == 64 => {
            let left = opcode == 0x0a;
            insert(b, dst, x, left, if left { up } else { down() });
            Some(())
        }
        // SQSHLU, SQSHL and UQSHL.
        0x0c | 0x0e if opcode == 0x0e || unsigned => {
            let signed = opcode == 0x0c || !unsigned;
            each(&|k| {
                let left = Left {
                    v: extended(b, lane(k), width, !signed),
                    n: Imm(up.into()),
                    width,
                };
                let (v, overflow) = left.saturated(b, signed, !unsigned);
                saturated(b, overflow);
                v
            })
        }
        0x10 | 0x11 if unsigned => narrowing(b, i, dst, x, width, down()),
        0x12 | 0x13 => narrowing(b, i, dst, x, width, down()),
        _ => None,
    }
}

pub(super) fn decode(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    if i.0 & 0x8f20_0400 == 0x0e20_0400 && matches!(i.field(11, 5), 0x08..=0x0b) {
        by_register(b, i, dst, x, y)
    } else if i.0 & 0x8f80_0400 == 0x0f00_0400 {
        by_immediate(b, i, dst, x)
    } else {
        None
    }
}
