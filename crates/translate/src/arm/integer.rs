//! Arm shifted operands, arithmetic, logical operations and bitfields.

use super::*;

pub(super) fn shifted(b: &Builder, x: Value, kind: u32, count: Value, bits: u8) -> Value {
    let low = b.low(x, bits);
    let v = match kind {
        0 => b.alu(Shl, x, count),
        1 => b.alu(Shr, low, count),
        2 => b.alu(Sar, b.signed(x, bits), count),
        _ => b.alu(
            Or,
            b.alu(Shr, low, count),
            b.alu(Shl, x, b.alu(Sub, Imm(bits.into()), count)),
        ),
    };
    b.low(v, bits)
}

pub(super) fn extend(b: &Builder, x: Value, option: u32, shift: u32) -> Value {
    let width = 8 << (option & 3);
    let value = if option & 4 != 0 {
        b.signed(x, width)
    } else {
        b.low(x, width)
    };
    b.alu(Shl, value, Imm(shift.into()))
}

fn shifted_operand(i: &Word, op: Alu) -> crate::ir::Shifted {
    use crate::ir::ShiftKind::*;
    crate::ir::Shifted {
        op,
        bits: i.bits(),
        lhs: i.r(5),
        rhs: i.r(16),
        kind: [Left, Right, SignedRight, RotateRight][i.field(22, 2) as usize],
        count: i.field(10, 6) as u8,
        invert: i.bit(21),
    }
}

pub(super) fn add_sub(b: &Builder, i: &Word) -> Option<()> {
    let bits = i.bits();
    let (d, n, m) = (i.r(0), i.r(5), i.r(16));
    let (x, y) = if !i.bit(27) {
        (
            Reg(n),
            Imm(u64::from(i.field(10, 12)) << if i.bit(22) { 12 } else { 0 }),
        )
    } else if i.bit(21) {
        if i.field(22, 2) != 0 || i.field(10, 3) > 4 {
            return None;
        }
        (Reg(n), extend(b, reg(m), i.field(13, 3), i.field(10, 3)))
    } else {
        let count = i.field(10, 6);
        if i.field(22, 2) == 3 || count >= bits.into() {
            return None;
        }
        (
            reg(n),
            shifted(b, reg(m), i.field(22, 2), Imm(count.into()), bits),
        )
    };
    let op = if i.bit(30) { Sub } else { Add };
    if i.bit(27) && !i.bit(21) {
        b.forms.borrow_mut().shifted = Some(shifted_operand(i, op));
    }
    let result = b.low(b.alu(op, x, y), bits);
    if i.bit(29) {
        b.arithmetic.set(Some(crate::ir::Arithmetic {
            high_byte: false,
            carry: crate::ir::Carry::Output,
            op,
            args: [x, y],
            bits,
            dst: (d != SP).then_some(d),
            live: 0,
        }));
        b.flags(op, b.low(x, bits), b.low(y, bits), result, bits)
    }
    if !i.bit(29) && (!i.bit(27) || i.bit(21)) {
        b.write(d, result)
    } else {
        put(b, d, result)
    }
    Some(())
}

/// DecodeBitMasks for a logical immediate. The highest set bit of
/// N:NOT(imms) gives the width of the repeated element.
fn pattern(i: &Word) -> Option<u64> {
    let s = i.field(10, 6);
    let encoded = (i.field(22, 1) << 6) | (!s & 63);
    if encoded < 2 || (!i.bit(31) && i.bit(22)) {
        return None;
    }
    let width = 1u32 << (31 - encoded.leading_zeros());
    let ones = (s & (width - 1)) + 1;
    if ones == width {
        return None;
    }
    let mut value = 0;
    for pos in (0..64).step_by(width as usize) {
        value |= mask(ones as u8) << pos;
    }
    Some(value.rotate_right(i.field(16, 6)))
}

pub(super) fn logical(b: &Builder, i: &Word) -> Option<()> {
    let bits = i.bits();
    let immediate = !i.bit(27);
    let y = if immediate {
        Imm(pattern(i)?)
    } else {
        let count = i.field(10, 6);
        if count >= bits.into() {
            return None;
        }
        let v = shifted(b, reg(i.r(16)), i.field(22, 2), Imm(count.into()), bits);
        if i.bit(21) {
            b.alu(Xor, v, Imm(u64::MAX))
        } else {
            v
        }
    };
    let op: [Alu; 4] = [And, Or, Xor, And];
    let op = op[i.field(29, 2) as usize];
    if !immediate {
        b.forms.borrow_mut().shifted = Some(shifted_operand(i, op));
    }
    let x = reg(i.r(5));
    let result = b.low(b.alu(op, x, y), bits);
    if i.field(29, 2) == 3 {
        let d = i.r(0);
        b.arithmetic.set(Some(crate::ir::Arithmetic {
            high_byte: false,
            carry: crate::ir::Carry::Output,
            op,
            args: [x, y],
            bits,
            dst: (d != SP).then_some(d),
            live: 0,
        }));
        b.flags(op, x, y, result, bits);
        put(b, i.r(0), result)
    } else if immediate {
        b.write(i.r(0), result)
    } else {
        put(b, i.r(0), result)
    }
    Some(())
}

pub(super) fn bitfield(b: &Builder, i: &Word) -> Option<()> {
    let bits = i.bits();
    let (r, s) = (i.field(16, 6) as u8, i.field(10, 6) as u8);
    if i.bit(22) != i.bit(31) || r >= bits || s >= bits {
        return None;
    }
    let (start, len, shift) = if s >= r {
        (r, s - r + 1, 0)
    } else {
        (0, s + 1, bits - r)
    };
    let field = b.alu(Shr, reg(i.r(5)), Imm(start.into()));
    let signed = i.field(29, 2) == 0;
    let field = if signed {
        b.signed(field, len)
    } else {
        b.low(field, len)
    };
    let field = b.alu(Shl, field, Imm(shift.into()));
    let value = match i.field(29, 2) {
        0 | 2 => field,
        1 => b.alu(
            Or,
            field,
            b.alu(And, reg(i.r(0)), Imm(!(mask(len) << shift))),
        ),
        _ => return None,
    };
    put(b, i.r(0), b.low(value, bits));
    Some(())
}
