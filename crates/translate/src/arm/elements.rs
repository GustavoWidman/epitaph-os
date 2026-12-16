//! Immediate expansion, vector memory layouts and lane conversions.

use super::*;

/// VFPExpandImm. The leading exponent bit is the complement of the
/// repeated bit, and six bits supply the exponent tail and fraction.
pub(super) fn float_immediate(imm: u32, bits: u8) -> u64 {
    let exponent = if bits == 32 { 8 } else { 11 };
    let fraction = bits - exponent - 1;
    let sign = u64::from(imm >> 7) << (bits - 1);
    let prefix = if imm & 64 == 0 {
        1 << (exponent - 1)
    } else {
        mask(exponent - 3) << 2
    };
    sign | (prefix << fraction) | (u64::from(imm & 63) << (fraction - 4))
}

/// AdvSIMDExpandImm. Even modes move a literal, odd modes below 12
/// combine it with the old vector. The last four modes encode masks
/// and floating-point constants.
pub(super) fn modified_immediate(b: &Builder, i: &Word, dst: u8) -> Option<()> {
    let mode = i.field(12, 4);
    let inv = i.bit(29);
    let byte = (i.field(16, 3) << 5) | i.field(5, 5);
    let repeat = |x: u64, width| x * (u64::MAX / mask(width));
    let shifted = |n| u64::from(byte) << n;
    let mut value = match mode {
        0..=7 => repeat(shifted(8 * (mode / 2)), 32),
        8..=11 => repeat(shifted(8 * ((mode - 8) / 2)), 16),
        12 => repeat(shifted(8) | 255, 32),
        13 => repeat(shifted(16) | 65535, 32),
        14 if !inv => repeat(byte.into(), 8),
        14 => (0..8).fold(0u64, |v, n| {
            if byte & (1 << n) == 0 {
                v
            } else {
                v | (255u64 << (8 * n))
            }
        }),
        15 if !inv => repeat(float_immediate(byte, 32), 32),
        15 if i.bit(30) => float_immediate(byte, 64),
        _ => return None,
    };
    if inv && mode < 14 {
        value = !value
    }
    for half in 0..2 {
        let result = if half == 1 && !i.bit(30) {
            Imm(0)
        } else if mode < 12 && mode & 1 != 0 {
            b.alu(if inv { And } else { Or }, Reg(dst + half), Imm(value))
        } else {
            Imm(value)
        };
        b.write(dst + half, result)
    }
    Some(())
}

/// Multiple-structure transfers visit memory in lane order. LD1 and
/// ST1 repeat a one-register structure, even for a register list.
pub(super) fn structures(b: &Builder, i: &Word) -> Option<()> {
    let (repeats, fields) = match i.field(12, 4) {
        0 => (1, 4),
        2 => (4, 1),
        4 => (1, 3),
        6 => (3, 1),
        7 => (1, 1),
        8 => (1, 2),
        10 => (2, 1),
        _ => return None,
    };
    let (d, n, m) = (i.r(0), i.r(5), i.r(16));
    let wide = i.bit(30);
    let width = 8 << i.field(10, 2);
    if (!i.bit(23) && m != 0) || (!wide && width == 64 && fields != 1) {
        return None;
    }
    let bits = if fields == 1 { 64 } else { width };
    let lanes = if wide { 128 / bits } else { 64 / bits };
    let mut offset = 0u64;
    for r in 0..repeats {
        let mut values = [[Imm(0); 2]; 4];
        let base = |f| crate::VECTOR + 2 * ((d + r + f) & 31);
        for lane in 0..lanes {
            let half = lane * bits / 64;
            let shift = Imm(u64::from(lane * bits % 64));
            for f in 0..fields {
                let addr = b.alu(Add, Reg(n), Imm(offset));
                if i.bit(22) {
                    let v = &mut values[f as usize][half as usize];
                    *v = b.alu(Or, *v, b.alu(Shl, b.load(addr, bits), shift));
                } else {
                    b.store(addr, bits, b.alu(Shr, Reg(base(f) + half), shift));
                }
                offset += u64::from(bits / 8);
            }
        }
        if i.bit(22) {
            for f in 0..fields {
                let [lo, hi] = values[f as usize];
                b.write(base(f), lo);
                b.write(base(f) + 1, hi);
            }
        }
    }
    if i.bit(23) {
        let delta = if m == SP { Imm(offset) } else { Reg(m) };
        b.write(n, b.alu(Add, Reg(n), delta))
    }
    Some(())
}

pub(super) fn narrow(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let imm = i.field(16, 7) as u8;
    let shifted = i.bit(24);
    let width = if shifted {
        1u8 << (7 - imm.leading_zeros())
    } else {
        8 << i.field(22, 2)
    };
    if width == 64 {
        return None;
    }
    let (shift, round) = if shifted {
        (width * 2 - imm, i.bit(11))
    } else if i.bit(14) {
        (width, i.bit(29))
    } else {
        (0, false)
    };
    let mut result = Imm(0);
    for bit in (0..64u8).step_by(width as usize) {
        let lane = |base| b.alu(Shr, Reg(base + bit / 32), Imm(u64::from(2 * bit % 64)));
        let mut v = lane(x);
        if !shifted && i.bit(14) {
            v = b.alu(if i.bit(13) { Sub } else { Add }, v, lane(y))
        }
        if round {
            v = b.alu(Add, v, Imm(1 << (shift - 1)))
        }
        let low = b.low(b.alu(Shr, v, Imm(shift.into())), width);
        result = b.alu(Or, result, b.alu(Shl, low, Imm(bit.into())))
    }
    b.write(dst + u8::from(i.bit(30)), result);
    if !i.bit(30) {
        b.write(dst + 1, Imm(0))
    }
    Some(())
}

pub(super) fn widen(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let imm = i.field(16, 7) as u8;
    let width = if i.bit(24) {
        1u8 << (7 - imm.leading_zeros())
    } else {
        8 << i.field(22, 2)
    };
    if width == 64 {
        return None;
    }
    let combine = !i.bit(24) && !i.bit(11);
    let source = Reg((if combine { y } else { x }) + u8::from(i.bit(30)));
    let shift = if i.bit(24) { imm - width } else { width };
    for half in 0..2 {
        let mut word = Imm(0);
        for bit in (0..64u8).step_by(usize::from(width * 2)) {
            let part = b.alu(Shr, source, Imm(u64::from(32 * half + bit / 2)));
            let value = if i.bit(29) {
                b.low(part, width)
            } else {
                b.signed(part, width)
            };
            let v = if combine {
                let a = b.alu(Shr, Reg(x + half), Imm(bit.into()));
                b.alu(if i.bit(13) { Sub } else { Add }, a, value)
            } else {
                b.alu(Shl, value, Imm(shift.into()))
            };
            word = b.alu(Or, word, b.alu(Shl, b.low(v, width * 2), Imm(bit.into())))
        }
        b.write(dst + half, word)
    }
    Some(())
}

/// FRINTN, FRINTP, FRINTM and FRINTZ. Work in the encoding so values
/// beyond the integer conversion range and signed zeros stay intact.
pub(super) fn round_integral(b: &Builder, value: Value, bits: u8, mode: u32) -> Value {
    let (bias, fraction) = if bits == 64 { (1023, 52) } else { (127, 23) };
    let magnitude = b.low(value, bits - 1);
    let negative = b.bit(value, bits - 1);
    let sign = b.alu(And, value, Imm(1 << (bits - 1)));
    let exponent = b.alu(Shr, magnitude, Imm(fraction));
    let one = Imm(bias << fraction);
    let below_one = b.alu(Less, magnitude, one);
    let already_integer = b.alu(Less, Imm(bias + fraction - 1), exponent);
    let shift = b.alu(Sub, Imm(bias + fraction), exponent);
    let unit = b.alu(Shl, Imm(1), shift);
    let lost = b.alu(And, magnitude, b.alu(Sub, unit, Imm(1)));
    let truncated = b.alu(Sub, magnitude, lost);
    let (up, tiny_up) = if mode == 0 {
        let half = b.alu(Shr, unit, Imm(1));
        let odd = b.invert(b.alu(Eq, b.alu(And, magnitude, unit), Imm(0)));
        let tie = b.alu(And, odd, b.alu(Eq, lost, half));
        (
            b.alu(Or, b.alu(Less, half, lost), tie),
            b.alu(Less, Imm((bias - 1) << fraction), magnitude),
        )
    } else {
        let away = match mode {
            1 => b.invert(negative),
            2 => negative,
            _ => Imm(0),
        };
        let increase = |x| b.alu(And, away, b.invert(b.alu(Eq, x, Imm(0))));
        (increase(lost), increase(magnitude))
    };
    let rounded = b.alu(Add, truncated, b.select(up, unit, Imm(0)));
    let rounded = b.select(below_one, b.select(tiny_up, one, Imm(0)), rounded);
    let result = b.select(already_integer, magnitude, rounded);
    let nan = b.alu(Less, Imm((2 * bias + 1) << fraction), magnitude);
    let quiet = 1 << (fraction - 1);
    let signaling = b.alu(
        And,
        nan,
        b.alu(Eq, b.alu(And, magnitude, Imm(quiet)), Imm(0)),
    );
    b.write(crate::FPSR, b.alu(Or, Reg(crate::FPSR), signaling));
    b.alu(
        Or,
        sign,
        b.alu(Or, result, b.select(nan, Imm(quiet), Imm(0))),
    )
}
