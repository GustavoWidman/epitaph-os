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
                let a = if i.bit(12) {
                    b.alu(Shr, Reg(x + half), Imm(bit.into()))
                } else {
                    let part = b.alu(
                        Shr,
                        Reg(x + u8::from(i.bit(30))),
                        Imm(u64::from(32 * half + bit / 2)),
                    );
                    if i.bit(29) {
                        b.low(part, width)
                    } else {
                        b.signed(part, width)
                    }
                };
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

/// CNT reduces pairs of fields in parallel, stopping at byte boundaries.
pub(super) fn count_bits(b: &Builder, mut v: Value) -> Value {
    for (shift, byte) in [(1, 0x55), (2, 0x33), (4, 0x0f)] {
        let mask = Imm(u64::from_le_bytes([byte; 8]));
        v = b.alu(
            Add,
            b.alu(And, v, mask),
            b.alu(And, b.alu(Shr, v, Imm(shift)), mask),
        );
    }
    v
}

/// LD1 through LD4 and ST1 through ST4 access one lane of each
/// register. The replicate forms broadcast the loaded lane.
pub(super) fn single_structure(b: &Builder, i: &Word) -> Option<()> {
    let (d, n, m) = (i.r(0), i.r(5), i.r(16));
    if !i.bit(23) && m != 0 {
        return None;
    }
    let load = i.bit(22);
    let size = i.field(10, 2);
    let s = i.bit(12);
    let replicate = i.field(14, 2) == 3;
    let (bits, lane) = match i.field(14, 2) {
        0 => (8, i.field(10, 3)),
        1 if size & 1 == 0 => (16, i.field(11, 2)),
        2 if size == 0 => (32, u32::from(s)),
        2 if size == 1 && !s => (64, 0),
        3 if load && !s => (8u8 << size, 0),
        _ => return None,
    };
    let bytes = u64::from(bits / 8);
    let fields = 1 + 2 * u8::from(i.bit(13)) + u8::from(i.bit(21));
    let at = lane as u8 * bits;
    for f in 0..fields {
        let address = b.alu(Add, Reg(n), Imm(u64::from(f) * bytes));
        let dst = crate::VECTOR + 2 * ((d + f) & 31);
        let part = dst + u8::from(i.bit(30));
        if replicate {
            let mut value = b.load(address, bits);
            let mut width = bits;
            while width < 64 {
                value = b.alu(Or, value, b.alu(Shl, value, Imm(u64::from(width))));
                width *= 2;
            }
            b.write(dst, value);
            b.write(dst + 1, if i.bit(30) { value } else { Imm(0) });
        } else if load {
            let value = b.load(address, bits);
            let keep = b.alu(And, Reg(part), Imm(!(mask(bits) << at)));
            b.write(part, b.alu(Or, keep, b.alu(Shl, value, Imm(at.into()))));
        } else {
            b.store(address, bits, b.alu(Shr, Reg(part), Imm(at.into())));
        }
    }
    if i.bit(23) {
        let delta = if m == SP {
            Imm(u64::from(fields) * bytes)
        } else {
            Reg(m)
        };
        b.write(n, b.alu(Add, Reg(n), delta));
    }
    Some(())
}

/// SHL and signed or unsigned right shifts, optionally accumulating each lane.
pub(super) fn shift_immediate(b: &Builder, i: &Word, dst: u8, x: u8) -> Option<()> {
    let imm = i.field(16, 7) as u8;
    let width = 1u8.checked_shl(7u32.checked_sub(imm.leading_zeros())?)?;
    let scalar = i.bit(28);
    if width < 8 || (width == 64 && !i.bit(30)) || (scalar && width != 64) {
        return None;
    }
    let (op, count) = if i.bit(14) {
        if i.bit(29) {
            return None;
        }
        (Shl, imm - width)
    } else {
        (if i.bit(29) { Shr } else { Sar }, 2 * width - imm)
    };

    for half in 0..2 {
        let value = if half == 1 && (scalar || !i.bit(30)) {
            Imm(0)
        } else {
            let shifted = b.shift_lanes(op, width, Reg(x + half), count);
            if i.bit(12) && !i.bit(14) {
                b.packed(Add, width, Reg(dst + half), shifted)
            } else {
                shifted
            }
        };
        b.write(dst + half, value);
    }
    Some(())
}

/// SADDLP/UADDLP and their accumulating forms. Adjacent narrow lanes
/// add into a lane twice as wide, so no intermediate can overflow.
pub(super) fn pairwise_long(b: &Builder, i: &Word, dst: u8, x: u8) -> Option<()> {
    let width = 8u8 << i.field(22, 2);
    if width == 64 {
        return None;
    }
    for half in 0..2 {
        let mut result = Imm(0);
        if half == 0 || i.bit(30) {
            for bit in (0..64u8).step_by(usize::from(2 * width)) {
                let lane = |offset: u8| {
                    let v = b.alu(Shr, Reg(x + half), Imm(offset.into()));
                    if i.bit(29) {
                        b.low(v, width)
                    } else {
                        b.signed(v, width)
                    }
                };
                let mut sum = b.alu(Add, lane(bit), lane(bit + width));
                if i.bit(14) {
                    sum = b.alu(Add, sum, b.alu(Shr, Reg(dst + half), Imm(bit.into())));
                }
                result = b.alu(
                    Or,
                    result,
                    b.alu(Shl, b.low(sum, width * 2), Imm(bit.into())),
                );
            }
        }
        b.write(dst + half, result);
    }
    Some(())
}

/// SMULL, UMULL and their accumulating and subtracting forms.
pub(super) fn multiply_long(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let width = 8u8 << i.field(22, 2);
    if width == 64 {
        return None;
    }
    for half in 0..2 {
        let mut result = Imm(0);
        for bit in (0..64u8).step_by(usize::from(2 * width)) {
            let lane = |r| {
                let part = Reg(r + u8::from(i.bit(30)));
                let v = b.alu(Shr, part, Imm(u64::from(half * 32 + bit / 2)));
                if i.bit(29) {
                    b.low(v, width)
                } else {
                    b.signed(v, width)
                }
            };
            let mut product = b.alu(Mul, lane(x), lane(y));
            if !i.bit(14) {
                let old = b.alu(Shr, Reg(dst + half), Imm(bit.into()));
                product = b.alu(if i.bit(13) { Sub } else { Add }, old, product);
            }
            result = b.alu(
                Or,
                result,
                b.alu(Shl, b.low(product, width * 2), Imm(bit.into())),
            );
        }
        b.write(dst + half, result);
    }
    Some(())
}

/// ZIP interleaves matching halves. UZP and TRN take alternate lanes.
pub(super) fn permute(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    if i.field(12, 2) != 3 {
        let width = 8 << i.field(22, 2);
        if width == 64 && !i.bit(30) {
            return None;
        }
        let count = if i.bit(30) { 128 / width } else { 64 / width };
        let mut result = [Imm(0); 2];
        // UZP concatenates the even or odd lanes. TRN alternates
        // sources while selecting the same parity in each pair.
        for j in 0..count {
            let (base, pair) = if i.bit(13) {
                (if j % 2 == 0 { x } else { y }, j / 2)
            } else {
                (if j < count / 2 { x } else { y }, j % (count / 2))
            };
            let bit = (pair * 2 + u8::from(i.bit(14))) * width;
            let lane = b.low(
                b.alu(Shr, Reg(base + bit / 64), Imm(u64::from(bit % 64))),
                width,
            );
            let out = j * width;
            let word = &mut result[usize::from(out / 64)];
            *word = b.alu(Or, *word, b.alu(Shl, lane, Imm(u64::from(out % 64))));
        }
        b.write(dst, result[0]);
        b.write(dst + 1, result[1])
    } else {
        let bits = 8 << i.field(22, 2);
        let high = u8::from(i.bit(14));
        if bits == 64 && !i.bit(30) {
            return None;
        }
        let part = |base| {
            if i.bit(30) {
                Reg(base + high)
            } else {
                b.alu(Shr, Reg(base), Imm(32 * u64::from(high)))
            }
        };
        let halves = b.interleave(bits, part(x), part(y));
        b.write(dst, halves[0]);
        b.write(dst + 1, if i.bit(30) { halves[1] } else { Imm(0) })
    }
    Some(())
}

/// Across-lane reductions. SADDLV and UADDLV widen before adding.
pub(super) fn reduce(b: &Builder, i: &Word, dst: u8, x: u8) -> Option<()> {
    let width = 8u8 << i.field(22, 2);
    if width == 64 || (width == 32 && !i.bit(30)) {
        return None;
    }
    let long = !i.bit(15);
    let count = if i.bit(30) { 128 } else { 64 };
    let lane = |bit: u8| {
        let value = b.alu(Shr, Reg(x + bit / 64), Imm(u64::from(bit % 64)));
        if long && !i.bit(29) {
            b.signed(value, width)
        } else {
            b.low(value, width)
        }
    };
    let key = |v| {
        if i.bit(29) {
            v
        } else {
            b.alu(Xor, v, Imm(1 << (width - 1)))
        }
    };
    let mut result = lane(0);
    for bit in (width..count).step_by(width as usize) {
        let v = lane(bit);
        result = if i.bit(12) {
            b.alu(Add, result, v)
        } else {
            let less = b.alu(Less, key(v), key(result));
            if i.bit(16) {
                b.select(less, v, result)
            } else {
                b.select(less, result, v)
            }
        };
    }
    b.write(dst, b.low(result, if long { width * 2 } else { width }));
    b.write(dst + 1, Imm(0));
    Some(())
}

/// FCVTZS and FCVTZU in a SIMD register, scalar or packed.
pub(super) fn truncate_lanes(b: &Builder, i: &Word, dst: u8, x: u8, bits: u8) -> Option<()> {
    if bits == 64 && !i.bit(30) {
        return None;
    }
    let single = i.bit(28);
    for half in 0..2 {
        let mut result = Imm(0);
        if half == 0 || (!single && i.bit(30)) {
            let lane = |v| b.truncate_float(bits, b.low(v, bits), bits, i.bit(29));
            let source = Reg(x + half);
            result = lane(source);
            if bits == 32 && !single {
                let high = lane(b.alu(Shr, source, Imm(32)));
                result = b.alu(Or, result, b.alu(Shl, high, Imm(32)));
            }
        }
        b.write(dst + half, result);
    }
    Some(())
}

/// FMUL by an indexed element of a vector register.
pub(super) fn multiply_element(
    b: &Builder,
    i: &Word,
    dst: u8,
    x: u8,
    y: u8,
    bits: u8,
) -> Option<()> {
    use crate::simd::Float;
    if bits == 64 && (i.bit(21) || !i.bit(30)) {
        return None;
    }
    let source = Reg(y + u8::from(i.bit(11)));
    let value = b.low(
        if i.bit(21) {
            b.alu(Shr, source, Imm(32))
        } else {
            source
        },
        bits,
    );
    if i.bit(28) {
        b.write(dst, b.float(Float::Mul, bits, b.low(Reg(x), bits), value));
        b.write(dst + 1, Imm(0));
    } else {
        let repeated = if bits == 32 {
            b.alu(Or, value, b.alu(Shl, value, Imm(32)))
        } else {
            value
        };
        for half in 0..2 {
            let v = if half == 0 || i.bit(30) {
                b.packed_float(Float::Mul, bits, Reg(x + half), repeated)
            } else {
                Imm(0)
            };
            b.write(dst + half, v);
        }
    }
    Some(())
}
