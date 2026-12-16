//! Arm floating-point arithmetic, Advanced SIMD and structure transfers.

use super::*;

/// VFPExpandImm. The leading exponent bit is the complement of the
/// repeated bit, and six bits supply the exponent tail and fraction.
fn float_immediate(imm: u32, bits: u8) -> u64 {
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

pub(super) fn simd(b: &Builder, i: &Word) -> Option<()> {
    use crate::{
        simd::{Float, Lane},
        VECTOR,
    };
    let w = i.0;
    let (d, n, m) = (i.r(0), i.r(5), i.r(16));
    let (dst, x, y) = (VECTOR + d * 2, VECTOR + n * 2, VECTOR + m * 2);
    let bits = if i.bit(22) { 64 } else { 32 };
    let scalar = |v| {
        b.write(dst, b.low(v, bits));
        b.write(dst + 1, Imm(0))
    };
    let a = b.low(Reg(x), bits);
    let c = b.low(Reg(y), bits);
    match w {
        _ if matches!(
            w & 0xbfa0fc00,
            0x0e20d400 | 0x0ea0d400 | 0x2e20dc00 | 0x2e20fc00
        ) =>
        {
            if bits == 64 && !i.bit(30) {
                return None;
            }
            let op = match w & 0xbfa0fc00 {
                0x0e20d400 => Float::Add,
                0x0ea0d400 => Float::Sub,
                0x2e20dc00 => Float::Mul,
                _ => Float::Div,
            };
            for half in 0..2 {
                let value = if half == 0 || i.bit(30) {
                    b.packed_float(op, bits, Reg(x + half), Reg(y + half))
                } else {
                    Imm(0)
                };
                b.write(dst + half, value)
            }
        }
        _ if matches!(w & 0xffe0fc00, 0x5ee08400 | 0x7ee08400 | 0x7ee08c00) => {
            let value = if i.bit(11) {
                b.alu(Sub, Imm(0), b.alu(Eq, Reg(x), Reg(y)))
            } else {
                b.alu(if i.bit(29) { Sub } else { Add }, Reg(x), Reg(y))
            };
            b.write(dst, value);
            b.write(dst + 1, Imm(0))
        }
        _ if w & 0xbffffc00 == 0x2e205800 => {
            b.write(dst, b.alu(Xor, Reg(x), Imm(u64::MAX)));
            b.write(
                dst + 1,
                if i.bit(30) {
                    b.alu(Xor, Reg(x + 1), Imm(u64::MAX))
                } else {
                    Imm(0)
                },
            )
        }
        _ if w & 0xbf3ffc00 == 0x0e212800
            || w & 0x9f20dc00 == 0x0e204000
            || (w & 0xbfc0f400 == 0x0f008400 && i.field(19, 4) != 0) =>
        {
            narrow(b, i, dst, x, y)?
        }
        _ if w & 0xbf3ffc00 == 0x2e213800
            || (w & 0x9fc0fc00 == 0x0f00a400 && i.field(19, 4) != 0)
            || w & 0x9f20dc00 == 0x0e201000 =>
        {
            widen(b, i, dst, x, y)?
        }
        _ if w & 0xbf80ec00 == 0x2f004400 && i.field(19, 4) != 0 => {
            let imm = i.field(16, 7) as u8;
            let width = 1u8 << (7 - imm.leading_zeros());
            if width == 64 && !i.bit(30) {
                return None;
            }
            let left = i.bit(12);
            let count = if left { imm - width } else { width * 2 - imm };
            let low = |n| if n == 0 { 0 } else { mask(n) };
            let keep = if left {
                low(count)
            } else {
                mask(width) ^ low(width - count)
            };
            let keep = Imm(keep * (u64::MAX / mask(width)));
            for half in 0..2 {
                let v = if half == 0 || i.bit(30) {
                    let shifted =
                        b.shift_lanes(if left { Shl } else { Shr }, width, Reg(x + half), count);
                    b.alu(Or, shifted, b.alu(And, Reg(dst + half), keep))
                } else {
                    Imm(0)
                };
                b.write(dst + half, v)
            }
        }
        _ if w & 0xff20fc00 == 0x7e202c00 => {
            let width = 8 << i.field(22, 2);
            let a = b.low(Reg(x), width);
            let c = b.low(Reg(y), width);
            let borrow = b.alu(Less, a, c);
            b.write(dst, b.select(borrow, Imm(0), b.alu(Sub, a, c)));
            b.write(dst + 1, Imm(0));
            b.write(
                crate::FPSR,
                b.alu(Or, Reg(crate::FPSR), b.alu(Shl, borrow, Imm(27))),
            );
        }
        _ if w & 0x7fbefc00 == 0x1e380000 => {
            put(b, d, b.truncate_float(bits, a, i.bits(), i.bit(16)))
        }
        _ if w & 0x7fbe0000 == 0x1e020000 => {
            let fractional = 64 - i.field(10, 6);
            if fractional > u32::from(i.bits()) {
                return None;
            }
            // The smallest possible nonzero magnitude is 2^-64. Both
            // formats can scale this entire range exactly after rounding.
            let (bias, fraction) = if bits == 64 { (1023, 52) } else { (127, 23) };
            let factor = u64::from(bias - fractional) << fraction;
            let value = b.int_float(bits, reg(n), i.bits(), i.bit(16));
            scalar(b.step(crate::ir::Op::Float(Float::Mul, bits), value, Imm(factor)))
        }
        _ if w & 0xdfbffc00 == 0x5e21d800 || w & 0x9fbffc00 == 0x0e21d800 => {
            let scalar = i.bit(28);
            if !scalar && bits == 64 && !i.bit(30) {
                return None;
            }
            let mut status = Reg(crate::FPSR);
            let mut convert = |v| {
                // A conversion is exact when the span from the highest
                // to the lowest set bit fits in the significand.
                let magnitude = if i.bit(29) {
                    b.low(v, bits)
                } else {
                    let signed = b.signed(v, bits);
                    b.select(b.bit(signed, 63), b.alu(Sub, Imm(0), signed), signed)
                };
                let zeros = b.alu(
                    Add,
                    b.alu(Clz, magnitude, Imm(0)),
                    b.alu(Ctz, magnitude, Imm(0)),
                );
                let precision = if bits == 64 { 53 } else { 24 };
                let lost = b.alu(Less, zeros, Imm(64 - precision));
                status = b.alu(Or, status, b.alu(Shl, lost, Imm(4)));
                b.int_float(bits, v, bits, i.bit(29))
            };
            for half in 0..2 {
                let v = Reg(x + half);
                let result = if half == 1 && (scalar || !i.bit(30)) {
                    Imm(0)
                } else if scalar || bits == 64 {
                    convert(v)
                } else {
                    let high = convert(b.alu(Shr, v, Imm(32)));
                    b.alu(Or, convert(v), b.alu(Shl, high, Imm(32)))
                };
                b.write(dst + half, result);
            }
            b.write(crate::FPSR, status);
        }
        _ if w & 0x7fbefc00 == 0x1e220000 => scalar(b.int_float(bits, reg(n), i.bits(), i.bit(16))),
        _ if w & 0xffa01fe0 == 0x1e201000 => scalar(Imm(float_immediate(i.field(13, 8), bits))),
        _ if w & 0xffa00c00 == 0x1e200400 => {
            b.compare_float(bits, a, c);
            condition_flags(b, i, b.condition(i.field(12, 4) as u8))
        }
        _ if w & 0xffa0cc00 == 0x1e200800 => {
            let op = [Float::Mul, Float::Div, Float::Add, Float::Sub][i.field(12, 2) as usize];
            b.scalar.set(Some(crate::simd::Scalar {
                flags_live: true,
                guest: b.guest,
                op,
                bits,
                dst,
                x,
                y,
            }));
            scalar(b.float(op, bits, a, c))
        }
        _ if w & 0xffbe7c00 == 0x1e244000 => scalar(round_integral(b, a, bits, i.field(15, 2))),
        _ if w & 0xffbffc00 == 0x1e20c000 => scalar(b.low(a, bits - 1)),
        _ if w & 0xffbffc00 == 0x1e214000 => scalar(b.alu(Xor, a, Imm(1 << (bits - 1)))),
        _ if w & 0xffbffc00 == 0x1e21c000 => {
            b.scalar.set(Some(crate::simd::Scalar {
                flags_live: true,
                guest: b.guest,
                op: Float::Sqrt,
                bits,
                dst,
                x,
                y: x,
            }));
            scalar(b.float(Float::Sqrt, bits, a, a))
        }
        _ if w & 0xbfbffc00 == 0x2ea1f800 => {
            if bits == 64 && !i.bit(30) {
                return None;
            }
            for half in 0..2 {
                let value = Reg(x + half);
                let result = if half == 0 || i.bit(30) {
                    b.packed_float(Float::Sqrt, bits, value, value)
                } else {
                    Imm(0)
                };
                b.write(dst + half, result);
            }
        }
        _ if w & 0xffbffc00 == 0x1e204000 => scalar(a),
        _ if w & 0xffa0fc07 == 0x1e202000 => {
            if i.bit(3) && m != 0 {
                return None;
            }
            b.comparison.set(Some(crate::simd::Comparison {
                branch_only: false,
                guest: b.guest,
                bits,
                x,
                y: (!i.bit(3)).then_some(y),
            }));
            b.compare_float(bits, a, if i.bit(3) { Imm(0) } else { c })
        }
        _ if w & 0xfffffc00 == 0x9eae0000 => put(b, d, Reg(x + 1)),
        _ if w & 0xfffffc00 == 0x9eaf0000 => b.write(dst + 1, reg(n)),
        _ if w & 0x7fbffc00 == 0x1e260000 && i.bit(31) == i.bit(22) => put(b, d, a),
        _ if w & 0x7fbffc00 == 0x1e270000 && i.bit(31) == i.bit(22) => scalar(reg(n)),
        _ if matches!(w & 0x9f80fc00, 0x0f000400 | 0x0f005400) && i.field(19, 4) != 0
            || matches!(w & 0xdf80fc00, 0x5f000400 | 0x5f005400) =>
        {
            let imm = i.field(16, 7) as u8;
            let width = 1u8.checked_shl(7u32.checked_sub(imm.leading_zeros())?)?;
            let scalar = i.bit(28);
            if width < 8 || (width == 64 && !i.bit(30)) || (scalar && width != 64) {
                return None;
            }
            let (op, count) = if i.bit(12) {
                if i.bit(29) {
                    return None;
                }
                (Shl, imm - width)
            } else {
                (if i.bit(29) { Shr } else { Sar }, 2 * width - imm)
            };
            b.write(dst, b.shift_lanes(op, width, Reg(x), count));
            b.write(
                dst + 1,
                if !scalar && i.bit(30) {
                    b.shift_lanes(op, width, Reg(x + 1), count)
                } else {
                    Imm(0)
                },
            );
        }
        _ if w & 0x9ff80c00 == 0x0f000400 => modified_immediate(b, i, dst)?,
        _ if w & 0xbfe08c00 == 0x0e000000 => {
            let words = (i.field(13, 2) + 1) * 2;
            for half in 0..2 {
                let mut result = Imm(0);
                if half == 0 || i.bit(30) {
                    for bit in (0..64).step_by(8) {
                        let index = b.low(b.alu(Shr, Reg(y + half), Imm(bit)), 8);
                        let mut word = Reg(x);
                        for part in 1..words {
                            let slot = VECTOR + (2 * n + part as u8) % 64;
                            let selected = b.alu(Eq, b.alu(Shr, index, Imm(3)), Imm(part.into()));
                            word = b.select(selected, Reg(slot), word)
                        }
                        // The scalar shift masks its count to six bits.
                        let byte = b.alu(Shr, word, b.alu(Shl, index, Imm(3)));
                        let fallback = if i.bit(12) {
                            b.alu(Shr, Reg(dst + half), Imm(bit))
                        } else {
                            Imm(0)
                        };
                        let valid = b.alu(Less, index, Imm(u64::from(words * 8)));
                        let lane = b.low(b.select(valid, byte, fallback), 8);
                        result = b.alu(Or, result, b.alu(Shl, lane, Imm(bit)))
                    }
                }
                b.write(dst + half, result)
            }
        }
        _ if matches!(w & 0xbf20bc00, 0x0e001800 | 0x0e002800) => {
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
        }
        _ if w & 0xbf20bc00 == 0x0e003800 => {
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
        _ if matches!(w & 0x9f20fc00, 0x0e20a400 | 0x0e20ac00) || w & 0xbf20fc00 == 0x0e20bc00 => {
            let width = 8 << i.field(22, 2);
            let add = i.bit(12);
            if width == 64 && (!add || !i.bit(30)) {
                return None;
            }
            let count = if i.bit(30) { 128 / width } else { 64 / width };
            let mut result = [Imm(0); 2];
            for j in 0..count {
                let base = if j < count / 2 { x } else { y };
                let lane = |k: u8| {
                    let bit = (2 * j % count + k) * width;
                    b.low(
                        b.alu(Shr, Reg(base + bit / 64), Imm(u64::from(bit % 64))),
                        width,
                    )
                };
                let (a, c) = (lane(0), lane(1));
                let value = if add {
                    b.low(b.alu(Add, a, c), width)
                } else {
                    let key = |v| {
                        if i.bit(29) {
                            v
                        } else {
                            b.alu(Xor, v, Imm(1 << (width - 1)))
                        }
                    };
                    let less = b.alu(Less, key(a), key(c));
                    if i.bit(11) {
                        b.select(less, a, c)
                    } else {
                        b.select(less, c, a)
                    }
                };
                let bit = j * width;
                let part = &mut result[usize::from(bit / 64)];
                *part = b.alu(Or, *part, b.alu(Shl, value, Imm(u64::from(bit % 64))))
            }
            b.write(dst, result[0]);
            b.write(dst + 1, result[1])
        }
        _ if w & 0x9f3efc00 == 0x0e30a800 || w & 0xbf3ffc00 == 0x0e31b800 => {
            let width = 8 << i.field(22, 2);
            if width == 64 || (width == 32 && !i.bit(30)) {
                return None;
            }
            let key = |v| {
                if i.bit(29) {
                    v
                } else {
                    b.alu(Xor, v, Imm(1 << (width - 1)))
                }
            };
            let mut result = b.low(Reg(x), width);
            let count = if i.bit(30) { 128 } else { 64 };
            for bit in (width..count).step_by(width as usize) {
                let v = b.low(
                    b.alu(Shr, Reg(x + bit / 64), Imm(u64::from(bit % 64))),
                    width,
                );
                result = if i.bit(12) {
                    b.alu(Add, result, v)
                } else {
                    let less = b.alu(Less, key(v), key(result));
                    if i.bit(16) {
                        b.select(less, v, result)
                    } else {
                        b.select(less, result, v)
                    }
                }
            }
            b.write(dst, b.low(result, width));
            b.write(dst + 1, Imm(0))
        }
        _ if matches!(
            w & 0xbf3ffc00,
            0x0e209800 | 0x0e208800 | 0x2e208800 | 0x2e209800 | 0x0e20a800
        ) =>
        {
            let width = 8 << i.field(22, 2);
            if width == 64 && !i.bit(30) {
                return None;
            }
            for half in 0..2 {
                let source = Reg(x + half);
                let value = if half == 1 && !i.bit(30) {
                    Imm(0)
                } else {
                    let greater = |v, t| b.lanes(Lane::Greater(true), width, v, t);
                    match w & 0xbf3ffc00 {
                        0x0e209800 => b.packed(Eq, width, source, Imm(0)),
                        0x0e208800 => greater(source, Imm(0)),
                        0x2e208800 => b.alu(Xor, greater(Imm(0), source), Imm(u64::MAX)),
                        0x2e209800 => b.alu(Xor, greater(source, Imm(0)), Imm(u64::MAX)),
                        _ => greater(Imm(0), source),
                    }
                };
                b.write(dst + half, value)
            }
        }
        _ if w & 0xbf3ffc00 == 0x2e204800 => {
            let width = 8 << i.field(22, 2);
            if width == 64 {
                return None;
            }
            for half in 0..2 {
                let v = if half == 0 || i.bit(30) {
                    b.lanes(Lane::LeadingZeros, width, Reg(x + half), Imm(0))
                } else {
                    Imm(0)
                };
                b.write(dst + half, v)
            }
        }
        _ if w & 0xbf3ffc00 == 0x0e200800 => {
            // REV64 reverses the lane order within each 64-bit half.
            let size = i.field(22, 2);
            if size == 3 {
                return None;
            }
            for half in 0..2 {
                let mut v = Reg(x + half);
                for stride in size..3 {
                    let shift = 8 << stride;
                    let low = u64::MAX / ((1u64 << shift) + 1);
                    let even = b.alu(Shl, b.alu(And, v, Imm(low)), Imm(shift));
                    let odd = b.alu(And, b.alu(Shr, v, Imm(shift)), Imm(low));
                    v = b.alu(Or, even, odd)
                }
                b.write(dst + half, if half == 1 && !i.bit(30) { Imm(0) } else { v })
            }
        }
        _ if w & 0xbfe08400 == 0x2e000000 => {
            let index = i.field(11, 4);
            let q = i.bit(30);
            if !q && index >= 8 {
                return None;
            }
            let parts = if q {
                [x, x + 1, y, y + 1]
            } else {
                [x, y, 0, 0]
            };
            let shift = u64::from(index % 8) * 8;
            for half in 0..2 {
                let n = (index / 8) as usize + half;
                let value = if !q && half == 1 {
                    Imm(0)
                } else if shift == 0 {
                    Reg(parts[n])
                } else {
                    b.alu(
                        Or,
                        b.alu(Shr, Reg(parts[n]), Imm(shift)),
                        b.alu(Shl, Reg(parts[n + 1]), Imm(64 - shift)),
                    )
                };
                b.write(dst + half as u8, value)
            }
        }
        _ => {
            let logic = w & 0xbfe0fc00;
            let packed = w & 0xbf20fc00;
            if i.bit(30) {
                use crate::simd::Packed as P;
                let bits = 8 << i.field(22, 2);
                let op = match logic {
                    0x0e201c00 => Some(P::And),
                    0x0ea01c00 => Some(P::Or),
                    0x2e201c00 => Some(P::Xor),
                    0x0e601c00 => Some(P::Bic),
                    0x2e206c00 | 0x0e606c00 => Some(P::Min),
                    0x2e206400 | 0x0e606400 => Some(P::Max),
                    _ => match packed {
                        0x0e208400 => Some(P::Add),
                        0x2e208400 => Some(P::Sub),
                        0x2e208c00 if bits < 64 => Some(P::Equal),
                        0x0e203400 if bits < 64 => Some(P::Greater),
                        0x0e209c00 if bits == 16 => Some(P::Mul),
                        _ => None,
                    },
                };
                if let Some(op) = op {
                    b.vector.set(Some(crate::simd::Vector {
                        dst,
                        x,
                        y,
                        op,
                        bits,
                    }));
                }
            }
            for half in 0..2 {
                let (a, c) = (Reg(x + half), Reg(y + half));
                let value = match logic {
                    0x0e201c00 => b.alu(And, a, c),
                    0x2e601c00 | 0x2ea01c00 | 0x2ee01c00 => {
                        let old = Reg(dst + half);
                        let (mask, yes, no) = match logic {
                            0x2e601c00 => (old, a, c),
                            0x2ea01c00 => (c, a, old),
                            _ => (c, old, a),
                        };
                        b.alu(Xor, no, b.alu(And, mask, b.alu(Xor, yes, no)))
                    }
                    _ if matches!(packed & !0x20000000, 0x0e204400 | 0x0e203c00)
                        || packed == 0x0e208c00 =>
                    {
                        let width = 8 << i.field(22, 2);
                        if width == 64 && !i.bit(30) {
                            return None;
                        }
                        if packed == 0x0e208c00 {
                            b.lanes(Lane::Test, width, a, c)
                        } else if i.bit(11) {
                            b.alu(
                                Xor,
                                b.lanes(Lane::Greater(!i.bit(29)), width, c, a),
                                Imm(u64::MAX),
                            )
                        } else {
                            b.lanes(Lane::Shift(!i.bit(29)), width, a, c)
                        }
                    }
                    0x0ea01c00 => b.alu(Or, a, c),
                    0x2e201c00 => b.alu(Xor, a, c),
                    0x0e601c00 => b.alu(And, a, b.alu(Xor, c, Imm(u64::MAX))),
                    _ if matches!(packed & !0x20000000, 0x0e203400 | 0x0e206400 | 0x0e206c00) => {
                        let signed = !i.bit(29);
                        let width = 8 << i.field(22, 2);
                        let how = match packed & !0x20000000 {
                            0x0e203400 if width != 64 || i.bit(30) => Lane::Greater(signed),
                            0x0e206400 if width != 64 => Lane::Max(signed),
                            0x0e206c00 if width != 64 => Lane::Min(signed),
                            _ => return None,
                        };
                        b.lanes(how, width, a, c)
                    }
                    _ => {
                        let op = match packed {
                            0x0e208400 => Add,
                            0x2e208400 => Sub,
                            0x2e208c00 => Eq,
                            0x0e209c00 if i.field(22, 2) != 3 => Mul,
                            _ => return None,
                        };
                        let width = 8 << i.field(22, 2);
                        if width == 64 && !i.bit(30) {
                            return None;
                        }
                        b.packed(op, width, a, c)
                    }
                };
                b.write(
                    dst + half,
                    if half == 1 && !i.bit(30) {
                        Imm(0)
                    } else {
                        value
                    },
                )
            }
        }
    }
    Some(())
}

/// AdvSIMDExpandImm. Even modes move a literal, odd modes below 12
/// combine it with the old vector. The last four modes encode masks
/// and floating-point constants.
fn modified_immediate(b: &Builder, i: &Word, dst: u8) -> Option<()> {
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

fn narrow(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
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

fn widen(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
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
fn round_integral(b: &Builder, value: Value, bits: u8, mode: u32) -> Value {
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
