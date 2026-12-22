//! Arm floating-point arithmetic, Advanced SIMD.

use super::{elements::*, floating::*, *};

use crate::{
    simd::{Float, Lane},
    VECTOR,
};

// Do not evaluate the inactive half. Floating-point operations on its
// contents could contribute spurious exceptions to FPSR.
fn halves(b: &Builder, dst: u8, full: bool, mut compute: impl FnMut(u8) -> Value) {
    b.write(dst, compute(0));
    b.write(dst + 1, if full { compute(1) } else { Imm(0) });
}

pub(super) fn simd(b: &Builder, i: &Word) -> Option<()> {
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
    // Scalar Advanced SIMD sets bits 28 and 30. The floating-point
    // instructions, which share fields with it, set only bit 28.
    let advanced = !i.bit(28) || i.bit(30);
    if ((w >> 24 == 0x1e || w & 0xffa0fc00 == 0x7ea0d400) && scalar_math(b, i, dst, x, y, bits))
        || super::precision::decode(b, i, dst, x).is_some()
        || advanced
            && (super::saturating::narrowing(b, i, dst, x).is_some()
                || super::halving::decode(b, i, dst, x, y).is_some()
                || super::long::decode(b, i, dst, x, y).is_some()
                || super::saturating::decode(b, i, dst, x, y).is_some()
                || super::shifts::decode(b, i, dst, x, y).is_some()
                || super::convert::decode(b, i, dst, x).is_some()
                || super::doubling::decode(b, i, dst, x, y).is_some()
                || super::bits::decode(b, i, dst, x, y).is_some()
                || super::estimates::decode(b, i, dst, x, y).is_some()
                || super::clamped::decode(b, i, dst, x).is_some())
        || super::lanes::integer(b, i, dst, x).is_some()
        || super::lanes::floating(b, i, dst, x, y).is_some()
    {
        return Some(());
    }
    match w {
        _ if w & 0xbf3ffc00 == 0x2e20b800 || w & 0xfffffc00 == 0x7ee0b800 => {
            // NEG, vector or scalar doubleword.
            let width = 8 << i.field(22, 2);
            if width == 64 && !i.bit(30) {
                return None;
            }
            halves(b, dst, i.bit(30) && !i.bit(28), |half| {
                b.packed(Sub, width, Imm(0), Reg(x + half))
            });
        }
        _ if w & 0xdfe0f400 == 0x5ee03400 => {
            // CMGT, CMHI and their inclusive forms CMGE and CMHS.
            let gt = Lane::Greater(!i.bit(29));
            scalar(if i.bit(11) {
                b.alu(Xor, b.lanes(gt, 64, c, a), Imm(u64::MAX))
            } else {
                b.lanes(gt, 64, a, c)
            });
        }
        _ if matches!(
            w & 0xfffffc00,
            0x5ee08800 | 0x5ee09800 | 0x5ee0a800 | 0x7ee08800 | 0x7ee09800
        ) =>
        {
            // The doubleword comparisons with zero.
            let negative = b.bit(Reg(x), 63);
            let zero = b.alu(Eq, Reg(x), Imm(0));
            let yes = match w & 0xfffffc00 {
                0x5ee09800 => zero,
                0x5ee08800 => b.invert(b.alu(Or, negative, zero)),
                0x7ee08800 => b.invert(negative),
                0x7ee09800 => b.alu(Or, negative, zero),
                _ => negative,
            };
            b.write(dst, b.alu(Sub, Imm(0), yes));
            b.write(dst + 1, Imm(0));
        }
        _ if w & 0x9fbffc00 == 0x0ea0f800 => {
            if bits == 64 && !i.bit(30) {
                return None;
            }
            let sign = if bits == 64 {
                1 << 63
            } else {
                0x8000000080000000
            };
            halves(b, dst, i.bit(30), |half| {
                if i.bit(29) {
                    b.alu(Xor, Reg(x + half), Imm(sign))
                } else {
                    b.alu(And, Reg(x + half), Imm(!sign))
                }
            });
        }
        _ if w & 0x9f3fbc00 == 0x0e202800 => pairwise_long(b, i, dst, x)?,
        _ if w & 0xffa00c00 == 0x1e200c00 => {
            scalar(b.select(b.condition(i.field(12, 4) as u8), a, c));
        }
        _ if matches!(w & 0xfffffc00, 0x1e22c000 | 0x1e624000) => {
            let a = b.arm_input(a, bits, Imm(1));
            let value = b.step(
                crate::ir::Op::Sse(crate::simd::Sse::Precision, bits),
                a,
                Imm(0),
            );
            b.write(dst, b.default_nan(b.low(value, 96 - bits), 96 - bits));
            b.write(dst + 1, Imm(0));
        }
        _ if w & 0xbffffc00 == 0x0e205800 => {
            b.write(dst, count_bits(b, Reg(x)));
            b.write(
                dst + 1,
                if i.bit(30) {
                    count_bits(b, Reg(x + 1))
                } else {
                    Imm(0)
                },
            );
        }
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
            halves(b, dst, i.bit(30), |half| {
                b.packed_float(op, bits, Reg(x + half), Reg(y + half))
            });
        }
        _ if matches!(
            w & 0xffe0fc00,
            0x5ee08400 | 0x7ee08400 | 0x5ee08c00 | 0x7ee08c00
        ) =>
        {
            // ADD, SUB, CMTST and CMEQ of doublewords.
            let value = match (i.bit(11), i.bit(29)) {
                (false, false) => b.alu(Add, Reg(x), Reg(y)),
                (false, true) => b.alu(Sub, Reg(x), Reg(y)),
                (true, false) => {
                    let none = b.alu(Eq, b.alu(And, Reg(x), Reg(y)), Imm(0));
                    b.alu(Sub, none, Imm(1))
                }
                (true, true) => b.alu(Sub, Imm(0), b.alu(Eq, Reg(x), Reg(y))),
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
            || w & 0x9f20cc00 == 0x0e200000 =>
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
            halves(b, dst, i.bit(30), |half| {
                let shifted =
                    b.shift_lanes(if left { Shl } else { Shr }, width, Reg(x + half), count);
                b.alu(Or, shifted, b.alu(And, Reg(dst + half), keep))
            });
        }
        _ => return conversions_and_comparisons(b, i, [dst, x, y], bits, [a, c]),
    }
    Some(())
}

fn conversions_and_comparisons(
    b: &Builder,
    i: &Word,
    [dst, x, y]: [u8; 3],
    bits: u8,
    [a, c]: [Value; 2],
) -> Option<()> {
    let w = i.0;
    let (d, n, m) = (i.r(0), i.r(5), i.r(16));
    let scalar = |v| {
        b.write(dst, b.low(v, bits));
        b.write(dst + 1, Imm(0))
    };

    match w {
        // FCVT[NPMZ]S/U. Round in the source format before saturation.
        _ if w & 0x7fa6fc00 == 0x1e200000 || w & 0x7fbefc00 == 0x1e240000 => {
            convert_integer(b, i, d, bits, a)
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
            halves(b, dst, !scalar && i.bit(30), |half| {
                let v = Reg(x + half);
                if scalar || bits == 64 {
                    convert(v)
                } else {
                    let high = convert(b.alu(Shr, v, Imm(32)));
                    b.alu(Or, convert(v), b.alu(Shl, high, Imm(32)))
                }
            });
            b.write(crate::FPSR, status);
        }
        _ if w & 0x7fbefc00 == 0x1e220000 => scalar(b.int_float(bits, reg(n), i.bits(), i.bit(16))),
        _ if w & 0xffa01fe0 == 0x1e201000 => scalar(Imm(float_immediate(i.field(13, 8), bits))),
        _ if w & 0xffa00c00 == 0x1e200400 => {
            let enabled = b.condition(i.field(12, 4) as u8);
            compare(b, i, bits, a, c, enabled);
            condition_flags(b, i, enabled)
        }
        _ if matches!(w & 0xbfa0fc00, 0x0e20e400 | 0x2e20e400 | 0x2ea0e400)
            || matches!(w & 0xffa0fc00, 0x5e20e400 | 0x7e20e400 | 0x7ea0e400)
            || matches!(w & 0xbfa0fc00, 0x2e20ec00 | 0x2ea0ec00)
            || matches!(w & 0xffa0fc00, 0x7e20ec00 | 0x7ea0ec00) =>
        {
            compare_lanes(b, i, dst, x, y, bits)?
        }
        _ if w & 0xbfbffc00 == 0x2ea1f800 => {
            if bits == 64 && !i.bit(30) {
                return None;
            }
            halves(b, dst, i.bit(30), |half| {
                let value = Reg(x + half);
                b.packed_float(Float::Sqrt, bits, value, value)
            });
        }
        _ if w & 0xffbffc00 == 0x1e204000 => scalar(a),
        _ if w & 0xffa0fc07 == 0x1e202000 => {
            if i.bit(3) && m != 0 {
                return None;
            }
            b.forms.borrow_mut().comparison = Some(crate::simd::Comparison {
                branch_only: false,
                signaling: i.bit(4),
                guest: b.guest,
                bits,
                x,
                y: (!i.bit(3)).then_some(y),
            });
            compare(b, i, bits, a, if i.bit(3) { Imm(0) } else { c }, Imm(1))
        }
        _ if w & 0xfffffc00 == 0x9eae0000 => put(b, d, Reg(x + 1)),
        _ if w & 0xfffffc00 == 0x9eaf0000 => b.write(dst + 1, reg(n)),
        _ if w & 0x7fbffc00 == 0x1e260000 && i.bit(31) == i.bit(22) => put(b, d, a),
        _ if w & 0x7fbffc00 == 0x1e270000 && i.bit(31) == i.bit(22) => scalar(reg(n)),
        _ => return permutations_and_reductions(b, i, [dst, x, y], bits),
    }
    Some(())
}

fn permutations_and_reductions(
    b: &Builder,
    i: &Word,
    [dst, x, y]: [u8; 3],
    bits: u8,
) -> Option<()> {
    let w = i.0;
    let n = i.r(5);
    match w {
        _ if matches!(w & 0x9f80fc00, 0x0f000400 | 0x0f001400 | 0x0f005400)
            && i.field(19, 4) != 0
            || matches!(w & 0xdf80fc00, 0x5f000400 | 0x5f001400 | 0x5f005400) =>
        {
            shift_immediate(b, i, dst, x)?
        }
        _ if w & 0x9ff80c00 == 0x0f000400 => modified_immediate(b, i, dst)?,
        _ if w & 0xbfe08c00 == 0x0e000000 => {
            let words = (i.field(13, 2) + 1) * 2;
            halves(b, dst, i.bit(30), |half| {
                let mut result = Imm(0);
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
                result
            });
        }
        _ if matches!(w & 0xbf20bc00, 0x0e001800 | 0x0e002800 | 0x0e003800) => {
            permute(b, i, dst, x, y)?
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
        _ if w & 0x9f3efc00 == 0x0e30a800
            || w & 0xbf3ffc00 == 0x0e31b800
            || w & 0x9f3ffc00 == 0x0e303800 =>
        {
            reduce(b, i, dst, x)?
        }
        _ if w & 0xfffffc00 == 0x5ef1b800 => {
            // ADDP Dd,Vn.2D
            b.write(dst, b.alu(Add, Reg(x), Reg(x + 1)));
            b.write(dst + 1, Imm(0));
        }
        _ if w & 0x9fbffc00 == 0x0ea1b800 || w & 0xdfbffc00 == 0x5ea1b800 => {
            truncate_lanes(b, i, dst, x, bits)?;
        }
        _ if matches!(w & 0xbf00f400, 0x0f008000 | 0x2f000000 | 0x2f004000) => {
            integer_by_element(b, i, dst, x)?;
        }
        _ if w & 0xbf80f400 == 0x0f809000 || w & 0xff80f400 == 0x5f809000 => {
            multiply_element(b, i, dst, x, y, bits)?;
        }
        _ => return unary_and_extract(b, i, [dst, x, y]),
    }
    Some(())
}

fn unary_and_extract(b: &Builder, i: &Word, [dst, x, y]: [u8; 3]) -> Option<()> {
    let w = i.0;

    match w {
        _ if matches!(
            w & 0xbf3ffc00,
            0x0e209800 | 0x0e208800 | 0x2e208800 | 0x2e209800 | 0x0e20a800
        ) =>
        {
            let width = 8 << i.field(22, 2);
            if width == 64 && !i.bit(30) {
                return None;
            }
            halves(b, dst, i.bit(30), |half| {
                let source = Reg(x + half);
                let greater = |v, t| b.lanes(Lane::Greater(true), width, v, t);
                match w & 0xbf3ffc00 {
                    0x0e209800 => b.packed(Eq, width, source, Imm(0)),
                    0x0e208800 => greater(source, Imm(0)),
                    0x2e208800 => b.alu(Xor, greater(Imm(0), source), Imm(u64::MAX)),
                    0x2e209800 => b.alu(Xor, greater(source, Imm(0)), Imm(u64::MAX)),
                    _ => greater(Imm(0), source),
                }
            });
        }
        _ if w & 0xbf3ffc00 == 0x2e204800 => {
            let width = 8 << i.field(22, 2);
            if width == 64 {
                return None;
            }
            halves(b, dst, i.bit(30), |half| {
                b.lanes(Lane::LeadingZeros, width, Reg(x + half), Imm(0))
            });
        }
        _ if matches!(w & 0xbf3ffc00, 0x0e200800 | 0x2e200800 | 0x0e201800) => {
            // REV16/32/64 exchange progressively larger groups of lanes.
            let limit = if i.bit(12) {
                1
            } else if i.bit(29) {
                2
            } else {
                3
            };
            let size = i.field(22, 2);
            if size >= limit {
                return None;
            }
            for half in 0..2 {
                let mut v = Reg(x + half);
                for stride in size..limit {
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
        _ => return binary_lanes(b, i, [dst, x, y]),
    }
    Some(())
}

fn binary_lanes(b: &Builder, i: &Word, [dst, x, y]: [u8; 3]) -> Option<()> {
    let w = i.0;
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
            0x2e206c00 | 0x0e606c00 => Some(P::Min(!i.bit(29))),
            0x2e206400 | 0x0e606400 => Some(P::Max(!i.bit(29))),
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
            b.forms.borrow_mut().vector = Some(crate::simd::Vector {
                dst,
                x,
                y,
                op,
                bits,
            });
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
            _ if packed & !0x20000000 == 0x0e209400 => {
                let width = 8 << i.field(22, 2);
                if width == 64 {
                    return None;
                }
                let product = b.packed(Mul, width, a, c);
                b.packed(
                    if i.bit(29) { Sub } else { Add },
                    width,
                    Reg(dst + half),
                    product,
                )
            }
            0x0ea01c00 => b.alu(Or, a, c),
            0x0ee01c00 => b.alu(Or, a, b.alu(Xor, c, Imm(u64::MAX))),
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
    Some(())
}
