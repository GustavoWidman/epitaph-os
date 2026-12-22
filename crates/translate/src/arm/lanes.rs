//! Scalar and vector forms with independent input elements.
use super::*;
use crate::{
    ir::Op,
    simd::{Float, Sse},
};

pub(super) fn get(b: &Builder, r: u8, lane: u8, width: u8) -> Value {
    let bit = lane * width;
    b.low(
        b.alu(Shr, Reg(r + bit / 64), Imm(u64::from(bit % 64))),
        width,
    )
}

pub(super) fn write(b: &Builder, dst: u8, width: u8, count: u8, mut f: impl FnMut(u8) -> Value) {
    let mut words = [Imm(0); 2];
    for lane in 0..count {
        let bit = lane * width;
        let part = &mut words[usize::from(bit / 64)];
        *part = b.alu(
            Or,
            *part,
            b.alu(Shl, b.low(f(lane), width), Imm(u64::from(bit % 64))),
        );
    }
    b.write(dst, words[0]);
    b.write(dst + 1, words[1]);
}

pub(super) fn count(i: &Word, width: u8) -> Option<u8> {
    match (i.bit(28), i.bit(30), width) {
        (true, true, _) => Some(1),
        (false, true, _) => Some(128 / width),
        (false, false, 64) | (true, false, _) => None,
        _ => Some(64 / width),
    }
}

pub(super) fn integer(b: &Builder, i: &Word, dst: u8, x: u8) -> Option<()> {
    let width = 8 << i.field(22, 2);
    let n = count(i, width)?;
    let sign = width - 1;
    let read = |r, k| get(b, r, k, width);
    match i.0 {
        w if w & 0xbf3ffc00 == 0x0e20b800 || w & 0xfffffc00 == 0x5ee0b800 => {
            write(b, dst, width, n, |k| {
                let a = read(x, k);
                b.select(b.bit(a, sign), b.alu(Sub, Imm(0), a), a)
            });
        }
        w if w & 0xbf3ffc00 == 0x0e204800 && width < 64 => {
            // CLS excludes the sign bit.
            write(b, dst, width, n, |k| {
                let a = read(x, k);
                let v = b.select(b.bit(a, sign), b.alu(Xor, a, Imm(mask(width))), a);
                b.alu(Sub, b.alu(Clz, v, Imm(0)), Imm(u64::from(65 - width)))
            });
        }
        _ => return None,
    }
    Some(())
}

pub(super) fn narrow(b: &Builder, i: &Word, dst: u8, v: Value) {
    if i.bit(30) && !i.bit(28) {
        b.write(dst + 1, v);
    } else {
        b.write(dst, v);
        b.write(dst + 1, Imm(0));
    }
}

fn precision(b: &Builder, v: Value, bits: u8) -> Value {
    let a = b.arm_input(v, bits, Imm(1));
    let value = b.step(Op::Sse(Sse::Precision, bits), a, Imm(0));
    b.default_nan(b.low(value, 96 - bits), 96 - bits)
}

/// The operation of a pairwise or across-vector instruction on two lanes:
/// bit 13 marks FMAXP and FMINP, bit 12 alone FADDP, and neither the
/// forms that prefer a number to a quiet NaN. Bit 23 selects the minimum.
fn combine(b: &Builder, w: u32, x: Value, y: Value, bits: u8) -> Value {
    if w & (3 << 12) == 1 << 12 {
        b.float(Float::Add, bits, x, y)
    } else {
        super::floating::extreme(b, x, y, bits, w & 1 << 23 != 0, w & 1 << 13 == 0)
    }
}

pub(super) fn floating(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let bits = if i.bit(22) { 64 } else { 32 };
    let input = |r, k| get(b, r, k, bits);
    let w = i.0;
    match w {
        _ if w & 0xbffffc00 == 0x0e617800 => {
            let start = 2 * u8::from(i.bit(30));
            write(b, dst, 64, 2, |k| {
                precision(b, get(b, x, start + k, 32), 32)
            });
        }
        _ if w & 0xbffffc00 == 0x0e616800 => {
            let lo = precision(b, Reg(x), 64);
            let hi = precision(b, Reg(x + 1), 64);
            narrow(b, i, dst, b.alu(Or, lo, b.alu(Shl, hi, Imm(32))));
        }
        _ if matches!(w & 0xbf20fc00, 0x0e20c400 | 0x0e20f400) => {
            write(b, dst, bits, count(i, bits)?, |k| {
                super::floating::extreme(b, input(x, k), input(y, k), bits, i.bit(23), !i.bit(12))
            });
        }
        // FABD
        _ if w & 0xbfa0fc00 == 0x2ea0d400 => {
            write(b, dst, bits, count(i, bits)?, |k| {
                b.low(
                    b.float(Float::Sub, bits, input(x, k), input(y, k)),
                    bits - 1,
                )
            });
        }
        // FADDP, FMAXP, FMINP and the number forms, of vectors and of the
        // two lanes of a scalar.
        _ if matches!(w & 0xbf20fc00, 0x2e20c400 | 0x2e20d400 | 0x2e20f400)
            || matches!(w & 0xff3ffc00, 0x7e30c800 | 0x7e30f800)
            || w & 0xffbffc00 == 0x7e30d800 =>
        {
            // A scalar's one result takes the two lanes of its source.
            let n = if i.bit(28) { 1 } else { count(i, bits)? };
            write(b, dst, bits, n, |k| {
                let r = if n == 1 || 2 * k < n { x } else { y };
                let start = if n == 1 { 0 } else { 2 * k % n };
                let (a, c) = (input(r, start), input(r, start + 1));
                combine(b, w, a, c, bits)
            });
        }
        // FMAXV, FMINV and the number forms reduce four lanes in pairs.
        _ if matches!(w & 0xff7ffc00, 0x6e30c800 | 0x6e30f800) => {
            let pair = |k| combine(b, w, input(x, k), input(x, k + 1), bits);
            let (low, high) = (pair(0), pair(2));
            write(b, dst, bits, 1, |_| combine(b, w, low, high, bits));
        }
        _ if matches!(
            w & 0xbfbffc00,
            0x0e218800
                | 0x0e219800
                | 0x0ea18800
                | 0x0ea19800
                | 0x2e218800
                | 0x2e219800
                | 0x2ea19800
        ) =>
        {
            let mode = if !i.bit(29) {
                Imm(u64::from(i.bit(12)) + 2 * u64::from(i.bit(23)))
            } else if !i.bit(12) {
                Imm(4)
            } else {
                super::floating::rounding_mode(b)
            };
            write(b, dst, bits, count(i, bits)?, |k| {
                super::floating::round_lane(
                    b,
                    input(x, k),
                    bits,
                    mode,
                    w & 0xbfbffc00 == 0x2e219800,
                )
            });
        }
        _ if matches!(
            w & 0xafbffc00,
            0x0ea0d800 | 0x2ea0c800 | 0x0ea0c800 | 0x2ea0d800 | 0x0ea0e800
        ) =>
        {
            write(b, dst, bits, count(i, bits)?, |k| {
                let a = b.arm_input(input(x, k), bits, Imm(1));
                let [less, equal, unordered] = b.float_order(bits, a, Imm(0));
                let greater = b.invert(b.alu(Or, unordered, b.alu(Or, less, equal)));
                let test = match w & 0xafbffc00 {
                    0x0ea0d800 => equal,
                    0x2ea0c800 => b.alu(Or, greater, equal),
                    0x0ea0c800 => greater,
                    0x2ea0d800 => b.alu(Or, less, equal),
                    _ => less,
                };
                b.raise(if w & 0xafbffc00 == 0x0ea0d800 {
                    b.signaling(a, bits)
                } else {
                    unordered
                });
                b.alu(Sub, Imm(0), test)
            });
        }
        _ if w & 0x7fbe0000 == 0x1e180000 => {
            let shift = 64 - i.field(10, 6) as u8;
            if shift > i.bits() {
                return None;
            }
            put(
                b,
                i.r(0),
                fixed(b, input(x, 0), bits, shift, i.bits(), i.bit(16)),
            );
        }
        _ if w & 0x8f80fc00 == 0x0f00fc00 && i.field(21, 2) != 0 => {
            let width = if i.bit(22) { 64 } else { 32 };
            let shift = 2 * width - i.field(16, 7) as u8;
            write(b, dst, width, count(i, width)?, |k| {
                fixed(b, get(b, x, k, width), width, shift, width, i.bit(29))
            });
        }
        _ => return None,
    }
    Some(())
}

// Scaling by 2^shift is exact in the conversion range. Clamp the
// exponent outside it so an integer overflow raises IOC without OFC.
fn fixed(b: &Builder, a: Value, bits: u8, shift: u8, width: u8, unsigned: bool) -> Value {
    let a = b.arm_input(a, bits, Imm(1));
    let (bias, fraction) = if bits == 64 { (1023u64, 52) } else { (127, 23) };
    let large = b.alu(
        Less,
        Imm(((bias + 64 - u64::from(shift)) << fraction) - 1),
        b.low(a, bits - 1),
    );
    let factor = Imm((bias + u64::from(shift)) << fraction);
    let scaled = b.step(
        Op::Float(Float::Mul, bits),
        b.select(large, Imm(0), a),
        factor,
    );
    let limit = b.alu(
        Or,
        b.alu(And, a, Imm(1 << (bits - 1))),
        Imm((bias + 64) << fraction),
    );
    let extreme = b.select(b.nan(a, bits), a, limit);
    b.arm_integer(bits, b.select(large, extreme, scaled), width, unsigned, 3)
}
