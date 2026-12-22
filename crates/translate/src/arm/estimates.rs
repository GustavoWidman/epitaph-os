//! The reciprocal and reciprocal square root estimates, their refinement
//! steps, FRECPX and FMULX. The estimates give the bits the architecture's
//! pseudocode defines, which programs see.

use super::lanes::{count, get, write};
use super::*;
use crate::{
    simd::{fused::Operands, Float},
    FPCR,
};

const INVALID: u64 = 1;
const DIVIDED_BY_ZERO: u64 = 2;
const OVERFLOWED_INEXACT: u64 = 4 | 16;
const UNDERFLOWED: u64 = 8;

/// RecipEstimate: a reciprocal of nine bits from nine bits.
fn reciprocal(b: &Builder, a: Value) -> Value {
    let odd = b.alu(Add, b.alu(Add, a, a), Imm(1));
    let quotient = b.alu(Div, Imm(1 << 19), odd);
    b.alu(Shr, b.alu(Add, quotient, Imm(1)), Imm(1))
}

/// RecipSqrtEstimate for 128 to 511.
fn root_reciprocal(b: &Builder, a: Value) -> Value {
    let low = b.alu(Add, b.alu(Add, a, a), Imm(1));
    let even = b.alu(And, a, Imm(!1));
    let high = b.alu(Shl, b.alu(Add, even, Imm(1)), Imm(1));
    let a = b.select(b.alu(Less, a, Imm(256)), low, high);
    // The largest ten-bit root with a * root * root below 2^28.
    let mut root = Imm(512);
    for bit in (0..9).rev() {
        let next = b.alu(Add, root, Imm(1 << bit));
        let square = b.alu(Mul, next, next);
        let fits = b.alu(Less, b.alu(Mul, a, square), Imm(1 << 28));
        root = b.select(fits, next, root);
    }
    b.alu(Shr, b.alu(Add, root, Imm(1)), Imm(1))
}

#[derive(Clone, Copy)]
struct Float754 {
    bits: u8,
    fraction: u8,
}

impl Float754 {
    fn new(bits: u8) -> Self {
        let fraction = if bits == 64 { 52 } else { 23 };
        Self { bits, fraction }
    }
    fn infinity(self) -> u64 {
        mask(self.bits - 1 - self.fraction) << self.fraction
    }
    fn bias(self) -> u64 {
        mask(self.bits - 2 - self.fraction)
    }
}

/// The classes of an operand, after flushing under FZ.
struct Operand {
    value: Value,
    negative: Value,
    exponent: Value,
    /// The fraction, extended to 52 bits.
    fraction: Value,
    nan: Value,
    infinite: Value,
    zero: Value,
}

fn unpack(b: &Builder, a: Value, f: Float754) -> Operand {
    let value = b.arm_input(a, f.bits, Imm(1));
    let magnitude = b.low(value, f.bits - 1);
    let fraction = b.low(value, f.fraction);
    Operand {
        value,
        negative: b.bit(value, f.bits - 1),
        exponent: b.alu(Shr, magnitude, Imm(f.fraction.into())),
        fraction: b.alu(Shl, fraction, Imm(u64::from(52 - f.fraction))),
        nan: b.alu(Less, Imm(f.infinity()), magnitude),
        infinite: b.alu(Eq, magnitude, Imm(f.infinity())),
        zero: b.alu(Eq, magnitude, Imm(0)),
    }
}

/// The quiet or default NaN for an operand that is one.
fn nan_result(b: &Builder, a: Value, f: Float754) -> Value {
    let quiet = b.alu(Or, a, Imm(1 << (f.fraction - 1)));
    b.default_nan(quiet, f.bits)
}

/// FRECPE.
fn reciprocal_estimate(b: &Builder, a: Value, f: Float754) -> Value {
    let x = unpack(b, a, f);
    let sign = b.alu(Shl, x.negative, Imm(u64::from(f.bits - 1)));
    let denormal = b.alu(Eq, x.exponent, Imm(0));
    // Below a quarter of the smallest normal number the result is too
    // large for the format.
    let huge = b.alu(And, denormal, b.alu(Less, x.fraction, Imm(1 << 50)));
    let huge = b.alu(And, huge, b.invert(x.zero));
    // Under FZ a result below the normal range is zero.
    let top = 2 * f.bias() - 1;
    let tiny = b.alu(Less, Imm(top - 1), x.exponent);
    let flushed = b.alu(And, tiny, b.bit(Reg(FPCR), 24));
    let flushed = b.alu(And, flushed, b.invert(b.alu(Or, x.nan, x.infinite)));

    // Normalize a subnormal by one or two places.
    let second = b.bit(x.fraction, 51);
    let places = b.alu(Sub, Imm(2), second);
    let shifted = b.low(b.alu(Shl, x.fraction, places), 52);
    let fraction = b.select(denormal, shifted, x.fraction);
    let lower = b.select(second, Imm(0), Imm(u64::MAX));
    let exponent = b.select(denormal, lower, x.exponent);

    let scaled = b.alu(Or, Imm(256), b.alu(Shr, fraction, Imm(44)));
    let estimate = b.low(reciprocal(b, scaled), 8);
    let fraction = b.alu(Shl, estimate, Imm(44));
    let exponent = b.alu(Sub, Imm(top), exponent);
    // A result below the normal range keeps its leading one.
    let none = b.alu(Eq, exponent, Imm(0));
    let below = b.alu(Eq, exponent, Imm(u64::MAX));
    let half = b.alu(Or, Imm(1 << 51), b.alu(Shr, fraction, Imm(1)));
    let quarter = b.alu(Or, Imm(1 << 50), b.alu(Shr, fraction, Imm(2)));
    let fraction = b.select(none, half, fraction);
    let fraction = b.select(below, quarter, fraction);
    let exponent = b.select(below, Imm(0), exponent);
    let fraction = b.alu(Shr, fraction, Imm(u64::from(52 - f.fraction)));
    let finite = b.alu(Shl, exponent, Imm(f.fraction.into()));
    let finite = b.alu(Or, finite, fraction);

    let (up, down) = (b.bit(Reg(FPCR), 22), b.bit(Reg(FPCR), 23));
    let nearest = b.invert(b.alu(Or, up, down));
    let upward = b.alu(And, up, b.invert(x.negative));
    let downward = b.alu(And, down, x.negative);
    let toward = b.alu(And, b.alu(Xor, up, down), b.alu(Or, upward, downward));
    let to_infinity = b.alu(Or, nearest, toward);
    let largest = b.alu(Sub, Imm(f.infinity()), b.invert(to_infinity));

    let result = b.select(flushed, Imm(0), finite);
    let result = b.select(huge, largest, result);
    let result = b.select(x.zero, Imm(f.infinity()), result);
    let result = b.select(x.infinite, Imm(0), result);
    let result = b.alu(Or, sign, result);

    let status = b.select(flushed, Imm(UNDERFLOWED), Imm(0));
    let status = b.select(huge, Imm(OVERFLOWED_INEXACT), status);
    let status = b.select(x.zero, Imm(DIVIDED_BY_ZERO), status);
    let status = b.select(x.nan, b.signaling(x.value, f.bits), status);
    b.raise(status);
    b.select(x.nan, nan_result(b, x.value, f), result)
}

/// FRSQRTE.
fn root_estimate(b: &Builder, a: Value, f: Float754) -> Value {
    let x = unpack(b, a, f);
    let denormal = b.alu(Eq, x.exponent, Imm(0));
    // Shift a subnormal until its leading one has left the 52 bits.
    let zeros = b.alu(Sub, b.alu(Clz, x.fraction, Imm(0)), Imm(12));
    let shifted = b.alu(Shl, x.fraction, b.alu(Add, zeros, Imm(1)));
    let fraction = b.select(denormal, b.low(shifted, 52), x.fraction);
    let exponent = b.select(denormal, b.alu(Sub, Imm(0), zeros), x.exponent);

    let odd = b.low(exponent, 1);
    let even = b.alu(Or, Imm(256), b.alu(Shr, fraction, Imm(44)));
    let other = b.alu(Or, Imm(128), b.alu(Shr, fraction, Imm(45)));
    let scaled = b.select(odd, other, even);
    let estimate = b.low(root_reciprocal(b, scaled), 8);
    let base = Imm(3 * f.bias() - 1);
    let exponent = b.alu(Shr, b.alu(Sub, base, exponent), Imm(1));
    let result = b.alu(
        Or,
        b.alu(Shl, exponent, Imm(f.fraction.into())),
        b.alu(Shl, estimate, Imm(u64::from(f.fraction - 8))),
    );

    let sign = b.alu(Shl, x.negative, Imm(u64::from(f.bits - 1)));
    let infinity = b.alu(Or, sign, Imm(f.infinity()));
    let invalid = b.alu(And, x.negative, b.invert(b.alu(Or, x.zero, x.nan)));
    let default = Imm(f.infinity() | 1 << (f.fraction - 1));
    let result = b.select(x.infinite, Imm(0), result);
    let result = b.select(invalid, default, result);
    let result = b.select(x.zero, infinity, result);

    let status = b.select(invalid, Imm(INVALID), Imm(0));
    let status = b.select(x.zero, Imm(DIVIDED_BY_ZERO), status);
    let status = b.select(x.nan, b.signaling(x.value, f.bits), status);
    b.raise(status);
    b.select(x.nan, nan_result(b, x.value, f), result)
}

/// FRECPX: the sign and the complement of the exponent. Zeros and
/// subnormals give the largest normal exponent.
fn reciprocal_exponent(b: &Builder, a: Value, f: Float754) -> Value {
    let x = unpack(b, a, f);
    let kept = b.alu(And, x.value, Imm(1 << (f.bits - 1) | f.infinity()));
    let complement = b.alu(Xor, kept, Imm(f.infinity()));
    let least = b.alu(Eq, x.exponent, Imm(0));
    let result = b.alu(Sub, complement, b.alu(Shl, least, Imm(f.fraction.into())));
    b.raise(b.select(x.nan, b.signaling(x.value, f.bits), Imm(0)));
    b.select(x.nan, nan_result(b, x.value, f), result)
}

/// FMULX: FMUL, but zero times infinity is two.
fn extended_product(b: &Builder, a: Value, c: Value, f: Float754) -> Value {
    let (x, y) = (unpack(b, a, f), unpack(b, c, f));
    let either = b.alu(
        Or,
        b.alu(And, x.zero, y.infinite),
        b.alu(And, x.infinite, y.zero),
    );
    let one = Imm(f.bias() << f.fraction);
    let product = b.float(
        Float::Mul,
        f.bits,
        b.select(either, one, x.value),
        b.select(either, one, y.value),
    );
    let sign = b.alu(Xor, x.negative, y.negative);
    let two = b.alu(
        Or,
        b.alu(Shl, sign, Imm(u64::from(f.bits - 1))),
        Imm((f.bias() + 1) << f.fraction),
    );
    b.select(either, two, product)
}

/// URECPE and URSQRTE read a fraction below one in the top nine bits.
fn unsigned_estimate(b: &Builder, a: Value, root: bool) -> Value {
    let scaled = b.alu(Shr, a, Imm(23));
    let (estimate, smallest) = if root {
        (root_reciprocal(b, scaled), 128)
    } else {
        (reciprocal(b, scaled), 256)
    };
    let small = b.alu(Less, scaled, Imm(smallest));
    b.select(small, Imm(mask(32)), b.alu(Shl, estimate, Imm(23)))
}

/// FRECPS and FRSQRTS fuse their product with a constant, which the
/// dispatcher computes as it does FMLA.
fn step(b: &Builder, i: &Word, root: bool) -> Option<()> {
    let bits = if i.bit(22) { 64 } else { 32 };
    let count = count(i, bits)?;
    b.exit.set(Some(Exit::Fma(crate::Fma {
        dst: i.r(0),
        bits,
        count,
        operands: Operands::ArmStep {
            registers: [i.r(5), i.r(16)],
            root,
        },
    })));
    Some(())
}

/// FMULX by the element that the index names.
fn by_element(b: &Builder, i: &Word, dst: u8, x: u8) -> Option<()> {
    let bits = if i.bit(22) { 64 } else { 32 };
    let index = if bits == 64 {
        if i.bit(21) {
            return None;
        }
        i.field(11, 1)
    } else {
        i.field(11, 1) << 1 | i.field(21, 1)
    };
    let register = crate::VECTOR + 2 * i.field(16, 5) as u8;
    let n = count(i, bits)?;
    let f = Float754::new(bits);
    write(b, dst, bits, n, |k| {
        let c = get(b, register, index as u8, bits);
        extended_product(b, get(b, x, k, bits), c, f)
    });
    Some(())
}

pub(super) fn decode(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let bits = if i.bit(22) { 64 } else { 32 };
    let f = Float754::new(bits);
    let lanes = |each: &dyn Fn(u8) -> Value| {
        write(b, dst, bits, count(i, bits)?, each);
        Some(())
    };
    let lane = |k| get(b, x, k, bits);
    // Three registers: FMULX, FRECPS and FRSQRTS.
    match i.0 & 0x8fa0_fc00 {
        0x0e20_dc00 if !i.bit(29) => {
            return lanes(&|k| extended_product(b, lane(k), get(b, y, k, bits), f));
        }
        0x0e20_fc00 if !i.bit(29) => return step(b, i, false),
        0x0ea0_fc00 if !i.bit(29) => return step(b, i, true),
        _ => {}
    }
    if i.0 & 0xaf80_f400 == 0x2f80_9000 {
        return by_element(b, i, dst, x);
    }
    // Two registers.
    match i.0 & 0x8fbf_fc00 {
        0x0ea1_d800 => lanes(&|k| {
            if i.bit(29) {
                root_estimate(b, lane(k), f)
            } else {
                reciprocal_estimate(b, lane(k), f)
            }
        }),
        0x0ea1_c800 if bits == 32 && !i.bit(28) => {
            lanes(&|k| unsigned_estimate(b, lane(k), i.bit(29)))
        }
        0x0ea1_f800 if i.bit(28) && !i.bit(29) => lanes(&|k| reciprocal_exponent(b, lane(k), f)),
        _ => None,
    }
}
