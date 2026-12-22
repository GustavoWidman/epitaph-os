//! Conversions to and from half precision, and FCVTXN, as FPConvert of the
//! architecture defines them. Half precision is never flushed to zero in
//! Armv8.0, and FPCR.AHP gives its highest exponent to numbers.

use super::lanes::{get, narrow, write};
use super::*;
use crate::FPCR;

#[derive(Clone, Copy)]
struct Format {
    bits: u8,
    fraction: u8,
}

const HALF: Format = Format {
    bits: 16,
    fraction: 10,
};
const SINGLE: Format = Format {
    bits: 32,
    fraction: 23,
};
const DOUBLE: Format = Format {
    bits: 64,
    fraction: 52,
};

const INVALID: u64 = 1;
const OVERFLOWED: u64 = 4;
const UNDERFLOWED: u64 = 8;
const INEXACT: u64 = 16;

impl Format {
    fn exponent_mask(self) -> u64 {
        mask(self.bits - 1 - self.fraction)
    }
    fn bias(self) -> u64 {
        self.exponent_mask() >> 1
    }
    fn infinity(self) -> u64 {
        self.exponent_mask() << self.fraction
    }
}

/// What a finite nonzero number becomes, and the exceptions it raises.
struct Outcome {
    magnitude: Value,
    status: Value,
}

/// A significand with its leading bit at `from.fraction`, and the exponent
/// biased for `to`, which is negative or zero below its normal range.
fn parts(b: &Builder, from: Format, to: Format, exponent: Value, fraction: Value) -> [Value; 2] {
    let subnormal = b.alu(Eq, exponent, Imm(0));
    let shift = b.alu(
        Sub,
        b.alu(Clz, fraction, Imm(0)),
        Imm(u64::from(63 - from.fraction)),
    );
    let significand = b.select(
        subnormal,
        b.alu(Shl, fraction, shift),
        b.alu(Or, fraction, Imm(1 << from.fraction)),
    );
    let exponent = b.select(subnormal, b.alu(Sub, Imm(1), shift), exponent);
    let rebias = Imm(to.bias().wrapping_sub(from.bias()));
    [significand, b.alu(Add, exponent, rebias)]
}

/// Put a significand and exponent together. A carry out of the
/// significand moves into the exponent.
fn pack(b: &Builder, to: Format, exponent: Value, significand: Value) -> Value {
    let below = b.alu(Sub, exponent, Imm(1));
    b.alu(Add, b.alu(Shl, below, Imm(to.fraction.into())), significand)
}

/// Round a finite number to a narrower format, in the direction of FPCR
/// or to an odd significand.
fn round(
    b: &Builder,
    from: Format,
    to: Format,
    [significand, exponent]: [Value; 2],
    sign: Value,
    odd: bool,
) -> Outcome {
    let tiny = b.alu(Or, b.bit(exponent, 63), b.alu(Eq, exponent, Imm(0)));
    let extra = b.select(tiny, b.alu(Sub, Imm(1), exponent), Imm(0));
    let drop = b.alu(Add, Imm(u64::from(from.fraction - to.fraction)), extra);
    // A significand has at most 53 bits, so 63 drops all of them.
    let drop = b.select(b.alu(Less, Imm(63), drop), Imm(63), drop);
    let kept = b.alu(Shr, significand, drop);
    let unit = b.alu(Shl, Imm(1), drop);
    let rest = b.alu(And, significand, b.alu(Sub, unit, Imm(1)));
    let inexact = b.invert(b.alu(Eq, rest, Imm(0)));
    let exponent = b.select(tiny, Imm(1), exponent);
    let (up, down) = (b.bit(Reg(FPCR), 22), b.bit(Reg(FPCR), 23));
    let positive = b.alu(And, up, b.invert(down));
    let negative = b.alu(And, down, b.invert(up));
    let away = b.select(sign, negative, positive);
    let magnitude = if odd {
        pack(b, to, exponent, b.alu(Or, kept, inexact))
    } else {
        let half = b.alu(Shr, unit, Imm(1));
        let tie = b.alu(And, b.alu(Eq, rest, half), b.low(kept, 1));
        let closer = b.alu(Or, b.alu(Less, half, rest), tie);
        let nearest = b.invert(b.alu(Or, up, down));
        let carry = b.select(nearest, closer, b.alu(And, inexact, away));
        pack(b, to, exponent, b.alu(Add, kept, carry))
    };
    let status = b.alu(
        Or,
        b.select(b.alu(And, tiny, inexact), Imm(UNDERFLOWED), Imm(0)),
        b.select(inexact, Imm(INEXACT), Imm(0)),
    );
    // Single results below the normal range are flushed under FZ.
    let flush = if to.bits == 16 {
        Imm(0)
    } else {
        b.alu(And, tiny, b.bit(Reg(FPCR), 24))
    };
    let magnitude = b.select(flush, Imm(0), magnitude);
    let status = b.select(flush, Imm(UNDERFLOWED), status);
    // Overflow gives infinity or the largest number. The alternative half
    // precision has no infinity and calls its overflow invalid.
    let alternative = if to.bits == 16 {
        b.bit(Reg(FPCR), 26)
    } else {
        Imm(0)
    };
    let limit = b.select(alternative, Imm(mask(15) + 1), Imm(to.infinity()));
    let over = b.invert(b.alu(Less, magnitude, limit));
    let to_infinity = if odd {
        Imm(0)
    } else {
        b.alu(Or, b.invert(b.alu(Or, up, down)), away)
    };
    let largest = b.alu(Sub, Imm(to.infinity()), b.invert(to_infinity));
    let largest = b.select(alternative, Imm(mask(15)), largest);
    let overflowed = b.select(alternative, Imm(INVALID), Imm(OVERFLOWED | INEXACT));
    Outcome {
        magnitude: b.select(over, largest, magnitude),
        status: b.select(over, overflowed, status),
    }
}

fn convert(b: &Builder, a: Value, from: Format, to: Format, odd: bool) -> Value {
    let alternative = b.bit(Reg(FPCR), 26);
    // Half precision keeps its subnormals.
    let a = if from.bits == 16 {
        a
    } else {
        b.arm_input(a, from.bits, Imm(1))
    };
    let sign = b.bit(a, from.bits - 1);
    let exponent = b.alu(
        And,
        b.alu(Shr, a, Imm(from.fraction.into())),
        Imm(from.exponent_mask()),
    );
    let fraction = b.low(a, from.fraction);
    let mut top = b.alu(Eq, exponent, Imm(from.exponent_mask()));
    if from.bits == 16 {
        top = b.alu(And, top, b.invert(alternative));
    }
    let empty = b.alu(Eq, fraction, Imm(0));
    let nan = b.alu(And, top, b.invert(empty));
    let infinite = b.alu(And, top, empty);
    let zero = b.alu(And, b.alu(Eq, exponent, Imm(0)), empty);
    let signed_zero = b.alu(Shl, sign, Imm(u64::from(to.bits - 1)));
    let number = parts(b, from, to, exponent, fraction);
    let finite = if to.fraction > from.fraction {
        let widen = Imm(u64::from(to.fraction - from.fraction));
        Outcome {
            magnitude: pack(b, to, number[1], b.alu(Shl, number[0], widen)),
            status: Imm(0),
        }
    } else {
        round(b, from, to, number, sign, odd)
    };
    // The alternative format has neither infinities nor NaNs.
    let lacks = if to.bits == 16 { alternative } else { Imm(0) };
    let payload = if to.fraction > from.fraction {
        b.alu(Shl, fraction, Imm(u64::from(to.fraction - from.fraction)))
    } else {
        b.alu(Shr, fraction, Imm(u64::from(from.fraction - to.fraction)))
    };
    let quiet = to.infinity() | 1 << (to.fraction - 1);
    let kept = b.alu(Or, b.alu(Or, signed_zero, Imm(quiet)), payload);
    let kept = b.select(b.bit(Reg(FPCR), 25), Imm(quiet), kept);
    let signaling = b.invert(b.bit(fraction, from.fraction - 1));
    let not_number = b.select(lacks, signed_zero, kept);
    let largest = b.select(lacks, Imm(mask(15)), Imm(to.infinity()));
    let infinity = b.alu(Or, signed_zero, largest);
    let number = b.alu(Or, signed_zero, finite.magnitude);
    let result = b.select(zero, signed_zero, number);
    let result = b.select(infinite, infinity, result);
    let status = b.select(zero, Imm(0), finite.status);
    let status = b.select(infinite, lacks, status);
    let status = b.select(nan, b.alu(Or, signaling, lacks), status);
    b.raise(status);
    b.select(nan, not_number, result)
}

/// Write four or two narrowed lanes of Vn to one half of Vd.
fn narrowed(b: &Builder, i: &Word, dst: u8, x: u8, from: Format, to: Format, odd: bool) {
    let mut packed = Imm(0);
    for k in 0..if i.bit(28) { 1 } else { 64 / to.bits } {
        let value = convert(b, get(b, x, k, from.bits), from, to, odd);
        packed = b.alu(Or, packed, b.alu(Shl, value, Imm(u64::from(k * to.bits))));
    }
    narrow(b, i, dst, packed);
}

pub(super) fn decode(b: &Builder, i: &Word, dst: u8, x: u8) -> Option<()> {
    let w = i.0;
    let scalar = |from: Format, to| {
        let value = convert(b, b.low(Reg(x), from.bits), from, to, false);
        b.write(dst, value);
        b.write(dst + 1, Imm(0));
    };
    match w & 0xffff_fc00 {
        0x1ee2_4000 => scalar(HALF, SINGLE),
        0x1ee2_c000 => scalar(HALF, DOUBLE),
        0x1e23_c000 => scalar(SINGLE, HALF),
        0x1e63_c000 => scalar(DOUBLE, HALF),
        // FCVTXN of a scalar.
        0x7e61_6800 => narrowed(b, i, dst, x, DOUBLE, SINGLE, true),
        _ => match w & 0xbfff_fc00 {
            // FCVTL reads the half of Vn that Q names.
            0x0e21_7800 => {
                let first = 4 * u8::from(i.bit(30));
                write(b, dst, 32, 4, |k| {
                    convert(b, get(b, x, first + k, 16), HALF, SINGLE, false)
                });
            }
            0x0e21_6800 => narrowed(b, i, dst, x, SINGLE, HALF, false),
            0x2e61_6800 => narrowed(b, i, dst, x, DOUBLE, SINGLE, true),
            _ => return None,
        },
    }
    Some(())
}
