//! Round to integral in the IEEE encoding. Retain signed zero and NaN
//! payloads even outside the range of the host integer conversions.
use super::*;

/// At the normal boundary, doubling the exact result lets the destination
/// precision retain its last bit without clamping the exponent. The first
/// non-tiny doubled encoding (or significand with the implicit bit) is 2^p.
pub(crate) fn doubled_normal(precision: u32) -> u128 {
    1u128 << precision
}

/// Test the exponent after precision rounding, before gradual underflow.
/// Only a carry out of the binade immediately below normal can cross.
pub(crate) fn tiny_after_rounding(
    magnitude: u128,
    precision: u32,
    distance: u32,
    nearest: bool,
    away: bool,
) -> bool {
    if distance != 1 {
        return distance > 1;
    }
    let drop = (magnitude.ilog2() + 1).saturating_sub(precision);
    if drop == 0 {
        return true;
    }
    let low = magnitude & ((1 << drop) - 1);
    // The last significand in a binade is odd, so a tie rounds up.
    let up = if nearest {
        low >= 1 << (drop - 1)
    } else {
        away && low != 0
    };
    (magnitude >> drop) + u128::from(up) < doubled_normal(precision)
}

/// Modes follow MXCSR order (nearest even, down, up, toward zero),
/// with 4 for Arm's nearest with ties away from zero.
/// Return the bits and the invalid and inexact exceptions separately.
pub(crate) fn integral(b: &Builder, value: Value, bits: u8, mode: Value) -> (Value, Value, Value) {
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
    let half = b.alu(Shr, unit, Imm(1));
    let odd = b.invert(b.alu(Eq, b.alu(And, magnitude, unit), Imm(0)));
    let ties_away = b.alu(Eq, mode, Imm(4));
    let tie = b.alu(And, b.alu(Or, odd, ties_away), b.alu(Eq, lost, half));
    let nearest = b.alu(Or, ties_away, b.alu(Eq, mode, Imm(0)));
    let away = b.alu(Eq, mode, b.select(negative, Imm(1), Imm(2)));
    let increase = |x| b.alu(And, away, b.invert(b.alu(Eq, x, Imm(0))));
    let up = b.select(
        nearest,
        b.alu(Or, b.alu(Less, half, lost), tie),
        increase(lost),
    );
    let tiny_up = b.select(
        nearest,
        b.alu(
            Less,
            b.alu(Sub, Imm((bias - 1) << fraction), ties_away),
            magnitude,
        ),
        increase(magnitude),
    );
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
    let rounded = b.alu(
        Or,
        sign,
        b.alu(Or, result, b.select(nan, Imm(quiet), Imm(0))),
    );
    let inexact = b.invert(b.alu(Or, nan, b.alu(Eq, value, rounded)));
    (rounded, signaling, inexact)
}
