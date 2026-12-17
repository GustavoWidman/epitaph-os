//! Round to integral in the IEEE encoding. Retain signed zero and NaN
//! payloads even outside the range of the host integer conversions.
use super::*;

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
