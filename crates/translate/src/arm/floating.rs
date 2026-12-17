//! Scalar floating-point arithmetic and per-lane conversions.
use super::*;
use crate::simd::Float;

pub(super) fn convert_integer(b: &Builder, i: &Word, d: u8, bits: u8, a: Value) {
    let mode = if i.bit(18) {
        4 // FCVTAS and FCVTAU round ties away from zero.
    } else {
        [0, 2, 1, 3][i.field(19, 2) as usize]
    };
    let value = if mode == 3 {
        a
    } else {
        let (v, invalid, inexact) = crate::simd::round::integral(b, a, bits, Imm(mode));
        let raised = b.alu(Or, invalid, b.alu(Shl, inexact, Imm(4)));
        b.write(crate::FPSR, b.alu(Or, Reg(crate::FPSR), raised));
        v
    };
    put(b, d, b.truncate_float(bits, value, i.bits(), i.bit(16)))
}

pub(super) fn scalar_math(b: &Builder, i: &Word, dst: u8, x: u8, y: u8, bits: u8) -> bool {
    let w = i.0;
    let scalar = |v| {
        b.write(dst, b.low(v, bits));
        b.write(dst + 1, Imm(0))
    };
    let a = b.low(Reg(x), bits);
    let c = b.low(Reg(y), bits);
    match w {
        _ if w & 0xffa0cc00 == 0x1e204800 => scalar(extreme(b, i, a, c, bits)),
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
        _ if w & 0xffa0fc00 == 0x1e208800 => {
            // FNMUL
            let product = b.float(Float::Mul, bits, a, c);
            scalar(b.alu(Xor, product, Imm(1 << (bits - 1))));
        }
        _ if w & 0xffa0fc00 == 0x7ea0d400 => {
            scalar(b.low(b.float(Float::Sub, bits, a, c), bits - 1));
        }
        _ if w & 0xffbe7c00 == 0x1e244000
            || matches!(w & 0xffbffc00, 0x1e264000 | 0x1e274000 | 0x1e27c000) =>
        {
            let mode = if !i.bit(17) {
                Imm([0, 2, 1, 3][i.field(15, 2) as usize])
            } else if i.bit(16) {
                // FRINTI and FRINTX take the rounding direction from FPCR.
                let control = Reg(crate::FPCR);
                b.alu(
                    Or,
                    b.alu(Shl, b.bit(control, 22), Imm(1)),
                    b.bit(control, 23),
                )
            } else {
                Imm(4) // FRINTA, nearest with ties away from zero
            };
            let (result, invalid, inexact) = crate::simd::round::integral(b, a, bits, mode);
            let raised = if w & 0xffbffc00 == 0x1e274000 {
                // Only FRINTX raises inexact for a discarded fraction.
                b.alu(Or, invalid, b.alu(Shl, inexact, Imm(4)))
            } else {
                invalid
            };
            b.write(crate::FPSR, b.alu(Or, Reg(crate::FPSR), raised));
            scalar(result)
        }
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

        _ => return false,
    }
    true
}

/// Ordered equality treats the two zeros alike. FMIN prefers negative
/// zero and FMAX positive zero. The numeric forms ignore a single quiet
/// NaN, while a signaling NaN always raises invalid and is quieted.
fn extreme(b: &Builder, i: &Word, a: Value, c: Value, bits: u8) -> Value {
    let min = i.bit(12);
    let [less, equal, unordered] = b.float_order(bits, a, c);
    let ordered = b.select(less, if min { a } else { c }, if min { c } else { a });
    let result = b.select(equal, b.alu(if min { Or } else { And }, a, c), ordered);
    let quiet = if bits == 64 { 51 } else { 22 };
    let nan = b.nan(a, bits);
    let signaling = |v| b.alu(And, b.nan(v, bits), b.invert(b.bit(v, quiet)));
    let invalid = b.alu(Or, signaling(a), signaling(c));
    b.write(crate::FPSR, b.alu(Or, Reg(crate::FPSR), invalid));
    let first = b.select(nan, a, c);
    let value = b.select(invalid, b.select(signaling(a), a, c), first);
    let canonical = if bits == 64 {
        0x7ff8000000000000
    } else {
        0x7fc00000
    };
    let mut value = b.select(
        b.bit(Reg(crate::FPCR), 25),
        Imm(canonical),
        b.alu(Or, value, Imm(1 << quiet)),
    );
    if i.bit(13) {
        let one = b.alu(Xor, nan, b.nan(c, bits));
        value = b.select(
            b.alu(And, one, b.invert(invalid)),
            b.select(nan, c, a),
            value,
        );
    }
    b.select(unordered, value, result)
}

/// FCMEQ, FCMGE and FCMGT produce an all-ones mask for each true lane.
pub(super) fn compare_lanes(b: &Builder, i: &Word, dst: u8, x: u8, y: u8, bits: u8) -> Option<()> {
    if bits == 64 && !i.bit(30) {
        return None;
    }
    let scalar = i.bit(28);
    let mut invalid = Imm(0);
    for half in 0..2 {
        let mut result = Imm(0);
        if half == 0 || !scalar && i.bit(30) {
            for bit in (0..if scalar { bits } else { 64 }).step_by(bits as usize) {
                let lane = |r| b.low(b.alu(Shr, Reg(r + half), Imm(bit.into())), bits);
                let (a, c) = (lane(x), lane(y));
                let [greater, equal, unordered] = b.float_order(bits, c, a);
                let yes = if !i.bit(29) {
                    let quiet = if bits == 64 { 51 } else { 22 };
                    for v in [a, c] {
                        invalid = b.alu(
                            Or,
                            invalid,
                            b.alu(And, b.nan(v, bits), b.invert(b.bit(v, quiet))),
                        );
                    }
                    equal
                } else {
                    invalid = b.alu(Or, invalid, unordered);
                    if i.bit(23) {
                        greater
                    } else {
                        b.alu(Or, greater, equal)
                    }
                };
                let value = b.low(b.alu(Sub, Imm(0), yes), bits);
                result = b.alu(Or, result, b.alu(Shl, value, Imm(bit.into())));
            }
        }
        b.write(dst + half, result);
    }
    b.write(crate::FPSR, b.alu(Or, Reg(crate::FPSR), invalid));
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
