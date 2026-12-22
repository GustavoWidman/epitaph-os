//! Conversions between floating point and integers in SIMD registers:
//! FCVT with its own rounding direction, and SCVTF and UCVTF with
//! fraction bits.

use super::lanes::{count, get, write};
use super::*;
use crate::{ir::Op, simd::Float};

/// The integer with `fraction` bits below the point, as a float. The
/// conversion rounds as FPCR says and the scaling after it is exact.
fn fixed_to_float(b: &Builder, v: Value, bits: u8, fraction: u8, unsigned: bool) -> Value {
    let magnitude = if unsigned {
        v
    } else {
        let signed = b.signed(v, bits);
        b.select(b.bit(signed, 63), b.alu(Sub, Imm(0), signed), signed)
    };
    // A conversion is exact when the span from the highest to the lowest
    // set bit fits in the significand.
    let zeros = b.alu(
        Add,
        b.alu(Clz, magnitude, Imm(0)),
        b.alu(Ctz, magnitude, Imm(0)),
    );
    let (bias, precision) = if bits == 64 { (1023, 53) } else { (127, 24) };
    let lost = b.alu(Less, zeros, Imm(64 - precision));
    b.raise(b.alu(Shl, lost, Imm(4)));
    let value = b.int_float(bits, v, bits, unsigned);
    let factor = (bias - u64::from(fraction)) << (precision - 1);
    b.step(Op::Float(Float::Mul, bits), value, Imm(factor))
}

pub(super) fn decode(b: &Builder, i: &Word, dst: u8, x: u8) -> Option<()> {
    // SCVTF and UCVTF by an immediate count of fraction bits.
    if i.0 & 0x8f80_fc00 == 0x0f00_e400 {
        let immediate = i.field(16, 7) as u8;
        // Halfword lanes belong to a later extension.
        if immediate < 32 {
            return None;
        }
        let bits: u8 = if immediate < 64 { 32 } else { 64 };
        let fraction = 2 * bits - immediate;
        write(b, dst, bits, count(i, bits)?, |k| {
            fixed_to_float(b, get(b, x, k, bits), bits, fraction, i.bit(29))
        });
        return Some(());
    }
    // FCVTNS, FCVTMS, FCVTPS, FCVTAS and the unsigned forms.
    let mode = match i.0 & 0x8fbf_fc00 {
        0x0e21_a800 => 0,
        0x0e21_b800 => 1,
        0x0ea1_a800 => 2,
        0x0e21_c800 => 4,
        _ => return None,
    };
    let bits: u8 = if i.bit(22) { 64 } else { 32 };
    write(b, dst, bits, count(i, bits)?, |k| {
        b.arm_integer(bits, get(b, x, k, bits), bits, i.bit(29), mode)
    });
    Some(())
}
