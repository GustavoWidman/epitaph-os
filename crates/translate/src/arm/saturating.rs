//! Instructions that clamp to the range of their destination and set
//! FPSR.QC when they do.

use super::lanes::{get, narrow};
use super::*;

/// Accumulate FPSR.QC.
pub(super) fn saturated(b: &Builder, overflow: Value) {
    b.raise(b.alu(Shl, overflow, Imm(27)));
}

/// Clamp a value, extended to 64 bits as its signedness says, to a
/// signed or unsigned lane.
pub(super) fn clamp(
    b: &Builder,
    v: Value,
    signed_value: bool,
    signed_lane: bool,
    width: u8,
) -> Value {
    let negative = b.bit(v, 63);
    let (overflow, limit) = match (signed_value, signed_lane) {
        (true, true) => (
            b.invert(b.alu(Eq, v, b.signed(v, width))),
            b.alu(Add, Imm(mask(width - 1)), negative),
        ),
        (true, false) => {
            let above = b.alu(Less, Imm(mask(width)), v);
            (
                b.alu(Or, negative, above),
                b.select(negative, Imm(0), Imm(mask(width))),
            )
        }
        (false, _) => {
            let max = mask(width - u8::from(signed_lane));
            (b.alu(Less, Imm(max), v), Imm(max))
        }
    };
    saturated(b, overflow);
    b.low(b.select(overflow, limit, v), width)
}

/// SQXTN, UQXTN and SQXTUN.
pub(super) fn narrowing(b: &Builder, i: &Word, dst: u8, x: u8) -> Option<()> {
    let (signed, signed_lane) = match i.0 & 0xaf3f_fc00 {
        0x0e21_4800 => (true, true),
        0x2e21_4800 => (false, false),
        0x2e21_2800 => (true, false),
        _ => return None,
    };
    let width = 8 << i.field(22, 2);
    if width == 64 {
        return None;
    }
    let mut packed = Imm(0);
    for k in 0..if i.bit(28) { 1 } else { 64 / width } {
        let wide = get(b, x, k, width * 2);
        let wide = if signed {
            b.signed(wide, width * 2)
        } else {
            wide
        };
        let v = clamp(b, wide, signed, signed_lane, width);
        packed = b.alu(Or, packed, b.alu(Shl, v, Imm(u64::from(k * width))));
    }
    narrow(b, i, dst, packed);
    Some(())
}
