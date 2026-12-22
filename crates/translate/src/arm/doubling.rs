//! Products that are doubled and clamped: SQDMULH and its rounding form,
//! SQDMULL, SQDMLAL and SQDMLSL.

use super::lanes::{count, get, write};
use super::long::element;
use super::saturating::{add, clamp, saturated};
use super::*;

#[derive(Clone, Copy)]
enum Form {
    /// The high half of the doubled product, at the width of the sources.
    High { round: bool },
    /// The whole product, twice as wide, alone or accumulated.
    Long(Option<Alu>),
}

/// The high half of twice the product. Halving both sides keeps the
/// product of two words within a temporary.
fn high(b: &Builder, product: Value, width: u8, round: bool) -> Value {
    let product = if round {
        b.alu(Add, product, Imm(1 << (width - 2)))
    } else {
        product
    };
    let v = b.alu(Sar, product, Imm(u64::from(width - 1)));
    clamp(b, v, true, true, width)
}

/// Twice the product, clamped to twice the width. Only the product of two
/// minima overflows.
fn long(b: &Builder, product: Value, width: u8) -> Value {
    let overflow = b.alu(Eq, product, Imm(1 << (2 * width - 2)));
    saturated(b, overflow);
    let doubled = b.low(b.alu(Add, product, product), 2 * width);
    b.select(overflow, Imm(mask(2 * width - 1)), doubled)
}

pub(super) fn decode(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let by_element = match () {
        _ if i.0 & 0x8f20_0400 == 0x0e20_0400 || i.0 & 0x8f20_0c00 == 0x0e20_0000 => false,
        _ if i.0 & 0x8f00_0400 == 0x0f00_0000 => true,
        _ => return None,
    };
    let form = if !by_element && i.bit(10) {
        if i.field(11, 5) != 0x16 {
            return None;
        }
        Form::High { round: i.bit(29) }
    } else {
        if i.bit(29) {
            return None;
        }
        match (by_element, i.field(12, 4)) {
            (true, 12) => Form::High { round: false },
            (true, 13) => Form::High { round: true },
            (false, 9) | (true, 3) => Form::Long(Some(Add)),
            (false, 11) | (true, 7) => Form::Long(Some(Sub)),
            (false, 13) | (true, 11) => Form::Long(None),
            _ => return None,
        }
    };
    let width: u8 = 8 << i.field(22, 2);
    if width != 16 && width != 32 {
        return None;
    }
    let indexed = if by_element {
        Some(element(b, i)?.0)
    } else {
        None
    };
    let scalar = i.bit(28);
    // Long forms of a vector read the half of each source that Q names.
    let first = match form {
        Form::Long(_) if !scalar && i.bit(30) => 64 / width,
        _ => 0,
    };
    let product = |k| {
        let a = b.signed(get(b, x, first + k, width), width);
        let c = indexed.unwrap_or_else(|| get(b, y, first + k, width));
        b.alu(Mul, a, b.signed(c, width))
    };
    match form {
        Form::High { round } => write(b, dst, width, count(i, width)?, |k| {
            high(b, product(k), width, round)
        }),
        Form::Long(accumulate) => {
            let n = if scalar { 1 } else { 64 / width };
            write(b, dst, 2 * width, n, |k| {
                let v = long(b, product(k), width);
                match accumulate {
                    Some(how) => {
                        let old = get(b, dst, k, 2 * width);
                        add(b, old, v, 2 * width, false, how == Sub)
                    }
                    None => v,
                }
            });
        }
    }
    Some(())
}
