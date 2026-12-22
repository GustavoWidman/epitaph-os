//! Instructions with lanes of the destination twice as wide as those of
//! the sources. The second-half forms read the high half.

use super::halving::{difference, extended};
use super::lanes::{get, write};
use super::*;

/// The element of Vm that an instruction with an index names, and its
/// width. Halfwords give the high bit of Rm to the index.
pub(super) fn element(b: &Builder, i: &Word) -> Option<(Value, u8)> {
    let (width, register, index) = match i.field(22, 2) {
        1 => (16, i.field(16, 4), i.field(11, 1) << 2 | i.field(20, 2)),
        2 => (32, i.field(16, 5), i.field(11, 1) << 1 | i.field(21, 1)),
        _ => return None,
    };
    let base = crate::VECTOR + 2 * register as u8;
    Some((get(b, base, index as u8, width), width))
}

#[derive(Clone, Copy)]
enum Long {
    Difference { accumulate: bool },
    Product(Option<Alu>),
}

pub(super) fn decode(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let by_element = match () {
        _ if i.0 & 0x9f20_0c00 == 0x0e20_0000 => false,
        _ if i.0 & 0x9f00_0400 == 0x0f00_0000 => true,
        _ => return None,
    };
    let how = match (by_element, i.field(12, 4)) {
        (false, 5) => Long::Difference { accumulate: true },
        (false, 7) => Long::Difference { accumulate: false },
        (false, 8) | (true, 2) => Long::Product(Some(Add)),
        (false, 10) | (true, 6) => Long::Product(Some(Sub)),
        (false, 12) | (true, 10) => Long::Product(None),
        _ => return None,
    };
    let (indexed, width) = if by_element {
        let (value, width) = element(b, i)?;
        (Some(value), width)
    } else {
        (None, 8 << i.field(22, 2))
    };
    if width == 64 {
        return None;
    }
    let unsigned = i.bit(29);
    let high = u8::from(i.bit(30));
    write(b, dst, 2 * width, 64 / width, |k| {
        let lane = |r| get(b, r + high, k, width);
        let a = extended(b, lane(x), width, unsigned);
        let c = indexed.unwrap_or_else(|| lane(y));
        let c = extended(b, c, width, unsigned);
        let old = || get(b, dst, k, 2 * width);
        match how {
            Long::Difference { accumulate } => {
                let v = difference(b, a, c);
                if accumulate {
                    b.alu(Add, old(), v)
                } else {
                    v
                }
            }
            Long::Product(accumulate) => {
                let v = b.alu(Mul, a, c);
                match accumulate {
                    Some(how) => b.alu(how, old(), v),
                    None => v,
                }
            }
        }
    });
    Some(())
}
