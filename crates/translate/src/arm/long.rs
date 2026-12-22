//! Instructions with lanes of the destination twice as wide as those of
//! the sources. The second-half forms read the high half.

use super::halving::{difference, extended};
use super::lanes::{get, write};
use super::*;

/// SABDL, UABDL, SABAL and UABAL.
pub(super) fn decode(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    if i.0 & 0x9f20_0c00 != 0x0e20_0000 {
        return None;
    }
    let accumulate = match i.field(12, 4) {
        5 => true,
        7 => false,
        _ => return None,
    };
    let width = 8 << i.field(22, 2);
    if width == 64 {
        return None;
    }
    let unsigned = i.bit(29);
    let high = u8::from(i.bit(30));
    write(b, dst, 2 * width, 64 / width, |k| {
        let lane = |r| extended(b, get(b, r + high, k, width), width, unsigned);
        let v = difference(b, lane(x), lane(y));
        if accumulate {
            b.alu(Add, get(b, dst, k, 2 * width), v)
        } else {
            v
        }
    });
    Some(())
}
