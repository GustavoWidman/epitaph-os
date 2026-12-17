//! DIV and IDIV consume a double-width dividend. Keep the uncommon
//! checked 128-bit operation outside the generated block so both hosts
//! trap with the original values of the dividend registers.

use super::{mask, RAX, RDX};
use crate::State;

/// A pending x86 division. Generated code has fetched the divisor,
/// including any memory faults, but has left PC on the instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "persist", derive(bincode::Encode, bincode::Decode))]
pub struct Division {
    pub(crate) bits: u8,
    pub(crate) signed: bool,
    pub(crate) next: u64,
}

impl Division {
    /// Write the quotient and remainder, or leave the state unchanged
    /// and return None on division by zero or quotient overflow.
    pub fn complete(self, state: &mut State) -> Option<()> {
        let bits = self.bits;
        let low = mask(bits);
        let ax = state.r[RAX as usize];
        let numerator = if bits == 8 {
            u128::from(ax as u16)
        } else {
            (u128::from(state.r[RDX as usize] & low) << bits) | u128::from(ax & low)
        };
        let divisor = u128::from(state.divisor & low);
        let (q, r) = if self.signed {
            let extend = |x: u128, width: u8| ((x << (128 - width)) as i128) >> (128 - width);
            let n = extend(numerator, 2 * bits);
            let d = extend(divisor, bits);
            let q = n.checked_div(d)?;
            if extend(q as u128, bits) != q {
                return None;
            }
            (q as u64, (n % d) as u64)
        } else {
            let q = numerator.checked_div(divisor)?;
            if q > u128::from(low) {
                return None;
            }
            (q as u64, (numerator % divisor) as u64)
        };
        let [ax, _, dx, ..] = &mut state.r;
        if bits == 8 {
            *ax = (*ax & !0xffff) | (q & low) | ((r & low) << bits);
        } else {
            let keep = if bits == 16 { !low } else { 0 };
            *ax = (*ax & keep) | (q & low);
            *dx = (*dx & keep) | (r & low);
        }
        state.pc = self.next;
        Some(())
    }
}
