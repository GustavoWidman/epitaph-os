//! Hoist the signed stride out of the loop. A zero count takes the
//! edge without touching memory. Both pointers and the count commit
//! only after the last possible fault.

use super::{Arm, Machine, Place};
use crate::{ir::Repeat, Features, D};

const AX: u32 = 6;
const CX: u32 = 7;
const SI: u32 = 12;
const DI: u32 = 13;

impl Arm {
    /// Form the signed increment as size - 2 * size * DF.
    fn string_step(&mut self, bits: u8) {
        let bytes = u32::from(bits / 8);
        self.raw_memory(true, 2, Place::State(D));
        self.mov_zero(3, bytes); // MOV X3,#bytes
        self.sub_shifted(3, 3, 2, bytes.ilog2() + 1); // SUB X3,X3,X2,LSL #shift
    }

    fn advance_index(&mut self, reg: u32) {
        self.add_shifted(reg, reg, 3, 0); // ADD Xr,Xr,X3
    }

    pub(super) fn repeat(&mut self, op: Repeat, features: Features) {
        let empty = op.counted.then(|| self.branch_zero(CX, true));
        self.string_step(op.bits);
        let top = self.code.len();
        let source = if op.copy {
            self.access(features, op.bits, true, SI, 1, 0);
            1
        } else {
            AX
        };
        self.access(features, op.bits, false, DI, source, 0);
        if op.copy {
            self.advance_index(SI);
        }
        self.advance_index(DI);
        if let Some(empty) = empty {
            self.sub_immediate(CX, CX, 1); // SUB X7,X7,#1
            let back = self.branch_zero(CX, false);
            self.patch(back, top);
            self.bind(empty);
        }
    }
}
