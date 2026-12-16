//! Put the top bit of a byte or word at bit 31. SUBS then supplies
//! the right sign, zero, carry and overflow even for partial registers.

use super::{Arm, Place};
use crate::ir::{Alu, Arithmetic};
use crate::{A, P};

impl Arm {
    fn left_justify(&mut self, dst: u32, src: u32, bits: u32) {
        // LSL Wd,Wn,#(32-bits)
        self.word(0x53000000 | bits << 16 | (bits - 1) << 10 | src << 5 | dst);
    }

    fn compare_shifted(&mut self, lhs: u32, rhs: u32, shift: u32) {
        // SUBS W3,Wn,Wm,LSL #shift
        self.word(0x6b000003 | rhs << 16 | shift << 10 | lhs << 5);
    }

    pub(super) fn narrow_compare(&mut self, op: Arithmetic, [lhs, rhs]: [Place; 2]) {
        debug_assert!(op.dst.is_none() && matches!(op.op, Alu::Sub | Alu::And));
        let bits = u32::from(op.bits);
        let shift = 32 - bits;
        let a = self.operand(lhs, false);
        let b = if rhs == Place::Immediate(0) {
            31
        } else if lhs == rhs {
            a
        } else {
            self.operand(rhs, true)
        };
        let aux = op.live & (1 << A) != 0;
        if aux {
            self.word(0x4a00001c | b << 16 | a << 5); // EOR W28,Wa,Wb
        }
        if op.op == Alu::Sub {
            self.left_justify(3, a, bits);
            self.compare_shifted(3, b, shift);
        } else {
            let value = if a == b {
                a
            } else {
                self.word(0x0a000003 | b << 16 | a << 5); // AND W3,Wa,Wb
                3
            };
            self.left_justify(3, value, bits);
            self.word(0x7100007f); // CMP W3,#0 also clears V and sets inverted C
        }
        if aux {
            self.word(0x4a43039c | shift << 10); // EOR W28,W28,W3,LSR #shift
        }
        if op.live & (1 << P) != 0 {
            self.word(0x53007c7b | shift << 16); // LSR W27,W3,#shift
        }
    }
}
