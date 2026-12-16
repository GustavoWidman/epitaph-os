//! Put the top bit of a byte or word at bit 31. SUBS then supplies
//! the right sign, zero, carry and overflow even for partial registers.

use super::{Arm, Place};
use crate::ir::{Alu, Arithmetic, Carry};
use crate::{A, C, N, P, V, Z};

impl Arm {
    pub(super) fn narrow_arithmetic(&mut self, op: Arithmetic, [lhs, rhs]: [Place; 2]) {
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
        let live = |flag: u8| op.live & (1 << flag) != 0;
        if live(A) {
            self.logical(Alu::Xor, 32, 28, a, b); // EOR W28,Wa,Wb
        }
        let flags = [C, Z, N, V].into_iter().any(live);
        if matches!(op.op, Alu::Add | Alu::Sub) && flags {
            let preserve = op.carry == Carry::Preserve && live(C);
            if preserve {
                self.read_nzcv(5); // MRS X5,NZCV
            }
            self.left_justify(3, a, bits);
            self.narrow_sum(op.op == Alu::Sub, b, shift);
            if preserve {
                self.restore_carry();
            } else if op.op == Alu::Add && live(C) {
                self.invert_carry();
            }
            self.shift_immediate(crate::ir::ShiftKind::Right, 32, 3, 3, shift as u8);
        // LSR W3,W3,#shift
        } else {
            if op.op == Alu::And && a == b {
                self.mov(3, a);
            } else {
                self.alu(op.op, 3, a, Place::Register(b as u8));
            }
            if flags {
                self.left_justify(4, 3, bits);
                self.compare_zero(32, 4); // CMP W4,#0 clears V and sets inverted C
            }
        }
        if live(A) {
            self.logical(Alu::Xor, 32, 28, 28, 3); // EOR W28,W28,W3
        }
        if live(P) {
            self.mov(27, 3);
        }
        if let Some(r) = op.dst {
            self.insert_bits(
                self.reg(Place::State(r)).unwrap(),
                3,
                u8::from(op.high_byte) * 8,
                op.bits,
            );
        }
    }
}
