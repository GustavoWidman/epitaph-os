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
        let live = |flag: u8| op.live & (1 << flag) != 0;
        let flags = [C, Z, N, V].into_iter().any(live);
        if op.op == Alu::Sub && op.carry == Carry::Output && rhs == Place::Immediate(0) {
            // Subtracting zero preserves the operand and clears AF and CF.
            // Left-justify before CMP so bit 7 or bit 15 supplies N.
            if flags {
                self.left_justify(3, a, bits);
                self.compare_zero(32, 3);
            }
            if live(P) {
                self.mov(27, a);
            }
            if live(A) {
                self.mov(28, 31);
            }
            return;
        }
        if let (true, Alu::Sub, Carry::Output, None, Place::Immediate(k)) =
            (flags, op.op, op.carry, op.dst, rhs)
        {
            // CMP needs no destination. Keep the shifted subtraction
            // for NZCV and extract the parity byte straight into X27.
            self.constant(2, k);
            self.left_justify(3, a, bits);
            self.narrow_sum(true, 2, shift);
            if live(P) {
                self.shift_immediate(crate::ir::ShiftKind::Right, 32, 27, 3, shift as u8);
            }
            if live(A) {
                // Only bit four of lhs ^ rhs ^ difference is observed.
                // EON folds a set immediate bit into the shifted XOR.
                self.auxiliary_difference(a, shift, k & 16 != 0);
            }
            return;
        }
        if let (Alu::And, Place::Immediate(k)) = (op.op, rhs) {
            // The immediate already limits the result to the operand
            // width. Non-contiguous masks need a register but can use
            // the same flag calculation as logical immediates.
            if k < 1 << bits {
                let out = if live(P) { 27 } else { 3 };
                self.alu(Alu::And, out, a, Place::Immediate(k));
                if flags {
                    if live(N) && k & (1 << (bits - 1)) != 0 {
                        self.left_justify(4, out, bits);
                        self.compare_zero(32, 4);
                    } else {
                        self.compare_zero(32, out);
                    }
                }
                if live(A) {
                    // The IR uses a ^ k ^ (a & k) for the undefined AF.
                    // This is a | k and only its bit four is observed.
                    if k & 16 == 0 {
                        self.mov(28, a);
                    } else {
                        self.constant(28, 16);
                    }
                }
                if let Some(r) = op.dst {
                    self.insert_bits(
                        self.reg(Place::State(r)).unwrap(),
                        out,
                        u8::from(op.high_byte) * 8,
                        op.bits,
                    );
                }
                return;
            }
        }
        let b = if rhs == Place::Immediate(0) {
            31
        } else if lhs == rhs {
            a
        } else {
            self.operand(rhs, true)
        };
        if live(A) {
            self.logical(Alu::Xor, 32, 28, a, b); // EOR W28,Wa,Wb
        }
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
