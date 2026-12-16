//! Put the top bit of a byte or word at bit 31. SUBS then supplies
//! the right sign, zero, carry and overflow even for partial registers.

use super::{Arm, Place};
use crate::ir::{Alu, Arithmetic, Carry};
use crate::{A, C, N, P, V, Z};

impl Arm {
    fn left_justify(&mut self, dst: u32, src: u32, bits: u32) {
        // LSL Wd,Wn,#(32-bits)
        self.word(0x53000000 | bits << 16 | (bits - 1) << 10 | src << 5 | dst);
    }

    fn narrow_sum(&mut self, subtract: bool, rhs: u32, shift: u32) {
        // ADDS or SUBS W3,W3,Wm,LSL #shift
        self.word(0x2b000063 | u32::from(subtract) << 30 | rhs << 16 | shift << 10);
    }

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
            self.word(0x4a00001c | b << 16 | a << 5); // EOR W28,Wa,Wb
        }
        let flags = [C, Z, N, V].into_iter().any(live);
        if matches!(op.op, Alu::Add | Alu::Sub) && flags {
            let preserve = op.carry == Carry::Preserve && live(C);
            if preserve {
                self.word(0xd53b4205); // MRS X5,NZCV
            }
            self.left_justify(3, a, bits);
            self.narrow_sum(op.op == Alu::Sub, b, shift);
            if preserve {
                self.restore_carry();
            } else if op.op == Alu::Add && live(C) {
                self.invert_carry();
            }
            self.word(0x53007c63 | shift << 16); // LSR W3,W3,#shift
        } else {
            if op.op == Alu::And && a == b {
                self.mov(3, a);
            } else {
                self.alu(op.op, 3, a, Place::Register(b as u8));
            }
            if flags {
                self.left_justify(4, 3, bits);
                self.word(0x7100009f); // CMP W4,#0 clears V and sets inverted C
            }
        }
        if live(A) {
            self.word(0x4a03039c); // EOR W28,W28,W3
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
