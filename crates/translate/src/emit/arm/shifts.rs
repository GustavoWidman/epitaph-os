//! Register shifts use the host's count masking. A zero count leaves
//! every flag unchanged but still clears the upper half of a 32-bit
//! destination. Preserve the source until carry and overflow are known.

use super::{Arm, Place};
use crate::ir::{Instruction, Shift, ShiftKind::*};
use crate::{FlagSource, ShiftRecovery, A, C, N, P, V, Z};

const CX: u32 = 7;
const RESULT: u32 = 3;
const COUNT: u32 = 2;
const CARRY: u32 = 1;
const STATUS: u32 = 5;

impl Arm {
    fn shifted_out(&mut self, shift: Shift, src: u32) {
        match shift.kind {
            RotateLeft => self.mov(CARRY, RESULT),
            RotateRight => self.shift_immediate(Right, shift.bits, CARRY, RESULT, shift.bits - 1),
            kind => {
                if let Some(n) = shift.count {
                    let bit = if kind == Left { shift.bits - n } else { n - 1 };
                    self.shift_immediate(Right, shift.bits, CARRY, src, bit);
                } else {
                    if kind == Left {
                        self.neg_word(COUNT, CX); // NEG W2,W7
                    } else {
                        self.decrement_word(COUNT, CX); // SUB W2,W7,#1
                    }
                    self.shift_variable(Right, shift.bits, CARRY, src, COUNT);
                }
            }
        }
    }

    fn insert_status_bit(&mut self, bit: u32, src: u32) {
        self.insert_bits(STATUS, src, bit as u8, 1);
    }

    fn shift_status(&mut self, shift: Shift, src: u32, carry: bool, overflow: bool) {
        if !carry && !overflow {
            return;
        }
        if carry || matches!(shift.kind, Left | RotateLeft | RotateRight) {
            self.shifted_out(shift, src);
        }
        self.read_nzcv(5); // MRS X5,NZCV
        if overflow {
            let top = shift.bits - 1;
            match shift.kind {
                Left | RotateLeft | RotateRight => {
                    let bit = if shift.kind == RotateRight {
                        top - 1
                    } else {
                        top
                    };
                    self.eor_lsr(COUNT, CARRY, RESULT, u32::from(bit));
                    // EOR X2,X1,X3,LSR #bit
                }
                Right => self.shift_immediate(Right, shift.bits, COUNT, src, top),
                SignedRight => self.mov(COUNT, 31),
            }
            self.insert_status_bit(28, COUNT);
        }
        if carry {
            self.invert_low_bit(CARRY, CARRY); // EOR X1,X1,#1
            self.insert_status_bit(29, CARRY);
        }
        self.write_nzcv(5); // MSR NZCV,X5
    }

    // Keep the old operand instead of computing six flags that can
    // only be observed if a subsequent memory access faults.
    pub(super) fn lazy_shift(
        &mut self,
        i: &Instruction,
        rest: &[Instruction],
    ) -> Option<FlagSource> {
        let shift = i.forms.shift?;
        if !self.native_flags
            || matches!(shift.kind, RotateLeft | RotateRight)
            || shift.count == Some(0)
            || (shift.count.is_none() && shift.reg == 1)
            || !i.writes.iter().any(|w| (C..=A).contains(&w.0))
        {
            return None;
        }
        let recipe = FlagSource::Shift(ShiftRecovery(shift));
        if self.until_overwrite(recipe, rest) != recipe {
            return None;
        }
        let src = self.reg(Place::State(shift.reg)).unwrap();
        self.mov(4, src);
        self.shift_result(shift, src, src);
        Some(recipe)
    }

    fn shift_result(&mut self, shift: Shift, dst: u32, src: u32) {
        if let Some(n) = shift.count {
            self.shift_immediate(shift.kind, shift.bits, dst, src, n);
        } else {
            self.shift_variable(shift.kind, shift.bits, dst, src, CX);
        }
    }

    pub(super) fn shift_register(&mut self, shift: Shift, i: &Instruction) {
        let live = |r| i.writes.iter().any(|w| w.0 == r);
        if i.writes.is_empty() {
            return;
        }
        let src = self.reg(Place::State(shift.reg)).unwrap();
        let flags = (C..=A).any(live) && shift.count != Some(0);
        let dst = if flags { RESULT } else { src };
        self.shift_result(shift, dst, src);
        if !flags {
            return;
        }
        let unchanged = shift.count.is_none().then(|| {
            let mask = shift.bits.ilog2() - 1;
            self.and_low(COUNT, CX, mask); // AND X2,X7,#(width-1)
            self.branch_zero(COUNT, true)
        });
        if live(N) || live(Z) {
            self.compare_zero(shift.bits, RESULT); // CMP result,#0
        }
        if live(P) {
            self.mov(27, RESULT);
        }
        if live(A) {
            self.logical(crate::ir::Alu::Xor, 64, 28, src, RESULT); // EOR X28,Xsrc,X3
        }
        self.shift_status(shift, src, live(C), live(V));
        if let Some(at) = unchanged {
            self.bind(at);
        }
        if live(shift.reg) {
            self.mov(src, RESULT);
        }
    }
}
