//! Register shifts use the host's count masking. A zero count leaves
//! every flag unchanged but still clears the upper half of a 32-bit
//! destination. Preserve the source until carry and overflow are known.

use super::{Arm, Place};
use crate::ir::{
    Instruction, Shift,
    ShiftKind::{self, *},
};
use crate::{A, C, N, P, V, Z};

const CX: u32 = 7;
const RESULT: u32 = 3;
const COUNT: u32 = 2;
const CARRY: u32 = 1;
const STATUS: u32 = 5;

impl Arm {
    fn shift_immediate(&mut self, kind: ShiftKind, bits: u8, dst: u32, src: u32, n: u8) {
        let top = u32::from(bits - 1);
        let amount = u32::from(n);
        let inverse = amount.wrapping_neg() & top;
        let wide = if bits == 64 { 0x80400000 } else { 0 };
        let op = match kind {
            Left => 0x53000000 | inverse << 16 | (top - amount) << 10,
            Right | SignedRight => {
                let base = if kind == Right {
                    0x53000000
                } else {
                    0x13000000
                };
                base | amount << 16 | top << 10
            }
            RotateLeft | RotateRight => {
                let rotate = if kind == RotateLeft { inverse } else { amount };
                0x13800000 | src << 16 | rotate << 10
            }
        };
        self.word(wide | op | src << 5 | dst);
    }

    fn shift_variable(&mut self, kind: ShiftKind, bits: u8, dst: u32, src: u32, amount: u32) {
        let mut count = amount;
        if kind == RotateLeft {
            self.word(0x4b0003e0 | amount << 16 | COUNT); // NEG W2,Wm
            count = COUNT;
        }
        let op = match kind {
            Left => 0x1ac02000,
            Right => 0x1ac02400,
            SignedRight => 0x1ac02800,
            RotateLeft | RotateRight => 0x1ac02c00,
        };
        self.word((u32::from(bits == 64) << 31) | op | count << 16 | src << 5 | dst);
    }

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
                        self.word(0x4b0703e2); // NEG W2,W7
                    } else {
                        self.word(0x510004e2); // SUB W2,W7,#1
                    }
                    self.shift_variable(Right, shift.bits, CARRY, src, COUNT);
                }
            }
        }
    }

    fn insert_status_bit(&mut self, bit: u32, src: u32) {
        self.word(0xb3400000 | (64 - bit) << 16 | src << 5 | STATUS);
    }

    fn shift_status(&mut self, shift: Shift, src: u32, carry: bool, overflow: bool) {
        if !carry && !overflow {
            return;
        }
        if carry || matches!(shift.kind, Left | RotateLeft | RotateRight) {
            self.shifted_out(shift, src);
        }
        self.word(0xd53b4205); // MRS X5,NZCV
        if overflow {
            let top = shift.bits - 1;
            match shift.kind {
                Left | RotateLeft | RotateRight => {
                    let bit = if shift.kind == RotateRight {
                        top - 1
                    } else {
                        top
                    };
                    self.word(0xca400022 | RESULT << 16 | u32::from(bit) << 10);
                    // EOR X2,X1,X3,LSR #bit
                }
                Right => self.shift_immediate(Right, shift.bits, COUNT, src, top),
                SignedRight => self.mov(COUNT, 31),
            }
            self.insert_status_bit(28, COUNT);
        }
        if carry {
            self.word(0xd2400021); // EOR X1,X1,#1
            self.insert_status_bit(29, CARRY);
        }
        self.word(0xd51b4205); // MSR NZCV,X5
    }

    pub(super) fn shift_register(&mut self, shift: Shift, i: &Instruction) {
        let live = |r| i.writes.iter().any(|w| w.0 == r);
        if i.writes.is_empty() {
            return;
        }
        let src = self.reg(Place::State(shift.reg)).unwrap();
        let flags = (C..=A).any(live) && shift.count != Some(0);
        let dst = if flags { RESULT } else { src };
        if let Some(n) = shift.count {
            self.shift_immediate(shift.kind, shift.bits, dst, src, n);
        } else {
            self.shift_variable(shift.kind, shift.bits, dst, src, CX);
        }
        if !flags {
            return;
        }
        let unchanged = shift.count.is_none().then(|| {
            let mask = shift.bits.ilog2() - 1;
            self.word(0x924000e2 | mask << 10); // AND X2,X7,#(width-1)
            self.branch_zero(COUNT, true)
        });
        if live(N) || live(Z) {
            let wide = u32::from(shift.bits == 64) << 31;
            self.word(wide | 0x7100007f); // CMP result,#0
        }
        if live(P) {
            self.mov(27, RESULT);
        }
        if live(A) {
            self.word(0xca03001c | src << 5); // EOR X28,Xsrc,X3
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
