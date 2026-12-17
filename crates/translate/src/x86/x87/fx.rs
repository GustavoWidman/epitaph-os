//! FXSAVE orders values by logical stack position and tag bits by
//! physical register. Restore all inputs before committing any register.

use super::{Action, Reader, CONTROL, X87};
use crate::ir::{Alu::*, Op, Value, Value::*};
use crate::x86::Operand;
use crate::VECTOR;

impl Reader<'_> {
    pub(in crate::x86) fn fx_state(&self, rm: Operand, restore: bool) -> Option<()> {
        let b = self.b;
        let addr = self.vector_address(rm, true)?;
        let at = |offset| b.alu(Add, addr, Imm(offset));
        let stack = |i| at(32 + u64::from(i) * 16);
        let vector = |i| at(160 + u64::from(i) * 8);
        let tags = |header: Value, restore: bool| {
            let top = b.low(b.alu(Shr, header, Imm(27)), 3);
            let opposite = b.alu(Sub, Imm(8), top);
            let (left, right) = if restore {
                (opposite, top)
            } else {
                (top, opposite)
            };
            let mask = b.alu(Xor, b.low(b.alu(Shr, header, Imm(32)), 8), Imm(255));
            let rotated = b.alu(Or, b.alu(Shl, mask, left), b.alu(Shr, mask, right));
            b.alu(
                Or,
                b.low(header, 32),
                b.alu(Shl, b.low(rotated, 8), Imm(32)),
            )
        };
        if !restore {
            b.store(addr, 64, tags(Reg(CONTROL), false));
            // Instruction and operand pointers are not tracked.
            b.store(at(8), 64, Imm(0));
            b.store(at(16), 64, Imm(0));
            b.store(at(24), 32, b.step(Op::ReadMxcsr, Imm(0), Imm(0)));
            b.store(at(28), 32, Imm(0xffff));
            for i in 0..8 {
                let high = Reg(crate::X87 + 8 + i / 4);
                let exponent = b.alu(Shr, high, Imm(u64::from(i % 4) * 16));
                b.store(stack(i), 64, Reg(crate::X87 + i));
                b.store(b.alu(Add, stack(i), Imm(8)), 16, exponent);
            }
            for i in 0..32 {
                b.store(vector(i), 64, Reg(VECTOR + i));
            }
        } else {
            b.write(CONTROL, tags(b.load(addr, 64), true));
            let mxcsr = b.load(at(24), 32);
            let mut high = [Imm(0); 2];
            for i in 0..8 {
                b.write(crate::X87 + i, b.load(stack(i), 64));
                let exponent = b.load(b.alu(Add, stack(i), Imm(8)), 16);
                let word = &mut high[usize::from(i / 4)];
                *word = b.alu(Or, *word, b.alu(Shl, exponent, Imm(u64::from(i % 4) * 16)));
            }
            b.write(crate::X87 + 8, high[0]);
            b.write(crate::X87 + 9, high[1]);
            for i in 0..32 {
                b.write(VECTOR + i, b.load(vector(i), 64));
            }
            b.step(Op::WriteMxcsr, mxcsr, Imm(0));
            b.jump(Imm(self.next()), crate::Exit::X87(X87(Action::Restore)));
        }
        Some(())
    }
}

impl super::FloatingStack {
    /// FXSAVE keeps ST values in logical order but uses physical tag bits.
    pub fn save(&self, words: &mut [u32; 32]) -> (u16, u16, u16) {
        for (i, slot) in words.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            slot.copy_from_slice(&[
                self.values[i] as u32,
                (self.values[i] >> 32) as u32,
                u32::from(self.high[i]),
                0,
            ]);
        }
        let top = u32::from((self.status >> 11) & 7);
        (
            self.control,
            self.status,
            u16::from((!self.empty as u8).rotate_left(top)),
        )
    }

    /// Reload both the image and the cached rounded forms of ST(0).
    pub fn restore(&mut self, words: &[u32; 32], control: u16, status: u16, tags: u16) {
        for (i, slot) in words.as_chunks::<4>().0.iter().enumerate() {
            self.values[i] = u64::from(slot[0]) | u64::from(slot[1]) << 32;
            self.high[i] = slot[2] as u16;
        }
        self.control = control;
        self.status = status;
        self.empty = u16::from((!tags as u8).rotate_right(u32::from((status >> 11) & 7)));
        self.prepare();
    }
}
