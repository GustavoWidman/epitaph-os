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
