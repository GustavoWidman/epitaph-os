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

impl Reader<'_> {
    /// FLDENV and FNSTENV use seven words, or seven doublewords with
    /// the fields in their low halves. As for FXSAVE, pointers are zero.
    pub(super) fn environment(&self, addr: Value, load: bool, image: bool) -> Option<()> {
        let b = self.b;
        let bits = if self.word { 16 } else { 32 };
        let at = |i: u64| b.alu(Add, addr, Imm(i * u64::from(bits / 8)));
        if image {
            // FSAVE and FRSTOR append eight packed 80-bit logical values.
            let mut high = [Imm(0); 2];
            for i in 0..8u8 {
                let lo = b.alu(Add, at(7), Imm(10 * u64::from(i)));
                let hi = b.alu(Add, lo, Imm(8));
                let shift = Imm(u64::from(i % 4) * 16);
                if load {
                    b.write(crate::X87 + i, b.load(lo, 64));
                    let part = &mut high[usize::from(i / 4)];
                    *part = b.alu(Or, *part, b.alu(Shl, b.load(hi, 16), shift));
                } else {
                    b.store(lo, 64, Reg(crate::X87 + i));
                    b.store(hi, 16, b.alu(Shr, Reg(crate::X87 + 8 + i / 4), shift));
                }
            }
            if load {
                b.write(crate::X87 + 8, high[0]);
                b.write(crate::X87 + 9, high[1]);
            }
        }
        if load {
            let mut header = Imm(0);
            for i in 0..3 {
                header = b.alu(Or, header, b.alu(Shl, b.load(at(i), 16), Imm(i * 16)));
            }
            // Check the tail before changing any register.
            b.load(at(6), bits);
            b.write(crate::DIVISOR, header);
            b.jump(
                Imm(self.next()),
                crate::Exit::X87(X87(if image {
                    Action::RestoreImage
                } else {
                    Action::Environment
                })),
            );
        } else {
            for (i, shift) in [0, 16, 48].into_iter().enumerate() {
                let field = b.low(b.alu(Shr, Reg(CONTROL), Imm(shift)), 16);
                b.store(at(i as u64), bits, b.alu(Or, field, Imm(0xffff0000)));
            }
            for i in 3..7 {
                b.store(at(i), bits, Imm(0));
            }
            // FNSTENV masks all floating point exceptions after the store.
            if image {
                b.jump(Imm(self.next()), crate::Exit::X87(X87(Action::Initialize)));
            } else {
                b.write(CONTROL, b.alu(Or, Reg(CONTROL), Imm(0x3f)));
            }
        }
        Some(())
    }
}

impl super::FloatingStack {
    pub(super) fn tag_word(&self) -> u16 {
        let mut tags = 0u16;
        for i in 0..8 {
            let exponent = self.high[i] & 0x7fff;
            let tag = if self.empty & (1 << i) != 0 {
                3
            } else if exponent == 0 && self.values[i] == 0 {
                1
            } else if matches!(exponent, 0 | 0x7fff) || self.values[i] >> 63 == 0 {
                2
            } else {
                0
            };
            tags |= tag << (2 * i);
        }
        tags.rotate_left(u32::from(self.top()) * 2)
    }

    pub(super) fn load_environment(&mut self, header: u64) {
        let old_top = self.top();
        self.control = (header as u16 & 0x1f3f) | 0x40;
        self.status = (header >> 16) as u16;
        // An environment load changes TOP without loading the physical registers.
        let delta = usize::from(self.top().wrapping_sub(old_top) & 7);
        self.values.rotate_left(delta);
        self.high.rotate_left(delta);
        let tags = ((header >> 32) as u16).rotate_right(u32::from(self.top()) * 2);
        self.empty = 0;
        for i in 0..8 {
            if tags >> (2 * i) & 3 == 3 {
                self.empty |= 1 << i;
            }
        }
    }
}

#[test]
fn environment_masks_reserved_control_bits() {
    let mut stack = super::FloatingStack::default();
    stack.load_environment(0xffff);
    assert_eq!(stack.control, 0x1f7f);
    stack.load_environment(0);
    assert_eq!(stack.control, 0x40);
}

impl Reader<'_> {
    pub(super) fn store_decimal(&self, addr: Value) {
        let b = self.b;
        // Use the cached rounded integer, retaining the sign of zero.
        let raw = Reg(super::STORES + 3);
        let mut remaining = b.select(b.bit(raw, 63), b.alu(Sub, Imm(0), raw), raw);
        let valid = b.alu(Less, remaining, Imm(1_000_000_000_000_000_000));
        let mut parts = [Imm(0), b.alu(And, Reg(crate::X87 + 8), Imm(0x8000))];
        for i in 0..18 {
            let next = b.alu(Div, remaining, Imm(10));
            let digit = b.alu(Sub, remaining, b.alu(Mul, next, Imm(10)));
            let part = &mut parts[i / 16];
            *part = b.alu(Or, *part, b.alu(Shl, digit, Imm((i % 16 * 4) as u64)));
            remaining = next;
        }
        b.store(addr, 64, b.select(valid, parts[0], Imm(0xc000000000000000)));
        b.store(
            b.alu(Add, addr, Imm(8)),
            16,
            b.select(valid, parts[1], Imm(0xffff)),
        );
    }
}
