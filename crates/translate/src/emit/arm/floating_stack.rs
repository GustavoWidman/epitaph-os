//! Commit register-stack operations after checking every condition for
//! exact execution. None of the checks modify the guest integer flags.
use super::{Arm, Place};
use crate::{ir::Alu::*, x86::Inline, DIVISOR, X87};
use alloc::vec::Vec;

const CONTROL: Place = Place::State(X87 + 10);
fn exponent(index: u8) -> Place {
    Place::State(X87 + 8 + index / 4)
}

impl Arm {
    pub(super) fn stack_operation(&mut self, op: Inline) -> Vec<usize> {
        let mut slow = Vec::new();
        self.raw_memory(true, 1, CONTROL);
        match op {
            Inline::Mmx(dst) => {
                // With TOP=0 and no empty tags the physical registers
                // already coincide with their logical stack slots.
                self.constant(2, 0x00ff_3800_0000);
                self.logical(And, 64, 2, 1, 2);
                slow.push(self.branch_zero(2, false));
                if let Some(r) = dst {
                    self.raw_memory(true, 2, Place::State(DIVISOR));
                    self.raw_memory(false, 2, Place::State(X87 + r));
                    self.raw_memory(true, 2, exponent(r));
                    self.constant(3, 0xffff);
                    self.insert_bits(2, 3, 16 * (r % 4), 16);
                    self.raw_memory(false, 2, exponent(r));
                    self.constant(3, 2); // An all-ones exponent has tag "special".
                    self.insert_bits(1, 3, 48 + 2 * r, 2);
                    self.raw_memory(false, 1, CONTROL);
                }
            }
            Inline::Add(r) => {
                // Require both stack entries and extended precision.
                self.constant(2, ((1 | (1u64 << r)) << 32) | 0x300);
                self.logical(And, 64, 2, 1, 2);
                self.sub_immediate(2, 2, 0x300);
                slow.push(self.branch_zero(2, false));
                // Equal sign and exponent, finite and with room to double.
                self.raw_memory(true, 2, exponent(0));
                self.extract(2, 2, 0, 16);
                self.raw_memory(true, 3, exponent(r));
                self.extract(4, 3, u32::from(16 * (r % 4)), 16);
                self.logical(Xor, 64, 4, 2, 4);
                slow.push(self.branch_zero(4, false));
                self.extract(4, 2, 0, 15);
                slow.push(self.branch_zero(4, true));
                self.extract(4, 4, 1, 14);
                self.constant(5, 0x3fff);
                self.logical(Xor, 64, 4, 4, 5);
                slow.push(self.branch_zero(4, true));
                // The sum of two normalized, even significands needs
                // exactly one right shift. Shift before adding to keep
                // the carry inside the 64-bit destination.
                for (reg, slot) in [(4, 0), (5, r)] {
                    self.raw_memory(true, reg, Place::State(X87 + slot));
                    self.extract(2, reg, 63, 1);
                    slow.push(self.branch_zero(2, true));
                    self.extract(2, reg, 0, 1);
                    slow.push(self.branch_zero(2, false));
                    self.extract(reg, reg, 1, 63);
                }
                self.add_shifted(4, 4, 5, 0);
                self.raw_memory(false, 4, Place::State(X87 + r));
                self.constant(2, 1 << (16 * (r % 4)));
                self.add_shifted(3, 3, 2, 0);
                self.raw_memory(false, 3, exponent(r));
                self.insert_bits(1, 31, 25, 1); // C1, no rounding.
                self.raw_memory(false, 1, CONTROL);
            }
        }
        slow
    }
}
