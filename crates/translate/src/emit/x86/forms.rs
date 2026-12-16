//! Selection for A64 bit tests, halfword writes and conditional compares.

use super::*;
use crate::ir::{ArmForm, Carry};

impl X86 {
    pub(super) fn arm_form(&mut self, form: ArmForm, i: &Instruction) {
        match form {
            ArmForm::Test { reg, bits, bit, .. } => {
                if let Some(n) = bit {
                    self.test_bit(reg, n);
                } else {
                    assert!(self.immediate(7, Place::State(reg), 0, bits));
                }
            }
            ArmForm::Keep {
                reg,
                bits,
                shift,
                value,
            } => {
                if !i.writes.is_empty() {
                    self.insert_word(reg, bits, shift, value);
                }
            }
            ArmForm::Compare {
                lhs,
                rhs,
                bits,
                op,
                cond,
                fallback,
            } => {
                let live = i
                    .writes
                    .iter()
                    .fold(0, |mask, (slot, _)| mask | 1u128 << slot);
                if live == 0 {
                    return;
                }
                let slot = [crate::Z, crate::C, crate::N, crate::V][usize::from(cond >> 1)];
                assert!(self.immediate(7, Place::State(slot), 0, 32));
                let skip = self.jump_equal(cond & 1 == 0);
                let b = match rhs {
                    Value::Reg(r) => Place::State(r),
                    Value::Imm(k) => Place::Immediate(k),
                    _ => unreachable!(),
                };
                let compare = Arithmetic {
                    high_byte: false,
                    carry: Carry::Output,
                    op,
                    bits,
                    dst: None,
                    args: [Value::Reg(lhs), rhs],
                    live,
                };
                self.arithmetic(compare, [Place::State(lhs), b], crate::FlagSource::Inverted);
                let done = self.jump(false);
                self.bind_short(skip);
                for (bit, slot) in [crate::V, crate::C, crate::Z, crate::N]
                    .into_iter()
                    .enumerate()
                {
                    if live & (1 << slot) != 0 {
                        self.flag_literal(slot, (fallback >> bit) & 1);
                    }
                }
                self.patch(done, self.0.len());
            }
        }
    }
}
