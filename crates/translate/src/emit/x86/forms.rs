//! Selection for A64 bit tests, halfword writes and conditional compares.

use super::*;
use crate::ir::{ArmForm, Carry};

impl X86 {
    pub(super) fn arm_form(&mut self, form: ArmForm, i: &Instruction) {
        match form {
            ArmForm::Neon(_) => unreachable!(),
            ArmForm::StorePair {
                first,
                second,
                base,
                bits,
                offset,
                update,
            } => {
                let address = self.input(base, 0);
                self.pack_pair(bits, first, second);
                self.store_pair(bits, address, offset);
                // A fault above must leave the base and monitor intact.
                if update != 0 {
                    assert!(self.immediate(0, Place::State(base), update as u64, 64));
                }
                if i.writes.iter().any(|&(slot, _)| slot == crate::RESERVATION) {
                    self.clear_monitor();
                }
            }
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
                let skip = self.skip_unless_arm_condition(cond);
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
                let Some(skip) = skip else {
                    return;
                };
                let done = self.jump(false);
                self.patch(skip, self.code.len());
                for (bit, slot) in [crate::V, crate::C, crate::Z, crate::N]
                    .into_iter()
                    .enumerate()
                {
                    if live & (1 << slot) != 0 {
                        self.flag_literal(slot, (fallback >> bit) & 1);
                    }
                }
                self.patch(done, self.code.len());
            }
        }
    }
}
