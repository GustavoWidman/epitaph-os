//! Select the operand width once for an A64 shifted-register operation.
//! A 32-bit result clears the high half without a separate mask. RAX
//! and RCX are free at instruction boundaries, even with two locals.

use super::{Instruction, Place, X86};
use crate::ir::{Alu::*, Shifted};

const ZERO: u8 = 31;
const ACC: u8 = 0;
const TEMP: u8 = 1;

fn source(slot: u8) -> Place {
    if slot == ZERO {
        Place::Immediate(0)
    } else {
        Place::State(slot)
    }
}

impl X86 {
    pub(super) fn shifted(&mut self, op: Shifted, i: &Instruction) {
        use super::Machine;
        let dest = if let Some(a) = i.arithmetic {
            a.dst
        } else {
            let Some(&(d, _)) = i.writes.first() else {
                return;
            };
            Some(d)
        };
        let target = dest.map(Place::State);
        let dst = target.and_then(|p| self.reg(p)).unwrap_or(ACC);
        let lhs = source(op.lhs);
        let rhs = source(op.rhs);
        let opcode = Self::source_opcode(op.op);
        let modified = op.count != 0 || op.invert;
        // A commutative operation can shift directly into the result
        // unless doing so would destroy its other input.
        if op.op != Sub
            && self.reg(lhs) != Some(dst)
            && (modified || self.reg(rhs) == Some(dst) || op.lhs == ZERO)
        {
            self.materialize(dst, rhs);
            self.rotate_or_shift(op, dst);
            if op.lhs != ZERO {
                self.binary_source(opcode, op.bits, dst, lhs);
            } else if op.op != Or || i.arithmetic.is_some() {
                self.materialize(TEMP, Place::Immediate(0));
                self.binary_source(opcode, op.bits, dst, Place::Register(TEMP));
            } else if !modified && op.bits == 32 {
                self.binary_source(super::LOAD, 32, dst, Place::Register(dst));
            }
        } else {
            let rhs = if modified || op.rhs == ZERO || (self.reg(rhs) == Some(dst) && lhs != rhs) {
                self.materialize(TEMP, rhs);
                self.rotate_or_shift(op, TEMP);
                Place::Register(TEMP)
            } else {
                rhs
            };
            self.materialize(dst, lhs);
            self.binary_source(opcode, op.bits, dst, rhs);
        }
        if let Some(to) = target {
            self.copy(Place::Register(dst), to);
        }
        if let Some(arith) = i.arithmetic {
            self.save_flags(arith);
        }
    }
}
