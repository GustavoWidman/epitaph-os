//! Select the operand width once for an A64 shifted-register operation.
//! A 32-bit result clears the high half without a separate mask. RAX
//! and RCX are free at instruction boundaries, even with two locals.

use super::{Instruction, Place, X86};
use crate::ir::{Alu::*, ShiftKind::*, Shifted};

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
    fn width_prefix(&mut self, bits: u8, reg: u8, rm: u8) {
        let rex = 0x40 | u8::from(bits == 64) << 3 | (reg >> 3) << 2 | rm >> 3;
        if rex != 0x40 {
            self.0.push(rex);
        }
    }

    fn rotate_or_shift(&mut self, op: Shifted, dst: u8) {
        if op.count != 0 {
            let group = match op.kind {
                RotateRight => 1,
                Left => 4,
                Right => 5,
                SignedRight => 7,
                RotateLeft => unreachable!(),
            };
            self.width_prefix(op.bits, 0, dst);
            self.bytes(&[0xc1, 0xc0 | group << 3 | (dst & 7), op.count]);
        }
        if op.invert {
            self.width_prefix(op.bits, 0, dst);
            self.bytes(&[0xf7, 0xd0 | (dst & 7)]);
        }
    }

    /// Read an unpinned operand directly from its State home.
    fn binary_source(&mut self, opcode: u8, bits: u8, dst: u8, src: Place) {
        if let Some(reg) = self.reg(src) {
            self.width_prefix(bits, dst, reg);
            self.bytes(&[opcode, 0xc0 | (dst & 7) << 3 | (reg & 7)]);
        } else if let Place::State(slot) = src {
            self.width_prefix(bits, dst, 7);
            let offset = u32::from(slot) * 8;
            if offset < 128 {
                self.bytes(&[opcode, 0x47 | (dst & 7) << 3, offset as u8]);
            } else {
                self.bytes(&[opcode, 0x87 | (dst & 7) << 3]);
                self.bytes(&offset.to_le_bytes());
            }
        } else {
            unreachable!()
        }
    }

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
        let opcode = match op.op {
            Add => 0x03,
            Or => 0x0b,
            And => 0x23,
            Sub => 0x2b,
            Xor => 0x33,
            _ => unreachable!(),
        };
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
                self.binary_source(0x8b, 32, dst, Place::Register(dst));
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
