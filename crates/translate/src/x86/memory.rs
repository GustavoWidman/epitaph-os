//! Memory operands of legacy vector instructions. Resolve RIP relative
//! addresses only after consuming any trailing control byte.

use super::{Operand, Reader};
use crate::ir::{Alu::*, Value, Value::*};
use crate::VECTOR;

impl Reader<'_> {
    pub(super) fn vector_address(&self, rm: Operand, aligned: bool) -> Option<Value> {
        let addr = self.addr(rm, true)?;
        Some(if aligned { self.aligned(addr) } else { addr })
    }

    pub(super) fn aligned(&self, addr: Value) -> Value {
        self.aligned_to(addr, 4)
    }

    pub(super) fn aligned_to(&self, addr: Value, log2: u8) -> Value {
        // Misalignment must fault even when the operand and page zero
        // are mapped. Bits 52..55 lie outside the user address range on
        // both hosts and below the byte ignored by Arm TBI.
        let b = self.b;
        let mut low = b.low(addr, log2);
        if log2 == 5 {
            // The fifth bit would otherwise land inside the ignored tag.
            low = b.alu(Or, low, b.alu(Shr, low, Imm(4)));
        }
        b.alu(Or, addr, b.alu(Shl, low, Imm(52)))
    }

    pub(super) fn xmm_source(&self, rm: Operand, aligned: bool) -> Option<[Value; 2]> {
        if let Operand::Register(r) = rm {
            return Some([Reg(VECTOR + 2 * r), Reg(VECTOR + 2 * r + 1)]);
        }
        let addr = self.vector_address(rm, aligned)?;
        // A discarded lane can still fault.
        Some([0, 8].map(|offset| self.b.load(self.b.alu(Add, addr, Imm(offset)), 64)))
    }

    pub(super) fn streaming_store(&mut self, op: u8) -> Option<()> {
        let (r, rm @ Operand::Memory(..)) = self.modrm(64)? else {
            return None;
        };
        // The cache hint permits an ordinary store with stronger ordering.
        match op {
            0x2b | 0xe7 if op == 0x2b || self.word => {
                self.b
                    .transfer(self.vector_address(rm, true)?, VECTOR + 2 * r, false);
            }
            0xe7 => {
                self.put(rm, 64, self.physical(r & 7));
                self.finish_mmx(r & 7, None);
            }
            0xc3 if self.bits() != 16 => self.put(rm, self.bits(), Reg(r)),
            _ => return None,
        }
        Some(())
    }
}

impl Reader<'_> {
    pub(super) fn mask_move(&mut self) -> Option<()> {
        let (data, Operand::Register(mask)) = self.modrm(64)? else {
            return None;
        };
        let start = self.addr(Operand::Memory(Reg(super::RDI), false), true)?;
        let b = self.b;
        for half in 0..if self.word { 2 } else { 1 } {
            let source = |n| {
                if self.word {
                    Reg(VECTOR + 2 * n + half)
                } else {
                    self.physical(n & 7)
                }
            };
            let (data, mask) = (source(data), source(mask));
            for i in 0..8 {
                let address = b.alu(Add, start, Imm(u64::from(half * 8 + i)));
                let byte = b.low(b.alu(Shr, data, Imm(u64::from(i * 8))), 8);
                let enable = b.alu(Shl, b.bit(mask, i * 8 + 7), Imm(8));
                b.step(crate::ir::Op::MaskedByte, address, b.alu(Or, byte, enable));
            }
        }
        if !self.word {
            self.finish_mmx(0, None);
        }
        Some(())
    }
}
