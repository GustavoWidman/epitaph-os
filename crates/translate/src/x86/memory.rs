//! Memory operands of legacy vector instructions. Resolve RIP relative
//! addresses only after consuming any trailing control byte.

use super::{Operand, Reader};
use crate::ir::{Alu::*, Builder, Op, Value, Value::*};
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
        let source = |n, half| {
            if self.word {
                Reg(VECTOR + 2 * n + half)
            } else {
                self.physical(n & 7)
            }
        };
        self.b
            .masked_store(start, 8, if self.word { 2 } else { 1 }, |i| {
                (source(data, i), source(mask, i))
            });
        if !self.word {
            self.finish_mmx(0, None);
        }
        Some(())
    }
}

impl Builder {
    // An atomic byte addition checks write access without overwriting
    // a concurrent update. The process keeps mappings stable during
    // an instruction. At most two pages are involved, even for YMM.
    pub(super) fn probe_split(&self, first: Value, last: Value) {
        let pages = self.alu(Shr, self.alu(Xor, first, last), Imm(12));
        let same = self.alu(Eq, pages, Imm(0));
        for address in [first, last] {
            self.step(Op::ProbeWrite, address, same);
        }
    }

    pub(super) fn masked_store(
        &self,
        start: Value,
        bits: u8,
        words: u8,
        source: impl Fn(u8) -> (Value, Value),
    ) {
        let mut elements = alloc::vec::Vec::new();
        let mut first = Imm(0);
        let mut last = Imm(0);
        for i in 0..words {
            let (data, mask) = source(i);
            for shift in (0..64).step_by(usize::from(bits)) {
                let addr = self.alu(Add, start, Imm(u64::from(i * 8 + shift / 8)));
                let value = self.alu(Shr, data, Imm(shift.into()));
                let active = self.bit(mask, shift + bits - 1);
                let end = self.alu(Add, addr, Imm(u64::from(bits / 8 - 1)));
                last = self.select(active, end, last);
                elements.push((addr, value, active));
            }
        }
        // With an empty mask both endpoints remain zero, so the
        // same-page check skips both probes.
        for &(addr, _, active) in elements.iter().rev() {
            first = self.select(active, addr, first);
        }
        self.probe_split(first, last);
        for (addr, value, active) in elements {
            let disabled = self.alu(Xor, active, Imm(1));
            self.step(Op::MaskedStore { bits, disabled }, addr, value);
        }
    }
}
