//! AVX2 gathers are restartable within an instruction. Visit elements
//! from low to high so a fault exposes exactly the completed prefix.
//! Never use a partially updated vector as an index.

use super::*;

fn slot(r: u8, bit: u16) -> u8 {
    (if bit >= 128 { UPPER } else { VECTOR }) + 2 * r + ((bit % 128) / 64) as u8
}

impl Reader<'_> {
    pub(super) fn gather(&mut self, v: &Vex) -> Option<()> {
        let mut vsib = (0, 0);
        let (dst, Operand::Memory(base, false)) =
            self.address_operand(64, Some(&mut vsib), Reg(RSP))?
        else {
            return None;
        };
        let (index, scale) = vsib;
        let mask_reg = v.input;
        if dst == index || dst == mask_reg || index == mask_reg {
            return None;
        }
        let b = self.b;
        let bits = if self.rex & 8 != 0 { 64u8 } else { 32 };
        let index_bits = if v.op & 1 == 0 { 32u8 } else { 64 };
        let count = (if v.long { 256u16 } else { 128 }) / u16::from(bits.max(index_bits));
        let width = count * u16::from(bits);
        let commit = |slot, value| {
            b.step(Op::Commit(slot), value, Imm(0));
        };
        // Qword indices with dword values can leave part of the low
        // lane unused. The rest of both registers is zero on restart.
        for bit in (width..256).step_by(64) {
            commit(slot(dst, bit), Imm(0));
            commit(slot(mask_reg, bit), Imm(0));
        }
        // The restart mask already contains full-width elements
        // even if the very first active address faults.
        for bit in (0..width).step_by(64) {
            let m = slot(mask_reg, bit);
            let mut expanded = Imm(0);
            for offset in (0..64).step_by(usize::from(bits)) {
                let active = b.bit(Reg(m), offset + bits - 1);
                let field = Imm(mask(bits) << offset);
                expanded = b.alu(Or, expanded, b.select(active, field, Imm(0)));
            }
            commit(m, expanded);
        }
        for i in 0..count {
            let bit = i * u16::from(bits);
            let offset = (bit % 64) as u8;
            let m = slot(mask_reg, bit);
            let out = slot(dst, bit);
            let selected = b.bit(Reg(m), offset + bits - 1);
            let at = i * u16::from(index_bits);
            let element = b.alu(Shr, Reg(slot(index, at)), Imm(u64::from(at % 64)));
            let delta = b.alu(Shl, b.signed(element, index_bits), Imm(scale.into()));
            let addr = self.addr(Operand::Memory(b.alu(Add, base, delta), false), true)?;
            let value = b.step(Op::MaskedLoad(bits), addr, selected);
            let keep = Imm(!(mask(bits) << offset));
            let merged = b.alu(
                Or,
                b.alu(And, Reg(out), keep),
                b.alu(Shl, value, Imm(offset.into())),
            );
            commit(out, b.select(selected, merged, Reg(out)));
            commit(m, b.alu(And, Reg(m), keep));
        }
        Some(())
    }
}
