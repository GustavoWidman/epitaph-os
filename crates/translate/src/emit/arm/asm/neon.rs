//! Packed operations on pinned XMM homes or transient YMM lanes.
use super::{Arm, ARM_VECTOR_BASE, VECTOR};
impl Arm {
    pub(in crate::emit::arm) fn neon(&mut self, v: crate::simd::Vector) {
        let reg = |slot: u8| u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
        self.neon_registers(v, reg(v.dst), reg(v.x), reg(v.y));
    }
    pub(in crate::emit::arm) fn neon_registers(
        &mut self,
        v: crate::simd::Vector,
        dst: u32,
        x: u32,
        y: u32,
    ) {
        use crate::simd::Packed::*;
        let size = (v.bits.ilog2() - 3) << 22;
        let unsigned = |signed: bool| u32::from(!signed) << 29;
        let opcode = match v.op {
            Sha(op) => return self.sha(dst, y, op),
            Aes(op) => return self.aes(dst, y, op),
            Carryless(control) => {
                const PMULL: u32 = 0x0ee0e000;
                const PMULL2: u32 = PMULL | 1 << 30;
                const EXT_EIGHT: u32 = 0x6e004000;
                let (mut x, mut y) = (x, y);
                let opcode = match control {
                    0 => PMULL,
                    0x11 => PMULL2,
                    _ => {
                        // Move just the high input into V0.D[0]. The
                        // pinned inputs remain intact even for aliases.
                        let high = if control == 1 { &mut x } else { &mut y };
                        self.word(EXT_EIGHT | *high << 16 | *high << 5);
                        *high = 0;
                        PMULL
                    }
                };
                return self.word(opcode | y << 16 | x << 5 | dst);
            }
            Copy | Or => 0x4ea01c00,
            And => 0x4e201c00,
            Xor => 0x6e201c00,
            Bic => 0x4e601c00,
            Add => 0x4e208400 | size,
            Sub => 0x6e208400 | size,
            Mul => 0x4e209c00 | size,
            Equal => 0x6e208c00 | size,
            Greater => 0x4e203400 | size,
            Min(signed) => 0x4e206c00 | size | unsigned(signed),
            Max(signed) => 0x4e206400 | size | unsigned(signed),
            SaturatingAdd(signed) => 0x4e200c00 | size | unsigned(signed),
            SaturatingSub(signed) => 0x4e202c00 | size | unsigned(signed),
            Average => 0x6e201400 | size,
            Zip(high) => 0x4e003800 | size | (u32::from(high) << 14),
        };
        self.word(opcode | y << 16 | x << 5 | dst);
    }
}
