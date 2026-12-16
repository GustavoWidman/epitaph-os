//! A single guest transfer uses one Q-register memory instruction.
//! RCpc scalar transfers have no 128-bit form, so an x86 guest needs
//! the ordinary ordering barrier around a vector transfer.

use super::{Arm, ARM_VECTOR_BASE, DMB_ISH, VECTOR};

impl Arm {
    fn quad(&mut self, load: bool, reg: u32, base: u32) {
        self.word(0x3d800000 | (u32::from(load) << 22) | base << 5 | reg);
    }

    pub(super) fn transfer_vector(&mut self, addr: u32, slot: u8, load: bool, tso: bool) {
        let index = (slot - VECTOR) / 2;
        let pinned = self.epilogue.is_some() && index < 16;
        let reg = if pinned {
            u32::from(ARM_VECTOR_BASE + index)
        } else {
            self.word(0x91000002 | (u32::from(slot) * 8) << 10); // ADD X2,X0,#home
            if !load {
                self.quad(true, 0, 2);
            }
            0
        };
        if !tso && !load {
            self.word(DMB_ISH);
        }
        self.quad(load, reg, addr);
        if !tso && load {
            self.word(DMB_ISH);
        }
        if load && !pinned {
            self.quad(false, 0, 2);
        }
    }
}

impl Arm {
    fn scalar_fp(&mut self, op: crate::simd::Float, bits: u8, x: u32, y: u32) {
        use crate::simd::Float::*;
        let operation = match op {
            Mul => 0,
            Div => 1,
            Add => 2,
            Sub => 3,
        };
        let precision = u32::from(bits == 64) << 22;
        self.word(0x1e200800 | precision | y << 16 | operation << 12 | x << 5);
    }

    fn insert_low_lane(&mut self, dst: u32, src: u32, bits: u8) {
        self.word(0x6e000400 | u32::from(bits / 8) << 16 | src << 5 | dst);
    }

    pub(super) fn scalar_number(&mut self, s: crate::simd::Scalar) -> Option<usize> {
        use super::Machine;
        if !self.native_flags {
            return None;
        }
        let reg = |slot| u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
        self.scalar_fp(s.op, s.bits, reg(s.x), reg(s.y));
        // FCMEQ on the result itself tests for NaN without modifying
        // NZCV. Only commit lane zero on the ordered path.
        self.word(0x5e20e401 | (u32::from(s.bits == 64) << 22));
        self.word(0x1e260021); // FMOV W1,S1
        let nan = self.branch_zero(1, true);
        self.insert_low_lane(reg(s.dst), 0, s.bits);
        let done = self.jump(false);
        self.bind(nan);
        Some(done)
    }
}

impl Arm {
    fn compare_fp(&mut self, bits: u8, x: u32, y: u32) {
        self.word(0x1e202000 | (u32::from(bits == 64) << 22) | y << 16 | x << 5);
    }

    fn conditional_bit(&mut self, dst: u32, cond: u32) {
        self.word(0x1a9f07e0 | (cond ^ 1) << 12 | dst);
    }

    /// GE includes equality but excludes unordered results. Unordered
    /// sets both guest ZF and PF, and guest CF is inverted in NZCV.
    pub(super) fn compare_scalar(&mut self, c: crate::simd::Comparison) {
        const EQ: u32 = 0;
        const VC: u32 = 7;
        const GE: u32 = 10;
        let reg = |slot| u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
        self.compare_fp(c.bits, reg(c.x), reg(c.y.unwrap()));
        self.conditional_bit(27, VC);
        self.mov(28, 31);
        self.conditional_bit(1, GE);
        self.conditional_bit(2, EQ);
        self.word(0x1a9f0442 | VC << 12); // CSINC W2,W2,WZR,VC
        self.word(0x2a0177e1); // LSL W1 by 29
        self.word(0x2a027821); // ORR W1,W1,W2,LSL #30
        self.word(0xd51b4201); // MSR NZCV,X1
    }
}
