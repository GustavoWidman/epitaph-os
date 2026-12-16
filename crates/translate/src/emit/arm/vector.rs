//! A single guest transfer uses one Q-register memory instruction.
//! RCpc scalar transfers have no 128-bit form, so an x86 guest needs
//! the ordinary ordering barrier around a vector transfer.

use super::{Arm, ARM_VECTOR_BASE, VECTOR};

impl Arm {
    pub(super) fn transfer_vector(&mut self, addr: u32, slot: u8, load: bool, tso: bool) {
        let index = (slot - VECTOR) / 2;
        let pinned = self.epilogue.is_some() && index < 16;
        let reg = if pinned {
            u32::from(ARM_VECTOR_BASE + index)
        } else {
            self.add_immediate(2, 0, u32::from(slot) * 8); // ADD X2,X0,#home
            if !load {
                self.quad(true, 0, 2);
            }
            0
        };
        if !tso && !load {
            self.barrier();
        }
        self.quad(load, reg, addr);
        if !tso && load {
            self.barrier();
        }
        if load && !pinned {
            self.quad(false, 0, 2);
        }
    }
}

impl Arm {
    pub(super) fn scalar_number(&mut self, s: crate::simd::Scalar) -> Option<usize> {
        use super::Machine;
        if !self.native_flags {
            return None;
        }
        let reg = |slot| u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
        self.scalar_fp(s.op, s.bits, reg(s.x), reg(s.y));
        // FCMEQ on the result itself tests for NaN without modifying
        // NZCV. Only commit lane zero on the ordered path.
        self.ordered_mask(s.bits);
        self.float_to_integer_reg(32, 1, 1); // FMOV W1,S1
        let nan = self.branch_zero(1, true);
        self.insert_low_lane(reg(s.dst), 0, s.bits);
        let done = self.jump(false);
        self.bind(nan);
        Some(done)
    }
}

impl Arm {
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
        self.conditional_increment_zero(2, 2, VC); // CSINC W2,W2,WZR,VC
        self.or_shifted(1, 31, 1, 29); // LSL W1 by 29
        self.or_shifted(1, 1, 2, 30); // ORR W1,W1,W2,LSL #30
        self.write_nzcv(1); // MSR NZCV,X1
    }
}
