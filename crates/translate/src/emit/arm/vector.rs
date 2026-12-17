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
        if !self.native_flags {
            return None;
        }
        let reg = |slot| u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
        use super::Machine;
        // Read pinned lanes directly on the common path. Only a zero
        // exponent can trigger DAZ, FTZ or the denormal-operand flag.
        // Check inputs before arithmetic so a flushed operand cannot
        // raise a spurious sticky exception.
        let (x, y) = (reg(s.x), reg(s.y));
        let left =
            (x != y && !matches!(s.op, crate::simd::Float::Sqrt)).then(|| self.tiny(s.bits, x));
        let right = self.tiny(s.bits, y);
        if self.sse {
            self.sse_arithmetic(s.op, s.bits, x, y);
        } else {
            self.scalar_fp(s.op, s.bits, x, y);
        }
        let output = self.tiny(s.bits, 0);
        // An unordered result needs the original inputs to choose
        // the guest NaN payload. FCMEQ preserves incoming NZCV.
        let ordered = if s.flags_live {
            self.ordered_mask(s.bits);
            self.float_to_integer_reg(32, 1, 1);
            self.branch_zero(1, false)
        } else {
            const VC: u8 = 7;
            self.compare_fp(s.bits, 0, 0);
            let at = self.code.len();
            self.conditional_branch(VC);
            at
        };
        if let Some(left) = left {
            self.bind(left);
        }
        self.bind(right);
        self.bind(output);
        let nan = self.jump(false);
        self.bind(ordered);
        self.insert_low_lane(reg(s.dst), 0, s.bits);
        Some(nan)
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
        if c.branch_only {
            self.compare_lanes(c.bits, c.signaling, reg(c.x), reg(c.y.unwrap()));
            self.float_branch = Some(c);
            return;
        }
        self.sse_comparison(c.bits, c.signaling, reg(c.x), reg(c.y.unwrap()));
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

impl Arm {
    fn tiny(&mut self, bits: u8, src: u32) -> usize {
        let (start, width) = if bits == 64 { (52, 11) } else { (23, 8) };
        self.float_to_integer_reg(bits, 1, src);
        self.extract(1, 1, start, width);
        self.branch_zero(1, true)
    }

    /// The fused branch reads FCMP directly. Only a zero exponent can
    /// require a correction for DAZ or a denormal-operand exception.
    /// The exponent tests preserve the host comparison flags.
    pub(super) fn check_float_branch(&mut self, c: crate::simd::Comparison) {
        use super::Machine;
        let reg = |slot| u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
        let (x, y) = (reg(c.x), reg(c.y.unwrap()));
        let left = self.tiny(c.bits, x);
        let right = self.tiny(c.bits, y);
        let normal = self.jump(false);
        self.bind(left);
        self.bind(right);
        let slow = self.jump(false);
        self.bind(normal);
        let resume = self.code.len();
        self.sse_comparison(c.bits, c.signaling, x, y);
        self.finish_numeric(slow, resume);
    }
}
