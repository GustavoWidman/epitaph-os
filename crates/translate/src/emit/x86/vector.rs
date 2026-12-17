//! RAX carries the guest address. The guest and State can both be
//! unaligned, so use MOVDQU for each complete transfer.

use super::X86;

impl X86 {
    pub(super) fn transfer_vector(&mut self, slot: u8, load: bool) {
        if load {
            self.movdqu_indirect(true);
            self.movdqu(false, 0, slot);
        } else {
            self.movdqu(true, 0, slot);
            self.movdqu_indirect(false);
        }
    }
}

impl X86 {
    pub(super) fn scalar_number(&mut self, s: crate::simd::Scalar) -> Option<usize> {
        use super::Machine;

        if self.epilogue.is_none() || s.guest != crate::Arch::Arm {
            return None;
        }
        let flush = self.flush_enabled();
        // The scalar load zeros the high lanes.
        self.scalar_home(s.bits, None, s.x);
        self.scalar_home(s.bits, Some(s.op), s.y);
        self.unordered_compare(s.bits, None, false);
        let unordered = self.condition(Some(10));
        self.movdqu(false, 0, s.dst);
        let done = self.jump(false);
        self.patch(unordered, self.code.len());
        self.patch(flush, self.code.len());
        Some(done)
    }
}

impl X86 {
    /// Reverse the inputs so that above means Arm LT. BE then includes
    /// unordered, and Z needs to exclude the unordered case explicitly.
    pub(super) fn compare_scalar(&mut self, c: crate::simd::Comparison) {
        if let Some(y) = c.y {
            self.scalar_home(c.bits, None, y);
        } else {
            self.zero_xmm(); // PXOR XMM0,XMM0
        }
        self.unordered_compare(c.bits, Some(c.x), c.signaling);
        for (slot, cc) in [(crate::N, 7), (crate::C, 6), (crate::V, 10)] {
            self.set_condition(slot, cc)
        }
        self.save_ordered_equal(crate::Z)
    }
}
