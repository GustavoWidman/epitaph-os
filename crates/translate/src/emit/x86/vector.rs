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
        let boundary = matches!(s.op, crate::simd::Float::Mul | crate::simd::Float::Div)
            .then(|| self.boundary_lanes(s.bits == 64));
        self.movdqu(false, 0, s.dst);
        let done = self.jump(false);
        if let Some(at) = boundary {
            self.patch(at, self.code.len());
        }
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

impl X86 {
    // VFMADD231 uses the addend as the destination. Load all three
    // values before touching it. Software handles FZ, NaN priority and
    // the tininess boundary where Arm and x86 take different decisions.
    pub(super) fn scalar_fma(&mut self, op: crate::Fma) -> alloc::vec::Vec<usize> {
        use super::Machine;
        use crate::{simd::fused::Operands, VECTOR};
        let Operands::Arm {
            registers: [a, b, c],
            negate,
            subtract,
            element: None,
        } = op.operands
        else {
            unreachable!()
        };
        let flush = self.flush_enabled();
        self.arm_control(true);
        let double = op.bits == 64;
        let prefix = if double { 0xf2 } else { 0xf3 };
        for (xmm, r) in [(0, c), (1, a), (2, b)] {
            self.code.extend([prefix, 0x0f, 0x10, 0x87 | (xmm << 3)]);
            self.code
                .extend((u32::from(VECTOR + 2 * r) * 8).to_le_bytes());
        }
        let opcode = 0xb9 | u8::from(negate) << 2 | u8::from(subtract) << 1;
        self.code
            .extend([0xc4, 0xe2, 0x71 | u8::from(double) << 7, opcode, 0xc2]);
        self.arm_control(false);
        // Integer classification cannot perturb the caller's MXCSR.
        self.code
            .extend([0x66, if double { 0x48 } else { 0x40 }, 0x0f, 0x7e, 0xc0]);
        self.code
            .extend([0x48, 0xc1, 0xe8, if double { 52 } else { 23 }]);
        let mask = if double { 2047u32 } else { 255 };
        self.code.push(0x25);
        self.code.extend(mask.to_le_bytes());
        self.code.extend([0x83, 0xf8, 1]); // CMP EAX,1
        let boundary = self.condition(Some(4));
        self.code.push(0x3d);
        self.code.extend(mask.to_le_bytes());
        let special = self.condition(Some(4));
        self.movdqu(false, 0, VECTOR + 2 * op.dst);
        alloc::vec![flush, boundary, special]
    }
}
