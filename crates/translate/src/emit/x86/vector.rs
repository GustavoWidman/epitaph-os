//! RAX carries the guest address. The guest and State can both be
//! unaligned, so use MOVDQU for each complete transfer.

use super::X86;

impl X86 {
    pub(super) fn transfer_vector(&mut self, slot: u8, load: bool) {
        if load {
            self.bytes(&[0xf3, 0x0f, 0x6f, 0x00]);
            self.movdqu(false, 0, slot);
        } else {
            self.movdqu(true, 0, slot);
            self.bytes(&[0xf3, 0x0f, 0x7f, 0x00]);
        }
    }
}

impl X86 {
    fn scalar_home(&mut self, bits: u8, op: u8, slot: u8) {
        self.bytes(&[if bits == 64 { 0xf2 } else { 0xf3 }, 0x0f, op, 0x87]);
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
    }

    pub(super) fn scalar_number(&mut self, s: crate::simd::Scalar) -> Option<usize> {
        use super::Machine;
        use crate::simd::Float::*;
        if self.1.is_none() || s.guest != crate::Arch::Arm {
            return None;
        }
        let op = match s.op {
            Add => 0x58,
            Mul => 0x59,
            Sub => 0x5c,
            Div => 0x5e,
        };
        // A scalar memory load clears the other lanes, as required by A64.
        self.scalar_home(s.bits, 0x10, s.x);
        self.scalar_home(s.bits, op, s.y);
        if s.bits == 64 {
            self.0.push(0x66);
        }
        self.bytes(&[0x0f, 0x2e, 0xc0]); // UCOMIS[S/D] XMM0,XMM0
        let unordered = self.condition(Some(10));
        self.movdqu(false, 0, s.dst);
        let done = self.jump(false);
        self.patch(unordered, self.0.len());
        Some(done)
    }
}

impl X86 {
    /// Reverse the inputs so that above means Arm LT. BE then includes
    /// unordered, and Z needs to exclude the unordered case explicitly.
    pub(super) fn compare_scalar(&mut self, c: crate::simd::Comparison) {
        if let Some(y) = c.y {
            self.scalar_home(c.bits, 0x10, y);
        } else {
            self.bytes(&[0x66, 0x0f, 0xef, 0xc0]); // PXOR XMM0,XMM0
        }
        if c.bits == 64 {
            self.0.push(0x66);
        }
        self.bytes(&[0x0f, 0x2e, 0x87]);
        self.bytes(&(u32::from(c.x) * 8).to_le_bytes());
        for (slot, cc) in [(crate::N, 7), (crate::C, 6), (crate::V, 10)] {
            self.bytes(&[0x0f, 0x90 | cc, 0x87]);
            self.bytes(&(u32::from(slot) * 8).to_le_bytes())
        }
        self.bytes(&[0x0f, 0x94, 0xc0, 0x0f, 0x9b, 0xc1]); // SETE AL, SETNP CL
        self.bytes(&[0x20, 0xc8, 0x88, 0x87]); // AND AL,CL, MOV [RDI+Z],AL
        self.bytes(&(u32::from(crate::Z) * 8).to_le_bytes());
    }
}
