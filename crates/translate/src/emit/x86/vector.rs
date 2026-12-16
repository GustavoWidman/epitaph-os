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
