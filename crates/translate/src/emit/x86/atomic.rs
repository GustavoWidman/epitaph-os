//! Atomic compare-exchange, read-modify-write and pair sequences.

use super::*;

impl X86 {
    /// A locked logical instruction alone would lose the old value.
    /// CMPXCHG gives the next candidate in the accumulator on failure.
    fn logic(&mut self, kind: Atomic, bits: u8) {
        self.bytes(&[0x48, 0x89, 0xc2]); // MOV RDX,RAX
        self.bytes(match bits {
            8 => &[0x0f, 0xb6, 2],
            16 => &[0x0f, 0xb7, 2],
            32 => &[0x8b, 2],
            64 => &[0x48, 0x8b, 2],
            _ => unreachable!(),
        });
        let retry = self.0.len();
        self.bytes(&[0x48, 0x89, 0xc6]); // MOV RSI,RAX
        let opcode = match kind {
            Atomic::And => 0x21,
            Atomic::Or => 0x09,
            Atomic::Xor => 0x31,
            _ => unreachable!(),
        };
        self.bytes(&[0x48, opcode, 0xce, 0xf0]);
        match bits {
            8 => self.0.push(0x40),
            16 => self.0.push(0x66),
            64 => self.0.push(0x48),
            _ => {}
        }
        self.bytes(&[0x0f, 0xb0 | u8::from(bits != 8), 0x32]);
        let back = (self.0.len() + 2 - retry) as u8;
        self.bytes(&[0x75, back.wrapping_neg()])
    }
    pub(super) fn compare_pair(&mut self, bits: u8) {
        self.mov(6, 0); // Keep the effective address in RSI.
        self.push(3);
        for r in [0, 1, 2, 3] {
            self.materialize(r, Place::State(r));
        }
        self.0.push(0xf0);
        if bits == 64 {
            self.0.push(0x48)
        }
        self.bytes(&[0x0f, 0xc7, 0x0e]);
        self.pop(3);
        self.memory(0x89, 0, Place::State(0));
        self.memory(0x89, 2, Place::State(2));
        self.bytes(&[0x0f, 0x94, 0x87]);
        self.bytes(&(u32::from(crate::Z) * 8).to_le_bytes())
    }
    pub(super) fn atomic(&mut self, kind: Atomic, bits: u8) {
        if matches!(kind, Atomic::And | Atomic::Or | Atomic::Xor) {
            self.logic(kind, bits);
            return;
        }
        if let Atomic::Compare(r) = kind {
            self.bytes(&[0x48, 0x89, 0xc2]); // MOV RDX,RAX
            self.memory(0x8b, 0, Place::State(r));
        }
        if !matches!(kind, Atomic::Swap) {
            self.0.push(0xf0)
        }
        match bits {
            16 => self.0.push(0x66),
            64 => self.0.push(0x48),
            _ => {}
        }
        let wide = u8::from(bits != 8);
        match kind {
            Atomic::Add => self.bytes(&[0x0f, 0xc0 | wide, 0x08]),
            Atomic::Swap => self.bytes(&[0x86 | wide, 0x08]),
            Atomic::Compare(_) => self.bytes(&[0x0f, 0xb0 | wide, 0x0a]),
            _ => unreachable!(),
        }
        if !matches!(kind, Atomic::Compare(_)) {
            self.bytes(&[0x48, 0x89, 0xc8])
        }
        match bits {
            8 => self.bytes(&[0x0f, 0xb6, 0xc0]),
            16 => self.bytes(&[0x0f, 0xb7, 0xc0]),
            32 => self.bytes(&[0x89, 0xc0]),
            _ => {}
        }
    }
}
