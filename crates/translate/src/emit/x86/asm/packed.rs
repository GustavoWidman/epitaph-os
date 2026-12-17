//! SSE encodings for register transfers, pairs and arithmetic.

use super::*;

impl X86 {
    pub(in crate::emit::x86) fn movdqu(&mut self, load: bool, xmm: u8, slot: u8) {
        self.bytes(&[
            0xf3,
            0x0f,
            if load { 0x6f } else { 0x7f },
            0x87 | (xmm << 3),
        ]);
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
    }
    pub(in crate::emit::x86) fn sse2(&mut self, v: crate::simd::Vector) {
        use crate::simd::Packed::*;
        let size = v.bits.ilog2() as u8 - 3;
        let (left, right) = if matches!(v.op, Bic) {
            (v.y, v.x)
        } else {
            (v.x, v.y)
        };
        self.movdqu(true, 0, left);
        let opcode = match v.op {
            Sha(op) => {
                use crate::simd::Sha::*;
                // SHA256RNDS2 consumes XMM0 implicitly. Preserve the
                // original state until all three inputs have been read.
                self.movdqu(true, 2, right);
                self.movdqu(true, 1, left);
                if matches!(op, Rounds256) {
                    self.movdqu(true, 0, crate::VECTOR);
                }
                if let Rounds(control) = op {
                    self.bytes(&[0x0f, 0x3a, 0xcc, 0xca, control]);
                } else {
                    let opcode = match op {
                        Next => 0xc8,
                        Message1 => 0xc9,
                        Message2 => 0xca,
                        Rounds256 => 0xcb,
                        Schedule1 => 0xcc,
                        Schedule2 => 0xcd,
                        Rounds(_) => unreachable!(),
                    };
                    self.bytes(&[0x0f, 0x38, opcode, 0xca]);
                }
                return self.movdqu(false, 1, v.dst);
            }
            Aes(op) => {
                use crate::simd::Aes::*;
                self.movdqu(true, 1, right);
                const AESIMC: u8 = 0xdb;
                const AESENC: u8 = 0xdc;
                const AESKEYGENASSIST: u8 = 0xdf;
                match op {
                    Keygen(rc) => self.bytes(&[0x66, 0x0f, 0x3a, AESKEYGENASSIST, 0xc1, rc]),
                    InverseMix => self.bytes(&[0x66, 0x0f, 0x38, AESIMC, 0xc1]),
                    Round { decrypt, last } => {
                        let opcode = AESENC | u8::from(decrypt) << 1 | u8::from(last);
                        self.bytes(&[0x66, 0x0f, 0x38, opcode, 0xc1]);
                    }
                }
                return self.movdqu(false, 0, v.dst);
            }
            Carryless(control) => {
                const PCLMULQDQ: [u8; 5] = [0x66, 0x0f, 0x3a, 0x44, 0xc1];
                self.movdqu(true, 1, right);
                self.bytes(&PCLMULQDQ);
                self.code.push(control);
                return self.movdqu(false, 0, v.dst);
            }
            Copy => return self.movdqu(false, 0, v.dst),
            Or => 0xeb,
            And => 0xdb,
            Xor => 0xef,
            Bic => 0xdf,
            Add if size == 3 => 0xd4,
            Add => 0xfc + size,
            Sub => 0xf8 + size,
            Mul => 0xd5,
            Equal => 0x74 + size,
            Greater => 0x64 + size,
            Min(signed) => 0xda + 16 * u8::from(signed),
            Max(signed) => 0xde + 16 * u8::from(signed),
            SaturatingAdd(signed) => 0xdc + 16 * u8::from(signed) + size,
            SaturatingSub(signed) => 0xd8 + 16 * u8::from(signed) + size,
            Average => 0xe0 + 3 * size,
            Zip(high) if size == 3 => 0x6c + u8::from(high),
            Zip(high) => 0x60 + 8 * u8::from(high) + size,
        };
        self.movdqu(true, 1, right);
        self.bytes(&[0x66, 0x0f, opcode, 0xc1]);
        self.movdqu(false, 0, v.dst);
    }
    pub(in crate::emit::x86) fn signed_to_float(&mut self, bits: u8) {
        self.bytes(&[if bits == 64 { 0xf2 } else { 0xf3 }, 0x48, 0x0f, 0x2a, 0xc0]);
        self.bytes(&[0x66, if bits == 64 { 0x48 } else { 0x40 }, 0x0f, 0x7e, 0xc0])
    }
    pub(in crate::emit::x86) fn float_binary(&mut self, op: crate::simd::Float, bits: u8) {
        use crate::simd::Float::*;
        let rex = if bits == 64 { 0x48 } else { 0x40 };
        self.bytes(&[0x66, rex, 0x0f, 0x6e, 0xc0]);
        self.bytes(&[0x66, rex, 0x0f, 0x6e, 0xc9]);
        let opcode = match op {
            Add => 0x58,
            Sub => 0x5c,
            Mul => 0x59,
            Div => 0x5e,
            Sqrt => 0x51,
        };
        self.bytes(&[if bits == 64 { 0xf2 } else { 0xf3 }, 0x0f, opcode, 0xc1]);
        if !self.sse && matches!(op, Mul | Div) {
            self.arm_tininess(bits, opcode);
        }
        self.bytes(&[0x66, rex, 0x0f, 0x7e, 0xc0])
    }
    pub(in crate::emit::x86) fn movdqu_indirect(&mut self, load: bool) {
        self.bytes(&[0xf3, 0x0f, if load { 0x6f } else { 0x7f }, 0]);
    }
    pub(in crate::emit::x86) fn zero_xmm(&mut self) {
        self.bytes(&[0x66, 0x0f, 0xef, 0xc0]);
    }
    pub(in crate::emit::x86) fn scalar_home(
        &mut self,
        bits: u8,
        op: Option<crate::simd::Float>,
        slot: u8,
    ) {
        use crate::simd::Float::*;
        let opcode = match op {
            None => 0x10,
            Some(Add) => 0x58,
            Some(Mul) => 0x59,
            Some(Sub) => 0x5c,
            Some(Div) => 0x5e,
            Some(Sqrt) => 0x51,
        };
        self.bytes(&[if bits == 64 { 0xf2 } else { 0xf3 }, 0x0f, opcode, 0x87]);
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
    }
    pub(in crate::emit::x86) fn unordered_compare(
        &mut self,
        bits: u8,
        slot: Option<u8>,
        signaling: bool,
    ) {
        if bits == 64 {
            self.code.push(0x66);
        }
        if let Some(slot) = slot {
            self.bytes(&[0x0f, 0x2e | u8::from(signaling), 0x87]);
            self.bytes(&(u32::from(slot) * 8).to_le_bytes());
        } else {
            self.bytes(&[0x0f, 0x2e, 0xc0]);
        }
    }
    pub(in crate::emit::x86) fn save_ordered_equal(&mut self, slot: u8) {
        self.bytes(&[0x0f, 0x94, 0xc0, 0x0f, 0x9b, 0xc1]); // SETE AL, SETNP CL
        self.bytes(&[0x20, 0xc8, 0x88, 0x87]); // AND AL,CL, MOV [RDI+slot],AL
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
    }
    /// MOVD/MOVQ followed by PUNPCKLDQ/PUNPCKLQDQ assembles both
    /// values before the one potentially faulting guest store.
    pub(in crate::emit::x86) fn pack_pair(&mut self, bits: u8, first: u8, second: u8) {
        for (xmm, slot) in [(0, first), (1, second)] {
            self.code.push(0x66);
            if slot == 31 {
                self.bytes(&[0x0f, 0xef, 0xc0 | (xmm << 3) | xmm]);
            } else if let Some(r) = self.reg(Place::State(slot)) {
                self.width_prefix(bits, xmm, r);
                self.bytes(&[0x0f, 0x6e, 0xc0 | (xmm << 3) | (r & 7)]);
            } else {
                self.width_prefix(bits, xmm, 7);
                self.bytes(&[0x0f, 0x6e, 0x87 | (xmm << 3)]);
                self.bytes(&(u32::from(slot) * 8).to_le_bytes());
            }
        }
        self.bytes(&[0x66, 0x0f, if bits == 32 { 0x62 } else { 0x6c }, 0xc1]);
    }

    pub(in crate::emit::x86) fn store_pair(&mut self, bits: u8, base: u8, offset: i32) {
        self.code.push(if bits == 32 { 0x66 } else { 0xf3 });
        self.width_prefix(32, 0, base);
        self.bytes(&[
            0x0f,
            if bits == 32 { 0xd6 } else { 0x7f },
            0x80 | (base & 7),
        ]);
        if base & 7 == 4 {
            self.code.push(0x24);
        }
        self.bytes(&offset.to_le_bytes());
    }
}
