//! Bit operations and conditional execution.

use super::*;

impl X86 {
    pub(in crate::emit::x86) fn population(&mut self, hardware: bool) {
        if hardware {
            self.bytes(&[0xf3, 0x48, 0x0f, 0xb8, 0xc0]);
            return;
        }
        // Parallel counts in pairs, nibbles and bytes. RDX can hold
        // an allocated temporary in a unit with cached guest locals.
        self.push(2);
        for (shift, mask) in [
            (1, 0x5555_5555_5555_5555),
            (2, 0x3333_3333_3333_3333),
            (4, 0x0f0f_0f0f_0f0f_0f0f),
        ] {
            self.materialize(2, Place::Immediate(mask));
            self.mov(1, 0);
            self.bytes(&[0x48, 0xc1, 0xe9, shift]); // SHR RCX
            if shift != 4 {
                self.binary(0x21, 1, 2);
            }
            if shift == 2 {
                self.binary(0x21, 0, 2);
            }
            self.binary(if shift == 1 { 0x29 } else { 0x01 }, 0, 1);
            if shift == 4 {
                self.binary(0x21, 0, 2);
            }
        }
        self.materialize(1, Place::Immediate(0x0101_0101_0101_0101));
        self.bytes(&[0x48, 0x0f, 0xaf, 0xc1, 0x48, 0xc1, 0xe8, 56]); // IMUL; SHR
        self.pop(2);
    }

    pub(in crate::emit::x86) fn crc(&mut self, bits: u8, castagnoli: bool, hardware: bool) {
        if hardware && castagnoli {
            if bits == 16 {
                self.code.push(0x66);
            }
            self.code.push(0xf2);
            if bits == 64 {
                self.code.push(0x48);
            }
            self.bytes(&[0x0f, 0x38, 0xf0 | u8::from(bits != 8), 0xc1]);
            return;
        }
        let polynomial = crate::ir::polynomial(castagnoli);
        for n in 0..bits / 8 {
            if n != 0 {
                self.bytes(&[0x48, 0xc1, 0xe9, 8]); // SHR RCX,8
            }
            self.bytes(&[0x30, 0xc8]); // XOR AL,CL
            for _ in 0..8 {
                self.bytes(&[0xd1, 0xe8, 0x73, 5, 0x35]); // SHR EAX,1 and skip XOR if CF is clear
                self.bytes(&polynomial.to_le_bytes());
            }
        }
    }

    pub(in crate::emit::x86) fn not_equal_accumulator(&mut self) {
        self.bytes(&[0x0f, 0x95, 0xc0, 0x0f, 0xb6, 0xc0]); // SETNE AL, MOVZX EAX,AL
    }

    /// BT r/m64,imm8 leaves the selected bit in carry.
    pub(in crate::emit::x86) fn test_bit(&mut self, slot: u8, bit: u8) {
        if let Some(r) = self.reg(Place::State(slot)) {
            self.bytes(&[0x48 | r >> 3, 0x0f, 0xba, 0xe0 | (r & 7)]);
        } else {
            self.bytes(&[0x48, 0x0f, 0xba, 0xa7]);
            self.bytes(&(u32::from(slot) * 8).to_le_bytes());
        }
        self.code.push(bit);
    }

    pub(in crate::emit::x86) fn flag_literal(&mut self, slot: u8, bit: u8) {
        self.bytes(&[0xc6, 0x87]);
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
        self.code.push(bit);
    }

    /// MOVK updates one 16-bit field. Rotate a pinned register to put
    /// the selected halfword in the low position for MOV r16,imm16.
    pub(in crate::emit::x86) fn insert_word(&mut self, slot: u8, bits: u8, shift: u8, value: u16) {
        if let Some(r) = self.reg(Place::State(slot)) {
            if shift != 0 {
                self.width_prefix(bits, 0, r);
                self.bytes(&[0xc1, 0xc8 | (r & 7), shift]);
            }
            self.code.push(0x66);
            if r >= 8 {
                self.code.push(0x41);
            }
            self.code.push(0xb8 | (r & 7));
            self.bytes(&value.to_le_bytes());
            if shift != 0 {
                self.width_prefix(bits, 0, r);
                self.bytes(&[0xc1, 0xc0 | (r & 7), shift]);
            } else if bits == 32 {
                self.width_prefix(32, r, r);
                self.bytes(&[0x89, 0xc0 | (r & 7) << 3 | (r & 7)]);
            }
        } else {
            let base = u32::from(slot) * 8;
            self.bytes(&[0x66, 0xc7, 0x87]);
            self.bytes(&(base + u32::from(shift / 8)).to_le_bytes());
            self.bytes(&value.to_le_bytes());
            if bits == 32 {
                self.bytes(&[0xc7, 0x87]);
                self.bytes(&(base + 4).to_le_bytes());
                self.bytes(&[0; 4]);
            }
        }
    }

    /// Branch to the fallback NZCV literal when a CCMP or CCMN
    /// predicate is false. The four flag homes contain zero or one.
    pub(in crate::emit::x86) fn skip_unless_arm_condition(
        &mut self,
        condition: u8,
    ) -> Option<usize> {
        const JE: u8 = 4;
        const JNE: u8 = 5;
        const JBE: u8 = 6;
        let skip = match condition >> 1 {
            group @ 0..=3 => {
                let slot = [crate::Z, crate::C, crate::N, crate::V][usize::from(group)];
                assert!(self.immediate(7, Place::State(slot), 0, 32));
                JE
            }
            4 => {
                // C > Z is equivalent to C && !Z.
                self.materialize(0, Place::State(crate::C));
                self.binary_source(0x3b, 32, 0, Place::State(crate::Z));
                JBE
            }
            group @ (5 | 6) => {
                self.materialize(0, Place::State(crate::N));
                self.binary_source(0x33, 32, 0, Place::State(crate::V));
                if group == 6 {
                    self.binary_source(0x0b, 32, 0, Place::State(crate::Z));
                }
                JNE
            }
            _ => return None,
        };
        Some(self.assemble_condition(Some(skip ^ (condition & 1))))
    }
}
