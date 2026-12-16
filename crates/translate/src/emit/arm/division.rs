//! Divide with a single 64-bit instruction when the quotient fits.
//! X1 holds the divisor, X2 the dividend and X3 the quotient. All
//! checks preserve NZCV and neither guest register changes on failure.

use super::Arm;
use crate::Division;
use alloc::vec::Vec;

const AX: u32 = 6;
const DX: u32 = 8;

impl Arm {
    fn extend_low(&mut self, dst: u32, src: u32, bits: u8, signed: bool) {
        let base = if signed { 0x93400000 } else { 0xd3400000 };
        self.word(base | (u32::from(bits - 1) << 10) | src << 5 | dst);
    }

    pub(super) fn insert_bits(&mut self, dst: u32, src: u32, at: u8, bits: u8) {
        let rotate = u32::from((64 - at) & 63);
        self.word(0xb3400000 | rotate << 16 | u32::from(bits - 1) << 10 | src << 5 | dst);
    }

    fn quotient(&mut self, signed: bool, numerator: u32) {
        let op = if signed { 0x9ac10c03 } else { 0x9ac10803 };
        self.word(op | numerator << 5);
    }

    fn remainder(&mut self, dst: u32, numerator: u32, wide: bool) {
        // MSUB Rd,R3,R1,Ra
        self.word((u32::from(wide) << 31) | 0x1b018060 | numerator << 10 | dst);
    }

    pub(super) fn integer_division(
        &mut self,
        Division { bits, signed, .. }: Division,
    ) -> Vec<usize> {
        let mut slow = Vec::new();
        slow.push(self.branch_zero(1, true));
        if bits == 64 {
            if signed {
                self.word(0xca86fd04); // EOR X4,X8,X6,ASR #63
                slow.push(self.branch_zero(4, false));
                // SDIV wraps MIN / -1 to MIN. No other sign-extended
                // numerator can produce a signed overflow.
                self.word(0x91000424); // ADD X4,X1,#1
                let ordinary = self.branch_zero(4, false);
                self.word(0xd24100c4); // EOR X4,X6,#1<<63
                slow.push(self.branch_zero(4, true));
                self.bind(ordinary);
            } else {
                slow.push(self.branch_zero(DX, false));
            }
            self.quotient(signed, AX);
            self.remainder(DX, AX, true);
            self.mov(AX, 3);
            return slow;
        }
        if signed {
            self.extend_low(1, 1, bits, true);
        }
        if bits == 8 {
            self.extend_low(2, AX, 16, signed);
        } else {
            self.extend_low(2, AX, bits, false);
            self.insert_bits(2, DX, bits, bits);
            if bits == 16 && signed {
                self.extend_low(2, 2, 32, true);
            }
        }
        self.quotient(signed, 2);
        self.extend_low(4, 3, bits, signed);
        self.word(0xca030084); // EOR X4,X4,X3
        slow.push(self.branch_zero(4, false));
        if bits == 32 {
            self.remainder(DX, 2, false);
            self.word(0x2a0303e6); // MOV W6,W3
        } else {
            self.remainder(4, 2, false);
            self.insert_bits(AX, 3, 0, bits);
            if bits == 8 {
                self.insert_bits(AX, 4, 8, bits);
            } else {
                self.insert_bits(DX, 4, 0, bits);
            }
        }
        slow
    }
}
