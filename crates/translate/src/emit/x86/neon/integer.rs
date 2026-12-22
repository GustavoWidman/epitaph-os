//! SSE2 forms of the integer operations that codecs run in inner loops:
//! absolute differences, halving additions, saturating additions and
//! narrows, and widening products. The portable steps define them.

use super::slot;
use crate::emit::x86::X86;
use crate::{FPSR, VECTOR};

const ZERO: u8 = 0xef; // PXOR
const AND: u8 = 0xdb;
const ANDN: u8 = 0xdf;
const OR: u8 = 0xeb;
const COPY: u8 = 0x6f; // MOVDQA

/// The opcode for lanes of 8, 16 or 32 bits.
fn by_size(opcodes: [u8; 3], size: u32) -> u8 {
    opcodes[size as usize]
}

const ADD: [u8; 3] = [0xfc, 0xfd, 0xfe];
const SUB: [u8; 3] = [0xf8, 0xf9, 0xfa];
const EQUAL: [u8; 3] = [0x74, 0x75, 0x76];
const LOW: [u8; 3] = [0x60, 0x61, 0x62];

impl X86 {
    fn copy(&mut self, dst: u8, src: u8) {
        self.packed_reg(COPY, dst, src);
    }

    /// Fill a register with one lane, repeated.
    fn repeat(&mut self, reg: u8, lane: u32) {
        self.code.push(0xb8); // MOV EAX,imm32
        self.code.extend(lane.to_le_bytes());
        self.code.extend([0x66, 0x0f, 0x6e, 0xc0 | reg << 3]); // MOVD
        self.code
            .extend([0x66, 0x0f, 0x70, 0xc0 | reg << 3 | reg, 0]); // PSHUFD
    }

    /// The sign bit of each lane.
    fn signs(&mut self, reg: u8, size: u32) {
        self.repeat(reg, [0x8080_8080, 0x8000_8000, 0x8000_0000][size as usize]);
    }

    /// Shift lanes of 16, 32 or 64 bits. `how` is the ModRM extension.
    fn shift(&mut self, lanes: u8, how: u8, reg: u8, count: u8) {
        self.code
            .extend([0x66, 0x0f, lanes, 0xc0 | how << 3 | reg, count]);
    }

    /// PSRLDQ by eight bytes moves the high half down.
    fn high_half(&mut self, reg: u8) {
        self.code.extend([0x66, 0x0f, 0x73, 0xd8 | reg, 8]);
    }

    /// Write XMM0 to Vd, clearing the upper half of a 64-bit form.
    fn finish(&mut self, w: u32, wide: bool) {
        if !wide {
            self.code.extend([0xf3, 0x0f, 0x7e, 0xc0]); // MOVQ XMM0,XMM0
        }
        self.movdqu(false, 0, slot(w, 0));
    }

    /// Set FPSR.QC unless the lanes of two registers are equal. Only the
    /// low half counts for a 64-bit form.
    fn saturation(&mut self, a: u8, b: u8, size: u32, wide: bool) {
        self.packed_reg(by_size(EQUAL, size), a, b);
        self.code.extend([0x66, 0x0f, 0xd7, 0xc0 | a]); // PMOVMSKB EAX
        if !wide {
            self.code.extend([0x0d, 0x00, 0xff, 0x00, 0x00]); // OR EAX,0xff00
        }
        self.code.extend([0x3d, 0xff, 0xff, 0x00, 0x00]); // CMP EAX,0xffff
        self.code.extend([0x74, 10]); // JE past the OR
        self.code.extend([0x81, 0x8f]); // OR DWORD [RDI+FPSR],QC
        self.code.extend((u32::from(FPSR) * 8).to_le_bytes());
        self.code.extend((1u32 << 27).to_le_bytes());
    }

    pub(super) fn integer(&mut self, w: u32) -> bool {
        let size = (w >> 22) & 3;
        let unsigned = w & 1 << 29 != 0;
        let wide = w & 1 << 30 != 0;
        // Three registers of one size.
        if w & 0x9f20_0400 == 0x0e20_0400 {
            return match (w >> 11) & 31 {
                opcode @ (0x00 | 0x02 | 0x04) if size < 3 => {
                    self.halving(w, opcode, size, unsigned, wide);
                    true
                }
                opcode @ (0x0e | 0x0f) if size < 3 => {
                    self.load_pair(w);
                    self.difference(size, unsigned);
                    if opcode == 0x0f {
                        self.movdqu(true, 1, slot(w, 0));
                        self.packed_reg(by_size(ADD, size), 0, 1);
                    }
                    self.finish(w, wide);
                    true
                }
                opcode @ (0x01 | 0x05) if size < 2 => {
                    self.saturating(w, opcode == 0x05, size, unsigned, wide);
                    true
                }
                _ => false,
            };
        }
        // Three registers of two sizes, and by element.
        let by_element = w & 0x9f00_0400 == 0x0f00_0000;
        if by_element || w & 0x9f20_0c00 == 0x0e20_0000 {
            return match (by_element, (w >> 12) & 15) {
                (false, opcode @ (5 | 7)) if size < 3 => {
                    self.long_difference(w, opcode == 5, size, unsigned, wide);
                    true
                }
                (false, opcode @ (8 | 10 | 12)) if size < 3 => {
                    self.load_pair(w);
                    let subtract = (opcode != 12).then_some(opcode == 10);
                    self.long_product(w, subtract, size, unsigned, wide);
                    true
                }
                (true, opcode @ (2 | 6 | 10)) if size == 1 || size == 2 => {
                    self.load_element(w, size);
                    let subtract = (opcode != 10).then_some(opcode == 6);
                    self.long_product(w, subtract, size, unsigned, wide);
                    true
                }
                _ => false,
            };
        }
        // Vector narrows with saturation.
        let narrow = match w & 0xbf3f_fc00 {
            0x0e21_4800 => (true, true),
            0x2e21_4800 => (false, false),
            0x2e21_2800 => (true, false),
            _ => return false,
        };
        if size > 1 {
            return false;
        }
        self.narrowing(w, narrow, size, wide);
        true
    }

    fn load_pair(&mut self, w: u32) {
        self.movdqu(true, 0, slot(w, 5));
        self.movdqu(true, 1, slot(w, 16));
    }

    /// |XMM0 - XMM1| into XMM0, using XMM2 and XMM3.
    fn difference(&mut self, size: u32, unsigned: bool) {
        if size == 2 {
            // Negate the difference where the second lane is greater.
            self.copy(2, 1);
            self.copy(3, 0);
            if unsigned {
                self.signs(4, size);
                self.packed_reg(ZERO, 2, 4);
                self.packed_reg(ZERO, 3, 4);
            }
            self.packed_reg(0x66, 2, 3); // PCMPGTD
            self.packed_reg(by_size(SUB, size), 0, 1);
            self.packed_reg(ZERO, 0, 2);
            self.packed_reg(by_size(SUB, size), 0, 2);
            return;
        }
        // Flipping the signs keeps both the order and the distances.
        if !unsigned {
            self.signs(2, size);
            self.packed_reg(ZERO, 0, 2);
            self.packed_reg(ZERO, 1, 2);
        }
        // One of the two saturating differences is zero.
        let subtract = [0xd8, 0xd9][size as usize]; // PSUBUS
        self.copy(2, 1);
        self.packed_reg(subtract, 2, 0);
        self.packed_reg(subtract, 0, 1);
        self.packed_reg(OR, 0, 2);
    }

    /// Half of each 32-bit lane, rounded down.
    fn halve(&mut self, reg: u8, unsigned: bool) {
        let how = if unsigned { 2 } else { 4 }; // PSRLD or PSRAD
        self.shift(0x72, how, reg, 1);
    }

    fn halving(&mut self, w: u32, opcode: u32, size: u32, unsigned: bool, wide: bool) {
        self.load_pair(w);
        if size < 2 {
            let average = [0xe0, 0xe3][size as usize]; // PAVG rounds up.
            if !unsigned {
                self.signs(3, size);
                self.packed_reg(ZERO, 0, 3);
                self.packed_reg(ZERO, 1, 3);
            }
            match opcode {
                0x04 => {
                    // avg(a, !b) is half of a - b, plus half a lane.
                    self.packed_reg(0x76, 2, 2); // PCMPEQD
                    self.packed_reg(ZERO, 1, 2);
                    self.packed_reg(average, 0, 1);
                    self.signs(2, size);
                    self.packed_reg(ZERO, 0, 2);
                }
                _ => {
                    self.copy(2, 0);
                    self.packed_reg(average, 0, 1);
                    if opcode == 0x00 {
                        // Take back the round where the sum is odd.
                        self.packed_reg(ZERO, 2, 1);
                        self.repeat(4, [0x0101_0101, 0x0001_0001][size as usize]);
                        self.packed_reg(AND, 2, 4);
                        self.packed_reg(by_size(SUB, size), 0, 2);
                    }
                    if !unsigned {
                        self.packed_reg(ZERO, 0, 3);
                    }
                }
            }
        } else if opcode == 0x04 {
            // a/2 - b/2 less a borrow from the low bits.
            self.copy(2, 0);
            self.packed_reg(ANDN, 2, 1);
            self.repeat(3, 1);
            self.packed_reg(AND, 2, 3);
            self.halve(0, unsigned);
            self.halve(1, unsigned);
            self.packed_reg(by_size(SUB, size), 0, 1);
            self.packed_reg(by_size(SUB, size), 0, 2);
        } else {
            // a + b is (a & b) * 2 + (a ^ b), or (a | b) * 2 - (a ^ b).
            self.copy(2, 0);
            self.packed_reg(ZERO, 2, 1);
            self.halve(2, unsigned);
            let (both, then) = if opcode == 0x00 {
                (AND, ADD)
            } else {
                (OR, SUB)
            };
            self.packed_reg(both, 0, 1);
            self.packed_reg(by_size(then, size), 0, 2);
        }
        self.finish(w, wide);
    }

    fn saturating(&mut self, w: u32, subtract: bool, size: u32, unsigned: bool, wide: bool) {
        let opcodes = match (subtract, unsigned) {
            (false, false) => [0xec, 0xed],
            (false, true) => [0xdc, 0xdd],
            (true, false) => [0xe8, 0xe9],
            (true, true) => [0xd8, 0xd9],
        };
        self.load_pair(w);
        self.copy(2, 0);
        self.packed_reg(opcodes[size as usize], 0, 1);
        // The result differs from the wrapped one where it saturates.
        self.packed_reg(by_size(if subtract { SUB } else { ADD }, size), 2, 1);
        self.saturation(2, 0, size, wide);
        self.finish(w, wide);
    }

    fn long_difference(&mut self, w: u32, accumulate: bool, size: u32, unsigned: bool, high: bool) {
        self.load_pair(w);
        if high {
            self.high_half(0);
            self.high_half(1);
        }
        self.difference(size, unsigned);
        // The distance of two lanes is unsigned and fits their width.
        self.packed_reg(ZERO, 1, 1);
        self.packed_reg(by_size(LOW, size), 0, 1);
        if accumulate {
            self.movdqu(true, 1, slot(w, 0));
            let add = by_size([0xfd, 0xfe, 0xd4], size);
            self.packed_reg(add, 0, 1);
        }
        self.finish(w, true);
    }

    /// Vn in XMM0 and the named element of Vm in every lane of XMM1.
    fn load_element(&mut self, w: u32, size: u32) {
        let high = (w >> 11) & 1;
        let (register, index) = if size == 1 {
            ((w >> 16) & 15, high << 2 | ((w >> 20) & 3))
        } else {
            ((w >> 16) & 31, high << 1 | ((w >> 21) & 1))
        };
        self.movdqu(true, 0, slot(w, 5));
        self.movdqu(true, 1, VECTOR + 2 * register as u8);
        if size == 1 {
            // PSRLDQ to the element, then spread it.
            self.code.extend([0x66, 0x0f, 0x73, 0xd9, 2 * index as u8]);
            self.code.extend([0xf2, 0x0f, 0x70, 0xc9, 0]); // PSHUFLW
            self.code.extend([0x66, 0x0f, 0x6c, 0xc9]); // PUNPCKLQDQ
        } else {
            self.code
                .extend([0x66, 0x0f, 0x70, 0xc9, 0x55 * index as u8]); // PSHUFD
        }
    }

    /// The products of one half of XMM0 and XMM1, twice as wide.
    /// `subtract` says whether to add them to Vd or take them from it.
    fn long_product(
        &mut self,
        w: u32,
        subtract: Option<bool>,
        size: u32,
        unsigned: bool,
        high: bool,
    ) {
        if high {
            self.high_half(0);
            // An element already fills both halves.
            if w & 1 << 24 == 0 {
                self.high_half(1);
            }
        }
        match size {
            0 => {
                for reg in [0, 1] {
                    if unsigned {
                        self.packed_reg(ZERO, 2, 2);
                        self.packed_reg(0x60, reg, 2); // PUNPCKLBW
                    } else {
                        self.packed_reg(0x60, reg, reg);
                        self.shift(0x71, 4, reg, 8); // PSRAW
                    }
                }
                self.packed_reg(0xd5, 0, 1); // PMULLW
            }
            1 => {
                self.copy(2, 0);
                self.packed_reg(if unsigned { 0xe4 } else { 0xe5 }, 2, 1);
                self.packed_reg(0xd5, 0, 1);
                self.packed_reg(0x61, 0, 2); // PUNPCKLWD
            }
            _ => {
                // PMULUDQ reads lanes zero and two.
                for reg in [0, 1] {
                    self.code
                        .extend([0x66, 0x0f, 0x70, 0xc0 | reg << 3 | reg, 0x50]);
                    // PSHUFD
                }
                if !unsigned {
                    // Each negative factor adds the other to the high half.
                    for (sign, other, out) in [(0, 1, 2), (1, 0, 3)] {
                        self.copy(out, sign);
                        self.shift(0x72, 4, out, 31); // PSRAD
                        self.packed_reg(AND, out, other);
                    }
                    self.packed_reg(by_size(ADD, 2), 2, 3);
                    self.shift(0x73, 6, 2, 32); // PSLLQ
                }
                self.packed_reg(0xf4, 0, 1); // PMULUDQ
                if !unsigned {
                    self.packed_reg(0xfb, 0, 2); // PSUBQ
                }
            }
        }
        if let Some(subtract) = subtract {
            // PADD or PSUB at the width of the destination.
            let ops = if subtract {
                [0xf9, 0xfa, 0xfb]
            } else {
                [0xfd, 0xfe, 0xd4]
            };
            let op = by_size(ops, size);
            self.movdqu(true, 1, slot(w, 0));
            self.packed_reg(op, 1, 0);
            self.copy(0, 1);
        }
        self.finish(w, true);
    }

    fn narrowing(&mut self, w: u32, (signed, signed_lane): (bool, bool), size: u32, high: bool) {
        self.movdqu(true, 0, slot(w, 5));
        self.copy(3, 0);
        match (signed, signed_lane, size) {
            (true, true, 0) => self.packed_reg(0x63, 0, 0), // PACKSSWB
            (true, true, _) => self.packed_reg(0x6b, 0, 0), // PACKSSDW
            (true, false, 0) => self.packed_reg(0x67, 0, 0), // PACKUSWB
            (_, _, 0) => {
                // Take the excess over 255 away before packing.
                self.repeat(1, 0x00ff_00ff);
                self.copy(2, 0);
                self.packed_reg(0xd9, 2, 1); // PSUBUSW
                self.packed_reg(by_size(SUB, 1), 0, 2);
                self.packed_reg(0x67, 0, 0);
            }
            _ => {
                if signed {
                    // Negative lanes become zero.
                    self.copy(1, 0);
                    self.shift(0x72, 4, 1, 31);
                    self.packed_reg(ANDN, 1, 0);
                    self.copy(0, 1);
                    // Saturate what is above 16 bits to all ones.
                    self.copy(1, 0);
                    self.repeat(2, 0xffff);
                    self.packed_reg(0x66, 1, 2); // PCMPGTD
                    self.packed_reg(OR, 0, 1);
                } else {
                    self.copy(1, 0);
                    self.shift(0x72, 2, 1, 16); // PSRLD
                    self.packed_reg(ZERO, 2, 2);
                    self.packed_reg(0x76, 1, 2); // PCMPEQD
                    self.packed_reg(0x76, 2, 2);
                    self.packed_reg(ANDN, 1, 2);
                    self.packed_reg(OR, 0, 1);
                }
                self.repeat(2, 0xffff);
                self.packed_reg(AND, 0, 2);
                // PACKSSDW saturates signed lanes, so move the range down.
                self.repeat(2, 0x8000);
                self.packed_reg(by_size(SUB, 2), 0, 2);
                self.packed_reg(0x6b, 0, 0);
                self.signs(2, 1);
                self.packed_reg(ZERO, 0, 2);
            }
        }
        // Widening the result gives back a lane that did not saturate.
        self.copy(2, 0);
        if signed_lane {
            self.packed_reg(by_size(LOW, size), 2, 2);
            self.shift(0x71 + size as u8, 4, 2, 8 << size);
        } else {
            self.packed_reg(ZERO, 1, 1);
            self.packed_reg(by_size(LOW, size), 2, 1);
        }
        self.saturation(2, 3, size + 1, true);
        if high {
            self.movdqu(true, 1, slot(w, 0));
            self.code.extend([0x66, 0x0f, 0x6c, 0xc8]); // PUNPCKLQDQ XMM1,XMM0
            self.copy(0, 1);
        }
        self.finish(w, high);
    }
}
