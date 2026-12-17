//! Register-only Advanced SIMD operations. Load both sources before
//! writing the result, including when the table and destination overlap.

use super::{Machine, X86};
use crate::VECTOR;

fn slot(word: u32, shift: u8) -> u8 {
    VECTOR + 2 * ((word >> shift) & 31) as u8
}

impl X86 {
    fn packed_reg(&mut self, op: u8, dst: u8, src: u8) {
        self.code.extend([0x66, 0x0f, op, 0xc0 | dst << 3 | src]);
    }

    fn repeat_byte(&mut self, reg: u8, value: u8) {
        self.code.push(0xb8); // MOV EAX,imm32
        self.code.extend([value; 4]);
        self.code.extend([0x66, 0x0f, 0x6e, 0xc0 | reg << 3]); // MOVD
        self.code
            .extend([0x66, 0x0f, 0x70, 0xc0 | reg << 3 | reg, 0]); // PSHUFD
    }

    fn word_shift(&mut self, reg: u8, left: bool, count: u8) {
        self.code.extend([
            0x66,
            0x0f,
            0x71,
            if left { 0xf0 } else { 0xd0 } | reg,
            count,
        ]);
    }

    fn byte_pairs(&mut self, reg: u8, odd: bool) {
        if !odd {
            self.word_shift(reg, true, 8);
        }
        self.word_shift(reg, false, 8);
    }

    pub(super) fn neon(&mut self, w: u32, ssse3: bool) -> bool {
        let (x, y) = (slot(w, 5), slot(w, 16));
        let size = ((w >> 22) & 3) as usize;
        let high = w & 0x4000 != 0;
        match w & 0xffe0fc00 {
            _ if w & 0xff3ffc00 == 0x4e209800 && size < 3 => {
                // CMEQ #0
                self.movdqu(true, 0, x);
                self.packed_reg(0xef, 1, 1);
                self.packed_reg(0x74 + size as u8, 0, 1);
            }
            0x6e20a400 => {
                // UMAXP.16B
                for (r, source) in [(0, x), (1, y)] {
                    self.movdqu(true, r, source);
                    self.packed_reg(0x6f, 2, r);
                    self.word_shift(2, false, 8);
                    self.packed_reg(0xde, r, 2); // PMAXUB
                    self.byte_pairs(r, false);
                }
                self.packed_reg(0x67, 0, 1); // PACKUSWB
            }
            _ if w & 0xfffffc00 == 0x6e30a800 => {
                // UMAXV.16B
                self.movdqu(true, 0, x);
                for shift in [8, 4, 2, 1] {
                    self.packed_reg(0x6f, 1, 0);
                    self.code.extend([0x66, 0x0f, 0x73, 0xd9, shift]); // PSRLDQ
                    self.packed_reg(0xde, 0, 1);
                }
                self.code
                    .extend([0x66, 0x0f, 0x73, 0xf8, 15, 0x66, 0x0f, 0x73, 0xd8, 15]);
            }
            _ if w & 0xfff8fc00 == 0x0f088400 => {
                // SHRN.8B
                self.movdqu(true, 0, x);
                self.word_shift(0, false, 16 - ((w >> 16) & 15) as u8);
                self.byte_pairs(0, false);
                self.packed_reg(0xef, 1, 1);
                self.packed_reg(0x67, 0, 1);
            }
            _ if w & 0xbfe09c00 == 0x0e000000 && ssse3 => {
                // TBL. Each table contributes only its own 16 bytes.
                // Shift the origin modulo 256 before saturating. Adding
                // 112 preserves the low nibble below 16 and sets PSHUFB's
                // zero bit for every out-of-range index.
                let tables = 1 + ((w >> 13) & 3) as u8;
                self.movdqu(true, 1, y);
                self.repeat_byte(2, 0x70);
                if tables > 1 {
                    self.repeat_byte(3, 0x10);
                }
                for table in 0..tables {
                    if table > 0 {
                        self.packed_reg(0xf8, 1, 3); // PSUBB
                    }
                    let result = if table == 0 { 0 } else { 4 };
                    self.movdqu(true, result, VECTOR + (x - VECTOR + table * 2) % 64);
                    self.packed_reg(0x6f, 5, 1);
                    self.packed_reg(0xdc, 5, 2); // PADDUSB
                    self.code.extend([0x66, 0x0f, 0x38, 0, 0xc5 | result << 3]);
                    if table > 0 {
                        self.packed_reg(0xeb, 0, result); // POR
                    }
                }
                if w & (1 << 30) == 0 {
                    self.code.extend([0xf3, 0x0f, 0x7e, 0xc0]); // MOVQ XMM0,XMM0
                }
            }
            _ if w & 0xff20bc00 == 0x4e003800 => {
                // ZIP1/2
                self.movdqu(true, 0, x);
                self.movdqu(true, 1, y);
                let op = if high {
                    [0x68, 0x69, 0x6a, 0x6d]
                } else {
                    [0x60, 0x61, 0x62, 0x6c]
                };
                self.packed_reg(op[size], 0, 1);
            }
            _ if w & 0xff20bc00 == 0x4e001800 => {
                // UZP1/2
                self.movdqu(true, 0, x);
                self.movdqu(true, 1, y);
                match size {
                    0 => {
                        self.byte_pairs(0, high);
                        self.byte_pairs(1, high);
                        self.packed_reg(0x67, 0, 1);
                    }
                    1 => {
                        for r in [0, 1] {
                            if !high {
                                self.code.extend([0x66, 0x0f, 0x72, 0xf0 | r, 16]);
                            }
                            self.code.extend([0x66, 0x0f, 0x72, 0xe0 | r, 16]); // PSRAD
                        }
                        self.packed_reg(0x6b, 0, 1); // PACKSSDW
                    }
                    2 => self
                        .code
                        .extend([0x0f, 0xc6, 0xc1, if high { 0xdd } else { 0x88 }]),
                    _ => self.packed_reg(if high { 0x6d } else { 0x6c }, 0, 1),
                }
            }
            0x2e20c000 | 0x6e20c000 => {
                // UMULL/UMULL2.8H
                self.movdqu(true, 0, x);
                self.movdqu(true, 1, y);
                self.packed_reg(0xef, 2, 2);
                for r in [0, 1] {
                    self.packed_reg(if w & (1 << 30) == 0 { 0x60 } else { 0x68 }, r, 2);
                }
                self.packed_reg(0xd5, 0, 1);
            }
            _ => return false,
        }
        self.movdqu(false, 0, slot(w, 0));
        true
    }

    pub(super) fn neon_number(&mut self, w: u32) -> Option<usize> {
        self.epilogue?;
        let op = match w & 0xffa0fc00 {
            0x4e20d400 => 0x58, // FADD
            0x4ea0d400 => 0x5c, // FSUB
            0x6e20dc00 => 0x59, // FMUL
            0x6e20fc00 => 0x5e, // FDIV
            _ => return None,
        };
        let flush = self.flush_enabled();
        self.movdqu(true, 0, slot(w, 5));
        self.movdqu(true, 1, slot(w, 16));
        let double = w & (1 << 22) != 0;
        if double {
            self.code.push(0x66);
        }
        self.code.extend([0x0f, op, 0xc1]);
        // Quiet unordered compare selects the per-lane NaN rules.
        self.packed_reg(0x6f, 1, 0);
        if double {
            self.code.push(0x66);
        }
        self.code
            .extend([0x0f, 0xc2, 0xc9, 3, 0x0f, 0x50, 0xc1, 0x85, 0xc0]);
        let unordered = self.condition(Some(5));
        let boundary = matches!(op, 0x59 | 0x5e).then(|| self.boundary_lanes(double));
        self.movdqu(false, 0, slot(w, 0));
        let done = self.jump(false);
        if let Some(at) = boundary {
            self.patch(at, self.code.len());
        }
        self.patch(unordered, self.code.len());
        self.patch(flush, self.code.len());
        Some(done)
    }
}
