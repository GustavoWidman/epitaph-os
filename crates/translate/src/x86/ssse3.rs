//! SSSE3 operations have the same lane rules on MMX and XMM registers.
//! Horizontal operations consume the concatenated inputs in order.

use super::{Operand, Reader};
use crate::ir::{Alu::*, Builder, Value, Value::*};
use crate::VECTOR;

impl Reader<'_> {
    pub(super) fn ssse3(&mut self, map: u8) -> Option<()> {
        let op = self.byte()?;
        match (map, op) {
            (0x38, 0xc8..=0xcd) if !self.word => return self.sha(op),
            (0x3a, 0xcc) if !self.word => return self.sha_rounds(),
            (0x38, 0xf0 | 0xf1) => return self.movbe(op == 0xf1),
            (0x38, 0..=0x0b | 0x1c..=0x1e) | (0x3a, 0x0f) => {}
            _ if self.word => return self.sse4(map, op),
            _ => return None,
        }
        let (dst, source) = self.modrm(64)?;
        let count = if op == 0x0f { self.byte()? } else { 0 };
        let b = self.b;
        if !self.word {
            let x = self.physical(dst & 7);
            let y = match source {
                Operand::Register(r) => self.physical(r & 7),
                _ => self.get(source, 64),
            };
            let result = b.supplemental(op, &[x], &[y], count, 0);
            self.finish_mmx(dst & 7, Some(result));
        } else {
            if let (0 | 0x0f, Operand::Register(src)) = (op, source) {
                use crate::ir::{Shuffle, SseForm};
                let kind = if op == 0 {
                    Shuffle::Bytes
                } else {
                    Shuffle::Align(count)
                };
                b.sse.set(Some(SseForm::Shuffle { dst, src, kind }));
            }
            let pair = |r| [Reg(VECTOR + 2 * r), Reg(VECTOR + 2 * r + 1)];
            let x = pair(dst);
            let y = self.xmm_source(source, true)?;
            for half in 0..2 {
                b.write(
                    VECTOR + dst * 2 + half,
                    b.supplemental(op, &x, &y, count, half),
                );
            }
        }
        Some(())
    }
}

impl Builder {
    fn supplemental(&self, op: u8, x: &[Value], y: &[Value], count: u8, half: u8) -> Value {
        let h = usize::from(half);
        if op == 0x0f {
            // PALIGNR shifts in zeros above the concatenation of y and x.
            let word = |n| y.iter().chain(x).copied().nth(n).unwrap_or(Imm(0));
            let index = usize::from(count / 8) + h;
            let bits = u64::from(count % 8) * 8;
            if bits == 0 {
                return word(index);
            }
            return self.alu(
                Or,
                self.alu(Shr, word(index), Imm(bits)),
                self.alu(Shl, word(index + 1), Imm(64 - bits)),
            );
        }
        let width = match op {
            0 | 8 | 0x1c => 8,
            2 | 6 | 10 | 0x1e => 32,
            _ => 16,
        };
        let lane =
            |word, i: u8, bits: u8| self.low(self.alu(Shr, word, Imm(u64::from(i * bits))), bits);
        let clamp = |v| {
            let biased = self.alu(Add, v, Imm(0x8000));
            let clipped = self.select(
                self.bit(biased, 63),
                Imm(0),
                self.select(self.alu(Less, Imm(0xffff), biased), Imm(0xffff), biased),
            );
            self.alu(Xor, clipped, Imm(0x8000))
        };
        let mut result = Imm(0);
        for i in 0..64 / width {
            let a = lane(x[h], i, width);
            let b = lane(y[h], i, width);
            let value = match op {
                0 => {
                    let word = if x.len() == 1 {
                        x[0]
                    } else {
                        self.select(self.bit(b, 3), x[1], x[0])
                    };
                    let shift = self.alu(Shl, self.low(b, 3), Imm(3));
                    self.select(self.bit(b, 7), Imm(0), self.alu(Shr, word, shift))
                }
                1..=3 | 5..=7 => {
                    let pairs = 32 / width;
                    let index = h * 2 + usize::from(i / pairs);
                    let word = if index < x.len() {
                        x[index]
                    } else {
                        y[index - x.len()]
                    };
                    let j = 2 * (i % pairs);
                    let first = self.signed(lane(word, j, width), width);
                    let second = self.signed(lane(word, j + 1, width), width);
                    let sum = self.alu(if op < 4 { Add } else { Sub }, first, second);
                    if op & 3 == 3 {
                        clamp(sum)
                    } else {
                        sum
                    }
                }
                4 => {
                    let product =
                        |j| self.alu(Mul, lane(x[h], j, 8), self.signed(lane(y[h], j, 8), 8));
                    clamp(self.alu(Add, product(2 * i), product(2 * i + 1)))
                }
                8..=10 => self.select(
                    self.alu(Eq, b, Imm(0)),
                    Imm(0),
                    self.select(self.bit(b, width - 1), self.alu(Sub, Imm(0), a), a),
                ),
                11 => {
                    let product = self.alu(Mul, self.signed(a, 16), self.signed(b, 16));
                    self.alu(Sar, self.alu(Add, product, Imm(1 << 14)), Imm(15))
                }
                _ => self.select(self.bit(b, width - 1), self.alu(Sub, Imm(0), b), b),
            };
            result = self.alu(
                Or,
                result,
                self.alu(Shl, self.low(value, width), Imm(u64::from(i * width))),
            );
        }
        result
    }
}
