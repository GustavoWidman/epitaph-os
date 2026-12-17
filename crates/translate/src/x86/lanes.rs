//! SSE lane shifts, permutations, reductions and extraction.

use super::{Operand, Reader};
use crate::ir::{Alu::*, Builder, Value, Value::*};
use crate::VECTOR;

impl Reader<'_> {
    pub(super) fn shuffle_words(&mut self, mixed: bool) -> Option<()> {
        let b = self.b;
        let (r, rm) = self.modrm(64)?;
        let control = self.byte()?;
        if let Operand::Register(src) = rm {
            if self.repeat == 0 && !(mixed && self.word) {
                use crate::ir::{Shuffle, SseForm};
                b.forms.borrow_mut().sse = Some(SseForm::Shuffle {
                    dst: r,
                    src,
                    kind: Shuffle::Words { mixed, control },
                });
            }
        }
        let input = self.xmm_source(rm, true)?;
        let base = VECTOR + 2 * r;
        if self.repeat != 0 {
            let high = u8::from(self.repeat == 0xf3);
            let mut value = Imm(0);
            for n in 0..4 {
                let index = (control >> (2 * n)) & 3;
                let lane = b.low(
                    b.alu(Shr, input[high as usize], Imm(u64::from(index) * 16)),
                    16,
                );
                value = b.alu(Or, value, b.alu(Shl, lane, Imm(16 * n)));
            }
            b.write(base + high, value);
            b.write(base + 1 - high, input[usize::from(1 - high)]);
            return Some(());
        }
        if mixed && self.word {
            b.write(base, Reg(base + (control & 1)));
            b.write(base + 1, input[usize::from((control >> 1) & 1)]);
            return Some(());
        }
        let lane = |n: u8| {
            let select = (control >> (n * 2)) & 3u8;
            b.low(
                b.alu(
                    Shr,
                    if mixed && n < 2 {
                        Reg(base + select / 2)
                    } else {
                        input[usize::from(select / 2)]
                    },
                    Imm(u64::from(select % 2) * 32),
                ),
                32,
            )
        };
        for half in 0..2 {
            let value = b.alu(Or, lane(half * 2), b.alu(Shl, lane(half * 2 + 1), Imm(32)));
            b.write(VECTOR + 2 * r + half, value);
        }
        Some(())
    }

    pub(super) fn sign_mask(&mut self, bits: u8) -> Option<()> {
        let (dst, Operand::Register(n)) = self.modrm(64)? else {
            return None;
        };
        let b = self.b;
        let mut value = Imm(0);
        for i in 0..128 / bits {
            let offset = (i + 1) * bits - 1;
            let sign = b.bit(Reg(VECTOR + 2 * n + offset / 64), offset % 64);
            value = b.alu(Or, value, b.alu(Shl, sign, Imm(i.into())));
        }
        b.write(dst, value);
        Some(())
    }
    pub(super) fn reduce_lanes(&mut self, op: u8) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let b = self.b;
        let dst = VECTOR + 2 * r;
        let left = [Reg(dst), Reg(dst + 1)];
        let right = self.xmm_source(rm, true)?;
        for h in 0..2 {
            let (a, c) = if matches!(op, 0x63 | 0x67 | 0x6b) {
                let [a, c] = if h == 0 { left } else { right };
                (a, c)
            } else {
                (left[h], right[h])
            };
            b.write(dst + h as u8, b.reduce_packed(op, a, c));
        }
        Some(())
    }

    pub(super) fn shift_lanes(&mut self, op: u8) -> Option<()> {
        let b = self.b;
        let (group, Operand::Register(n)) = self.modrm(64)? else {
            return None;
        };
        let count = self.byte()?;
        let base = VECTOR + 2 * n;
        if op == 0x73 && matches!(group & 7, 3 | 7) {
            let left = group & 4 != 0;
            let k = u64::from(count % 8) * 8;
            // Each half of a byte shift draws from at most two words.
            for half in 0..2 {
                let src = |index: i32| {
                    if (0..2).contains(&index) {
                        Reg(base + index as u8)
                    } else {
                        Imm(0)
                    }
                };
                let step = if left { -1 } else { 1 };
                let index = i32::from(half) + step * i32::from(count / 8);
                let mut v = b.alu(if left { Shl } else { Shr }, src(index), Imm(k));
                if k != 0 {
                    let carry = b.alu(if left { Shr } else { Shl }, src(index + step), Imm(64 - k));
                    v = b.alu(Or, v, carry)
                }
                b.write(base + half, v)
            }
            return Some(());
        }
        let how = match group & 7 {
            2 => Shr,
            4 if op != 0x73 => Sar,
            6 => Shl,
            _ => return None,
        };
        let width = 16 << (op - 0x71);
        for half in 0..2 {
            let value = b.shift_lanes(how, width, Reg(base + half), count);
            b.write(base + half, value)
        }
        Some(())
    }
    pub(super) fn variable_shift(&mut self, op: u8) -> Option<()> {
        let b = self.b;
        let (r, rm) = self.modrm(64)?;
        let count = self.xmm_source(rm, true)?[0];
        let how = match op >> 4 {
            0xd => Shr,
            0xe => Sar,
            _ => Shl,
        };
        let width = 8 << (op & 3);
        for slot in [VECTOR + r * 2, VECTOR + r * 2 + 1] {
            b.write(slot, b.shift_lanes_by(how, width, Reg(slot), count));
        }
        Some(())
    }
    pub(super) fn word_lane(&mut self, op: u8) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let index = self.byte()? & 7;
        let half = index / 4;
        let shift = u64::from(index % 4) * 16;
        let b = self.b;
        if op == 0xc5 {
            let Operand::Register(n) = rm else {
                return None;
            };
            b.write(
                r,
                b.low(b.alu(Shr, Reg(VECTOR + 2 * n + half), Imm(shift)), 16),
            )
        } else {
            let slot = VECTOR + 2 * r + half;
            let value = b.alu(Shl, self.get(rm, 16), Imm(shift));
            b.write(
                slot,
                b.alu(Or, b.alu(And, Reg(slot), Imm(!(65535u64 << shift))), value),
            )
        }
        Some(())
    }
}

impl Builder {
    /// A packed reduction consumes two words. PACK instructions take
    /// both from one vector, horizontal sums take one from each.
    pub(in crate::x86) fn reduce_packed(&self, op: u8, x: Value, y: Value) -> Value {
        let lane =
            |v, i: u8, width: u8| self.low(self.alu(Shr, v, Imm(u64::from(i * width))), width);
        let mut result = Imm(0);
        match op {
            0xf4 => self.alu(Mul, self.low(x, 32), self.low(y, 32)),
            0xf5 => {
                for i in 0..2 {
                    let product = |j| {
                        self.alu(
                            Mul,
                            self.signed(lane(x, j, 16), 16),
                            self.signed(lane(y, j, 16), 16),
                        )
                    };
                    let sum = self.low(self.alu(Add, product(2 * i), product(2 * i + 1)), 32);
                    result = self.alu(Or, result, self.alu(Shl, sum, Imm(u64::from(32 * i))));
                }
                result
            }
            0xf6 => {
                for i in 0..8 {
                    let (a, c) = (lane(x, i, 8), lane(y, i, 8));
                    let diff = self.select(
                        self.alu(Less, a, c),
                        self.alu(Sub, c, a),
                        self.alu(Sub, a, c),
                    );
                    result = self.alu(Add, result, diff);
                }
                result
            }
            0x63 | 0x67 | 0x6b | 0x2b => {
                let bits = if matches!(op, 0x6b | 0x2b) { 16 } else { 8 };
                for i in 0..64 / bits {
                    let input = self.element_at([x, y], i, 2 * bits);
                    let out = self.saturate(
                        self.signed(input, 2 * bits),
                        bits,
                        matches!(op, 0x63 | 0x6b),
                    );
                    result = self.alu(Or, result, self.alu(Shl, out, Imm(u64::from(i * bits))));
                }
                result
            }
            _ => unreachable!(),
        }
    }

    pub(in crate::x86) fn saturate(&self, v: Value, bits: u8, signed: bool) -> Value {
        let bias = if signed { 1 << (bits - 1) } else { 0 };
        let max = Imm((1 << bits) - 1);
        let biased = self.alu(Add, v, Imm(bias));
        let clipped = self.select(
            self.bit(biased, 63),
            Imm(0),
            self.select(self.alu(Less, max, biased), max, biased),
        );
        self.alu(Xor, clipped, Imm(bias))
    }
    pub(in crate::x86) fn merge_scalar(&self, old: Value, v: Value, bits: u8) -> Value {
        self.alu(
            Or,
            self.alu(And, old, Imm(!crate::ir::mask(bits))),
            self.low(v, bits),
        )
    }
}
