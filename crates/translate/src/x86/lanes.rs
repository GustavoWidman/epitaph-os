//! SSE lane shifts, permutations, reductions and extraction.

use super::{Operand, Reader};
use crate::ir::{Alu::*, Value::*};
use crate::VECTOR;

impl Reader<'_> {
    pub(super) fn shuffle_words(&mut self, mixed: bool) -> Option<()> {
        let b = self.b;
        let (r, rm) = self.modrm(64)?;
        let control = self.byte()?;
        let input = match rm {
            Operand::Register(n) => [Reg(VECTOR + n * 2), Reg(VECTOR + n * 2 + 1)],
            _ => {
                let a = self.addr(rm, true)?;
                let addr = b.select(b.alu(Eq, b.low(a, 4), Imm(0)), a, Imm(0));
                [b.load(addr, 64), b.load(b.alu(Add, addr, Imm(8)), 64)]
            }
        };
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
        let right = match rm {
            Operand::Register(n) => [Reg(VECTOR + 2 * n), Reg(VECTOR + 2 * n + 1)],
            _ => {
                let a = self.addr(rm, true)?;
                let a = b.select(b.alu(Eq, b.low(a, 4), Imm(0)), a, Imm(0));
                [b.load(a, 64), b.load(b.alu(Add, a, Imm(8)), 64)]
            }
        };
        let lane = |v, i: u8, width: u8| b.low(b.alu(Shr, v, Imm(u64::from(i * width))), width);
        for h in 0..2 {
            let (x, y) = (left[h], right[h]);
            let mut result = Imm(0);
            match op {
                0xf4 => result = b.alu(Mul, b.low(x, 32), b.low(y, 32)),
                0xf5 => {
                    for i in 0..2 {
                        let product = |j| {
                            b.alu(
                                Mul,
                                b.signed(lane(x, j, 16), 16),
                                b.signed(lane(y, j, 16), 16),
                            )
                        };
                        let sum = b.low(b.alu(Add, product(2 * i), product(2 * i + 1)), 32);
                        result = b.alu(Or, result, b.alu(Shl, sum, Imm(u64::from(32 * i))));
                    }
                }
                0xf6 => {
                    for i in 0..8 {
                        let (a, c) = (lane(x, i, 8), lane(y, i, 8));
                        let diff = b.select(b.alu(Less, a, c), b.alu(Sub, c, a), b.alu(Sub, a, c));
                        result = b.alu(Add, result, diff);
                    }
                }
                _ => {
                    // Each narrowed input occupies one half of the result.
                    let input = if h == 0 { left } else { right };
                    let bits = if op == 0x6b { 16 } else { 8 };
                    let bias = if op == 0x67 { 0 } else { 1u64 << (bits - 1) };
                    let max = Imm((1 << bits) - 1);
                    for i in 0..64 / bits {
                        let n = 32 / bits;
                        let x = lane(input[usize::from(i / n)], i % n, bits * 2);
                        let x = b.alu(Add, b.signed(x, bits * 2), Imm(bias));
                        let clipped =
                            b.select(b.bit(x, 63), Imm(0), b.select(b.alu(Less, max, x), max, x));
                        let out = b.alu(Xor, clipped, Imm(bias));
                        result = b.alu(Or, result, b.alu(Shl, out, Imm(u64::from(i * bits))));
                    }
                }
            }
            b.write(dst + h as u8, result);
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
        let count = match rm {
            Operand::Register(n) => Reg(VECTOR + 2 * n),
            _ => {
                let a = self.addr(rm, true)?;
                let addr = b.select(b.alu(Eq, b.low(a, 4), Imm(0)), a, Imm(0));
                let low = b.load(addr, 64);
                b.load(b.alu(Add, addr, Imm(8)), 64);
                low
            }
        };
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
