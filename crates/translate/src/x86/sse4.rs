//! Legacy SSE4 integer operations. Narrow source operands read only the
//! bytes that contribute to the widened result. Full vector sources
//! retain both loads even when the immediate discards a lane.

use super::{Operand, Reader};
use crate::ir::{Alu::*, Builder, Value, Value::*};
use crate::{simd::Lane, A, C, N, P, V, VECTOR, Z};

type Pair = [Value; 2];

impl Reader<'_> {
    pub(super) fn sse4(&mut self, map: u8, op: u8) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let dst = VECTOR + 2 * r;
        let x = [Reg(dst), Reg(dst + 1)];
        let b = self.b;
        let control = if map == 0x3a { self.byte()? } else { 0 };
        match (map, op) {
            (0x3a, 0x08..=0x0b | 0x40 | 0x41) => return self.round_or_dot(op, dst, rm, control),
            (0x3a, 0x14..=0x17 | 0x20..=0x22) => return self.element(op, dst, rm, control, x),
            (0x38, 0x20..=0x25 | 0x30..=0x35) => {
                let (from, to) =
                    [(8, 16), (8, 32), (8, 64), (16, 32), (16, 64), (32, 64)][usize::from(op & 7)];
                let src = match rm {
                    Operand::Register(n) => Reg(VECTOR + n * 2),
                    _ => self.get(rm, (128 / to) * from),
                };
                for h in 0..2 {
                    let mut result = Imm(0);
                    for i in 0..64 / to {
                        let offset = (h * (64 / to) + i) * from;
                        let part = b.alu(Shr, src, Imm(offset.into()));
                        let value = if op < 0x30 {
                            b.low(b.signed(part, from), to)
                        } else {
                            b.low(part, from)
                        };
                        result = b.alu(Or, result, b.alu(Shl, value, Imm(u64::from(i * to))));
                    }
                    b.write(dst + h, result);
                }
                return Some(());
            }
            (0x38, 0xdb..=0xdf)
            | (0x3a, 0xdf)
            | (0x38, 0x10 | 0x14 | 0x15 | 0x17 | 0x28..=0x2b | 0x37..=0x41)
            | (0x3a, 0x0c..=0x0e | 0x42 | 0x44 | 0x60..=0x63) => {}
            _ => return None,
        }
        let string = matches!(op, 0x60..=0x63);
        if op == 0x2a {
            b.transfer(self.vector_address(rm, true)?, dst, true);
            return Some(());
        }
        // PCMPxSTRx accepts an unaligned second string.
        let y = self.xmm_source(rm, !string)?;
        if matches!(op, 0xdb..=0xdf) {
            use crate::simd::Aes;
            let round = match (map, op) {
                (0x3a, _) => Aes::Keygen(control),
                (_, 0xdb) => Aes::InverseMix,
                _ => Aes::Round {
                    decrypt: op & 2 != 0,
                    last: op & 1 != 0,
                },
            };
            b.aes(dst, rm, x, y, round);
            return Some(());
        }
        if string {
            self.compare_strings(x, y, op, control);
            return Some(());
        }
        if op == 0x44 {
            if let Operand::Register(n) = rm {
                b.vector.set(Some(crate::simd::Vector {
                    dst,
                    x: dst,
                    y: VECTOR + n * 2,
                    bits: 64,
                    op: crate::simd::Packed::Carryless(control & 0x11),
                }));
            }
            let lhs = x[usize::from(control & 1)];
            let rhs = y[usize::from((control >> 4) & 1)];
            let lo = b.polynomial_low(lhs, rhs);
            // Reversing both factors reverses the 127 coefficients.
            let rev = b.polynomial_low(b.reverse_bits(lhs), b.reverse_bits(rhs));
            b.write(dst, lo);
            b.write(dst + 1, b.alu(Shr, b.reverse_bits(rev), Imm(1)));
            return Some(());
        }
        if op == 0x17 {
            b.vector_test(&x, &y, u64::MAX);
            return Some(());
        }
        if op == 0x41 {
            // Strict inequality retains the first index in a tie.
            let mut min = Imm(u64::MAX);
            let mut index = Imm(0);
            for i in 0..8 {
                let lane = b.element_at(y, i, 16);
                let smaller = b.alu(Less, lane, min);
                min = b.select(smaller, lane, min);
                index = b.select(smaller, Imm(i.into()), index);
            }
            b.write(dst, b.alu(Or, min, b.alu(Shl, index, Imm(16))));
            b.write(dst + 1, Imm(0));
            return Some(());
        }
        for h in 0..2 {
            let (a, c) = (x[h], y[h]);
            let value = match op {
                0x0c..=0x0e | 0x10 | 0x14 | 0x15 => {
                    let bits = match op {
                        0x10 => 8,
                        0x0e => 16,
                        0x0c | 0x14 => 32,
                        _ => 64,
                    };
                    let mut result = Imm(0);
                    for i in 0..64 / bits {
                        let n = h as u8 * (64 / bits) + i;
                        let mask = if op < 0x10 {
                            Imm(u64::from((control >> n) & 1))
                        } else {
                            b.bit(Reg(VECTOR + h as u8), (i + 1) * bits - 1)
                        };
                        let part =
                            b.select(mask, b.element_at(y, n, bits), b.element_at(x, n, bits));
                        result = b.alu(Or, result, b.alu(Shl, part, Imm(u64::from(i * bits))));
                    }
                    result
                }
                0x28 => b.alu(Mul, b.signed(a, 32), b.signed(c, 32)),
                0x29 => b.alu(Sub, Imm(0), b.alu(Eq, a, c)),
                0x2b => {
                    let src = if h == 0 { x } else { y };
                    let mut result = Imm(0);
                    for i in 0..4 {
                        let lane = b.element_at(src, i, 32);
                        let clipped = b.select(
                            b.bit(lane, 31),
                            Imm(0),
                            b.select(b.alu(Less, Imm(65535), lane), Imm(65535), lane),
                        );
                        result = b.alu(Or, result, b.alu(Shl, clipped, Imm(u64::from(16 * i))));
                    }
                    result
                }
                0x37 => b.lanes(Lane::Greater(true), 64, a, c),
                0x38..=0x3f => {
                    let width = [8, 32, 16, 32][usize::from(op & 3)];
                    let signed = op & 2 == 0;
                    let kind = if op < 0x3c {
                        Lane::Min(signed)
                    } else {
                        Lane::Max(signed)
                    };
                    b.lanes(kind, width, a, c)
                }
                0x40 => {
                    let lo = b.low(b.alu(Mul, a, c), 32);
                    let hi = b.alu(Mul, b.alu(Shr, a, Imm(32)), b.alu(Shr, c, Imm(32)));
                    b.alu(Or, lo, b.alu(Shl, hi, Imm(32)))
                }
                0x42 => b.sliding_sums(x, y, control, h as u8),
                _ => unreachable!(),
            };
            b.write(dst + h as u8, value);
        }
        Some(())
    }

    pub(super) fn element(&self, op: u8, dst: u8, rm: Operand, control: u8, x: Pair) -> Option<()> {
        let b = self.b;
        let bits = match op {
            0x14 | 0x20 => 8,
            0x15 | 0xc4 => 16,
            0x16 | 0x22 if self.rex & 8 != 0 => 64,
            _ => 32,
        };
        let index = control & (128 / bits - 1);
        if op < 0x20 {
            let value = b.element_at(x, index, bits);
            if let Operand::Register(r) = rm {
                b.write(r, value);
            } else {
                self.put(rm, bits, value);
            }
        } else if op == 0x21 {
            let value = match rm {
                Operand::Register(n) => b.element_at(
                    [Reg(VECTOR + n * 2), Reg(VECTOR + n * 2 + 1)],
                    control >> 6,
                    32,
                ),
                _ => self.get(rm, 32),
            };
            let lane = |i| {
                if control & (1u8 << i) != 0 {
                    Imm(0)
                } else if i == (control >> 4) & 3 {
                    value
                } else {
                    b.element_at(x, i, 32)
                }
            };
            for h in 0..2 {
                b.write(
                    dst + h,
                    b.alu(Or, lane(2 * h), b.alu(Shl, lane(2 * h + 1), Imm(32))),
                );
            }
        } else {
            let half = index * bits / 64;
            let slot = dst + half;
            let at = index * bits % 64;
            let value = self.get(rm, bits);
            let result = if bits == 64 {
                value
            } else {
                let keep = Imm(!(crate::ir::mask(bits) << at));
                b.alu(
                    Or,
                    b.alu(And, x[usize::from(half)], keep),
                    b.alu(Shl, value, Imm(at.into())),
                )
            };
            b.write(slot, result);
            let other = half ^ 1;
            if x[usize::from(other)] != Reg(dst + other) {
                b.write(dst + other, x[usize::from(other)]);
            }
        }
        Some(())
    }
}

impl Builder {
    pub(super) fn vector_test(&self, x: &[Value], y: &[Value], mask: u64) {
        // PTEST inspects every bit. VTESTPS and VTESTPD use only the
        // sign of each element, across both lanes for YMM operands.
        for (flag, invert) in [(Z, 0), (C, u64::MAX)] {
            let mut common = Imm(0);
            for (&a, &b) in x.iter().zip(y) {
                let bits = self.alu(And, self.alu(Xor, a, Imm(invert)), b);
                common = self.alu(Or, common, bits);
            }
            self.write(flag, self.alu(Eq, self.alu(And, common, Imm(mask)), Imm(0)));
        }
        for flag in [A, N, V, P] {
            self.write(flag, Imm(0));
        }
    }

    /// Space coefficients four bits apart. In one product there are
    /// at most 16 terms per coefficient, and 16 is only possible at
    /// bit 60 or above. Its carry falls outside the low word. XOR the
    /// products with equal offsets and retain only their parity bits.
    fn polynomial_low(&self, a: Value, b: Value) -> Value {
        let mask = |n| Imm(0x1111_1111_1111_1111u64 << n);
        let split = |v| [0, 1, 2, 3].map(|i| self.alu(And, v, mask(i)));
        let x = split(a);
        let y = split(b);
        let mut result = Imm(0);
        for n in 0..4 {
            let mut product = Imm(0);
            for (i, &part) in x.iter().enumerate() {
                let term = self.alu(Mul, part, y[(n + 4 - i) % 4]);
                product = self.alu(Xor, product, term);
            }
            result = self.alu(Or, result, self.alu(And, product, mask(n)));
        }
        result
    }

    pub(super) fn element_at(&self, pair: Pair, i: u8, bits: u8) -> Value {
        self.low(
            self.alu(
                Shr,
                pair[usize::from(i * bits / 64)],
                Imm(u64::from(i * bits % 64)),
            ),
            bits,
        )
    }

    /// MPSADBW compares eight overlapping four-byte windows against a
    /// single group of four bytes selected from the second input.
    fn sliding_sums(&self, x: Pair, y: Pair, control: u8, half: u8) -> Value {
        let mut result = Imm(0);
        for i in 0..4 {
            let mut sum = Imm(0);
            for j in 0..4 {
                let a = self.element_at(x, (control & 4) + half * 4 + i + j, 8);
                let b = self.element_at(y, (control & 3) * 4 + j, 8);
                let diff = self.select(
                    self.alu(Less, a, b),
                    self.alu(Sub, b, a),
                    self.alu(Sub, a, b),
                );
                sum = self.alu(Add, sum, diff);
            }
            result = self.alu(Or, result, self.alu(Shl, sum, Imm(u64::from(16 * i))));
        }
        result
    }
}
