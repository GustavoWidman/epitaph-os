//! Legacy floating-point conversions. Source and destination widths
//! determine both how many bytes may fault and which lanes survive.

use super::{Operand, Reader};
use crate::ir::{Alu::*, Op, Value::*};
use crate::simd::Sse;
use crate::VECTOR;

#[derive(Clone, Copy)]
enum Format {
    Integer,
    Single,
    Double,
}

impl Format {
    fn width(self) -> u8 {
        if matches!(self, Self::Double) {
            64
        } else {
            32
        }
    }
}

impl Reader<'_> {
    pub(super) fn convert(&mut self, op: u8) -> Option<()> {
        use Format::*;
        let (from, to, count, truncate) = match (op, self.word, self.repeat) {
            (0x5a, false, 0) => (Single, Double, 2, false),
            (0x5a, true, 0) => (Double, Single, 2, false),
            (0x5a, false, 0xf2) => (Double, Single, 1, false),
            (0x5a, false, 0xf3) => (Single, Double, 1, false),
            (0x5b, false, 0) => (Integer, Single, 4, false),
            (0x5b, true, 0) => (Single, Integer, 4, false),
            (0x5b, false, 0xf3) => (Single, Integer, 4, true),
            (0xe6, false, 0xf2) => (Double, Integer, 2, false),
            (0xe6, true, 0) => (Double, Integer, 2, true),
            (0xe6, false, 0xf3) => (Integer, Double, 2, false),
            (0x2a, _, 0) => (Integer, if self.word { Double } else { Single }, 2, false),
            (0x2c | 0x2d, _, 0) => (
                if self.word { Double } else { Single },
                Integer,
                2,
                op == 0x2c,
            ),
            _ => return None,
        };
        let (r, rm) = self.modrm(64)?;
        let b = self.b;
        let dst = VECTOR + 2 * r;
        let input = from.width();
        let output = to.width();
        let src = match rm {
            Operand::Register(n) if op == 0x2a => [self.physical(n & 7), Imm(0)],
            Operand::Memory(..) if count * input <= 64 => [self.get(rm, count * input), Imm(0)],
            _ => self.xmm_source(rm, true)?,
        };
        let mut result = [Imm(0); 2];
        for i in 0..count {
            let x = b.element_at(src, i, input);
            let value = match (from, to) {
                (Integer, _) => b.int_float(output, x, 32, false),
                (_, Integer) => b.step(
                    Op::Sse(
                        Sse::Integer {
                            width: 32,
                            truncate,
                        },
                        input,
                    ),
                    x,
                    Imm(0),
                ),
                _ => b.step(Op::Sse(Sse::Precision, input), x, Imm(0)),
            };
            let half = &mut result[usize::from(i * output / 64)];
            *half = b.alu(
                Or,
                *half,
                b.alu(Shl, value, Imm(u64::from(i * output % 64))),
            );
        }
        if matches!(op, 0x2c | 0x2d) {
            self.finish_mmx(r & 7, Some(result[0]));
            return Some(());
        }
        if count == 1 && output == 32 {
            result[0] = b.alu(
                Or,
                result[0],
                b.alu(And, Reg(dst), Imm(0xffff_ffff_0000_0000)),
            );
        }
        b.write(dst, result[0]);
        if count > 1 && !(op == 0x2a && output == 32) {
            b.write(dst + 1, result[1]);
        }
        if op == 0x2a && matches!(rm, Operand::Register(_)) {
            self.finish_mmx(0, None);
        }
        Some(())
    }
}

impl Reader<'_> {
    pub(super) fn round_or_dot(&self, op: u8, dst: u8, rm: Operand, control: u8) -> Option<()> {
        use crate::simd::Float;
        let b = self.b;
        let bits = if op & 1 == 0 { 32 } else { 64 };
        let scalar = op & 2 != 0;
        let src = if scalar && matches!(rm, Operand::Memory(..)) {
            [self.get(rm, bits), Imm(0)]
        } else {
            self.xmm_source(rm, true)?
        };
        let mut result = [Imm(0); 2];
        let mut put = |i: u8, value| {
            let half = &mut result[usize::from(i * bits / 64)];
            *half = b.alu(Or, *half, b.alu(Shl, value, Imm(u64::from(i * bits % 64))));
        };
        if op >= 0x40 {
            // The additions form a tree. Reassociating or contracting a
            // multiply would change both rounding and exception state.
            let x = [Reg(dst), Reg(dst + 1)];
            let product = |i| {
                if control & (0x10u8 << i) == 0 {
                    Imm(0)
                } else {
                    b.float(
                        Float::Mul,
                        bits,
                        b.element_at(x, i, bits),
                        b.element_at(src, i, bits),
                    )
                }
            };
            let add = |a, c| b.float(Float::Add, bits, a, c);
            let lo = add(product(0), product(1));
            let sum = if bits == 64 {
                lo
            } else {
                add(lo, add(product(2), product(3)))
            };
            for i in 0..128 / bits {
                if control & (1 << i) != 0 {
                    put(i, sum);
                }
            }
        } else {
            let mut status = b.step(Op::ReadMxcsr, Imm(0), Imm(0));
            let mode = if control & 4 != 0 {
                b.low(b.alu(Shr, status, Imm(13)), 2)
            } else {
                Imm(u64::from(control & 3))
            };
            for i in 0..if scalar { 1 } else { 128 / bits } {
                let input = b.sse_input(bits, b.element_at(src, i, bits));
                let (value, invalid, inexact) = crate::simd::round::integral(b, input, bits, mode);
                put(i, value);
                status = b.alu(Or, status, invalid);
                if control & 8 == 0 {
                    status = b.alu(Or, status, b.alu(Shl, inexact, Imm(5)));
                }
            }
            b.step(Op::WriteMxcsr, status, Imm(0));
        }
        if scalar && bits == 32 {
            result[0] = b.alu(
                Or,
                result[0],
                b.alu(And, Reg(dst), Imm(0xffff_ffff_0000_0000)),
            );
        }
        b.write(dst, result[0]);
        if !scalar {
            b.write(dst + 1, result[1]);
        }
        Some(())
    }
}

impl Reader<'_> {
    pub(super) fn reciprocal(&mut self, root: bool) -> Option<()> {
        let b = self.b;
        let (r, rm) = self.modrm(64)?;
        let dst = VECTOR + 2 * r;
        let scalar = self.repeat == 0xf3;
        let source = if scalar && matches!(rm, Operand::Memory(..)) {
            [self.get(rm, 32), Imm(0)]
        } else {
            self.xmm_source(rm, true)?
        };
        // Unlike arithmetic these estimates always flush both ways,
        // including on hosts that use MXCSR for their own estimates.
        let flush = |v| {
            b.select(
                b.alu(Less, b.low(v, 31), Imm(0x0080_0000)),
                b.alu(And, v, Imm(0x8000_0000)),
                v,
            )
        };
        let estimate = |i| {
            let x = flush(b.element_at(source, i, 32));
            let y = flush(b.step(Op::Sse(Sse::Reciprocal { root }, 32), x, Imm(0)));
            if !root {
                return y;
            }
            // Negative nonzero inputs give the x86 indefinite NaN.
            // Preserve a NaN input's own payload and sign.
            let mag = b.low(x, 31);
            let normal = b.alu(Less, Imm(0x007f_ffff), mag);
            let number = b.alu(Less, mag, Imm(0x7f80_0001));
            let invalid = b.alu(And, b.bit(x, 31), b.alu(And, normal, number));
            b.select(invalid, Imm(0xffc0_0000), y)
        };
        for half in 0..if scalar { 1 } else { 2 } {
            let high = if scalar {
                b.alu(And, Reg(dst), Imm(0xffff_ffff_0000_0000))
            } else {
                b.alu(Shl, estimate(2 * half + 1), Imm(32))
            };
            b.write(dst + half, b.alu(Or, estimate(2 * half), high));
        }
        Some(())
    }
}
