//! Legacy SSE2 moves, scalar operations and integer lanes.

use super::{Operand, Reader};
use crate::ir::{Alu::*, Value::*};
use crate::{
    simd::{Float, Lane},
    VECTOR,
};

impl Reader<'_> {
    pub(super) fn move_half(&mut self, op: u8) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let high = (op >> 2) & 1;
        let slot = VECTOR + 2 * r + high;
        match rm {
            Operand::Register(n) if !self.word && op & 1 == 0 => {
                self.b.write(slot, Reg(VECTOR + 2 * n + (high ^ 1)))
            }
            Operand::Memory(..) if op & 1 == 0 => self.b.write(slot, self.get(rm, 64)),
            Operand::Memory(..) => self.put(rm, 64, Reg(slot)),
            _ => return None,
        }
        Some(())
    }

    pub(super) fn vector(&mut self, op: u8) -> Option<()> {
        let b = self.b;
        let aligned = match op {
            0x10 | 0x11 if self.repeat == 0 => false,
            0x14 | 0x15 | 0x28 | 0x29 | 0x51 | 0x54..=0x59 | 0x5c | 0x5e if self.repeat == 0 => {
                true
            }
            0x6f | 0x7f if self.repeat == 0xf3 && !self.word => false,
            _ if self.word && self.repeat == 0 => true,
            _ => return None,
        };
        let (r, rm) = self.modrm(64)?;
        let base = crate::VECTOR + 2 * r;
        if matches!(op, 0xd4 | 0xfc..=0xfe) {
            if let Some((base, offset)) = self.addr(rm, true).and_then(|a| b.base_offset(a)) {
                b.sse.set(Some(crate::ir::SseForm::AddMemory {
                    dst: r,
                    base,
                    offset,
                    bits: if op == 0xd4 { 64 } else { 8 << (op - 0xfc) },
                }));
            }
        }
        // Floating and integer unpacking use identical lane permutations.
        let op = match (op, self.word) {
            (0x14, false) => 0x62,
            (0x15, false) => 0x6a,
            (0x14, true) => 0x6c,
            (0x15, true) => 0x6d,
            _ => op,
        };
        if let Operand::Register(n) = rm {
            use crate::simd::Packed as P;
            let src = VECTOR + 2 * n;
            let (op, bits, d, x, y) = match op {
                0x10 | 0x28 | 0x6f => (P::Copy, 8, base, src, src),
                0x11 | 0x29 | 0x7f => (P::Copy, 8, src, base, base),
                0x54 | 0xdb => (P::And, 8, base, base, src),
                0x55 | 0xdf => (P::Bic, 8, base, src, base),
                0x56 | 0xeb => (P::Or, 8, base, base, src),
                0x57 | 0xef => (P::Xor, 8, base, base, src),
                0x60..=0x62 | 0x68..=0x6a | 0x6c | 0x6d => (
                    P::Zip(matches!(op, 0x68..=0x6a | 0x6d)),
                    if op >= 0x6c { 64 } else { 8 << (op & 3) },
                    base,
                    base,
                    src,
                ),
                0x64..=0x66 => (P::Greater, 8 << (op - 0x64), base, base, src),
                0x74..=0x76 => (P::Equal, 8 << (op - 0x74), base, base, src),
                0xd4 => (P::Add, 64, base, base, src),
                0xd5 => (P::Mul, 16, base, base, src),
                0xd8 | 0xd9 | 0xe8 | 0xe9 => (
                    P::SaturatingSub(op & 0x20 != 0),
                    8 << (op & 1),
                    base,
                    base,
                    src,
                ),
                0xdc | 0xdd | 0xec | 0xed => (
                    P::SaturatingAdd(op & 0x20 != 0),
                    8 << (op & 1),
                    base,
                    base,
                    src,
                ),
                0xda | 0xea => (
                    P::Min(op == 0xea),
                    if op == 0xda { 8 } else { 16 },
                    base,
                    base,
                    src,
                ),
                0xde | 0xee => (
                    P::Max(op == 0xee),
                    if op == 0xde { 8 } else { 16 },
                    base,
                    base,
                    src,
                ),
                0xe0 | 0xe3 => (P::Average, if op == 0xe0 { 8 } else { 16 }, base, base, src),
                0xf8..=0xfb => (P::Sub, 8 << (op - 0xf8), base, base, src),
                0xfc..=0xfe => (P::Add, 8 << (op - 0xfc), base, base, src),
                _ => return self.vector_halves(op, r, rm, aligned),
            };
            b.vector.set(Some(crate::simd::Vector {
                dst: d,
                x,
                y,
                op,
                bits,
            }));
        }
        self.vector_halves(op, r, rm, aligned)
    }
    fn vector_halves(&mut self, op: u8, r: u8, rm: Operand, aligned: bool) -> Option<()> {
        let b = self.b;
        let base = VECTOR + 2 * r;
        let addr = self.vector_address(rm, aligned);
        if let Some(a) = addr {
            if matches!(op, 0x10 | 0x11 | 0x28 | 0x29 | 0x6f | 0x7f) {
                b.transfer(a, base, matches!(op, 0x10 | 0x28 | 0x6f));
                return Some(());
            }
        }
        if matches!(op,0x60..=0x62|0x68..=0x6a|0x6c|0x6d) {
            let high = u8::from(matches!(op, 0x68..=0x6a | 0x6d));
            let bits = if op >= 0x6c { 64 } else { 8 << (op & 3) };
            let a = Reg(base + high);
            let other = match rm {
                Operand::Register(n) => Reg(VECTOR + 2 * n + high),
                _ => {
                    // A full-width memory source can fault in either half.
                    let addr = addr?;
                    let pair = [b.load(addr, 64), b.load(b.alu(Add, addr, Imm(8)), 64)];
                    pair[usize::from(high)]
                }
            };
            let halves = b.interleave(bits, a, other);
            b.write(base, halves[0]);
            b.write(base + 1, halves[1]);
            return Some(());
        }
        for half in 0..2 {
            let dest = base + half;
            let operand = match (rm, addr) {
                (Operand::Register(reg), _) => Operand::Register(crate::VECTOR + 2 * reg + half),
                (_, Some(a)) => Operand::Memory(b.alu(Add, a, Imm(u64::from(half) * 8)), false),
                _ => return None,
            };
            if matches!(op, 0x11 | 0x29 | 0x7f) {
                match operand {
                    Operand::Memory(a, _) => b.store(a, 64, Reg(dest)),
                    Operand::Register(n) => b.write(n, Reg(dest)),
                    _ => unreachable!(),
                }
                continue;
            }
            let value = match operand {
                Operand::Memory(a, _) => b.load(a, 64),
                _ => self.get(operand, 64),
            };
            let v = match op {
                0x51 | 0x58 | 0x59 | 0x5c | 0x5e => {
                    let how = match op {
                        0x51 => Float::Sqrt,
                        0x58 => Float::Add,
                        0x59 => Float::Mul,
                        0x5c => Float::Sub,
                        _ => Float::Div,
                    };
                    b.packed_float(how, if self.word { 64 } else { 32 }, Reg(dest), value)
                }
                0x10 | 0x28 | 0x6f => value,
                _ => self.integer_half(op, Reg(dest), value)?,
            };
            b.write(dest, v)
        }
        Some(())
    }
    pub(super) fn move_lane(&mut self, op: u8) -> Option<()> {
        let b = self.b;
        let (r, rm) = self.modrm(64)?;
        let dst = VECTOR + 2 * r;
        if self.repeat == 0xf3 && op == 0x7e && !self.word {
            let source = match rm {
                Operand::Register(reg) => Reg(VECTOR + reg * 2),
                _ => self.get(rm, 64),
            };
            b.write(dst, source);
            b.write(dst + 1, Imm(0));
            return Some(());
        }
        if !self.word || self.repeat != 0 {
            return None;
        }
        let bits = if self.rex & 8 != 0 { 64 } else { 32 };
        match op {
            0x6e => {
                b.write(dst, self.get(rm, bits));
                b.write(dst + 1, Imm(0))
            }
            0x7e => self.put(rm, bits, Reg(dst)),
            0xd6 => match rm {
                Operand::Register(n) => {
                    b.write(VECTOR + 2 * n, Reg(dst));
                    b.write(VECTOR + 2 * n + 1, Imm(0))
                }
                _ => self.put(rm, 64, Reg(dst)),
            },
            _ => return None,
        }
        Some(())
    }

    pub(super) fn scalar(&mut self, op: u8) -> Option<()> {
        let b = self.b;
        let bits = match (op, self.word, self.repeat) {
            (0x2e | 0x2f, true, 0) => 64,
            (0x2e | 0x2f, false, 0) => 32,
            (0x2e | 0x2f, _, _) => return None,
            (_, false, 0xf2) => 64,
            (_, false, 0xf3) => 32,
            _ => return None,
        };
        let (r, rm) = self.modrm(64)?;
        let dst = VECTOR + 2 * r;
        let value = b.low(Reg(dst), bits);
        let write = |slot, v| {
            self.put(
                Operand::Register(slot),
                64,
                if bits == 32 {
                    b.alu(
                        Or,
                        b.alu(And, Reg(slot), Imm(0xffffffff00000000)),
                        b.low(v, 32),
                    )
                } else {
                    v
                },
            )
        };
        if op == 0x2a {
            let width = if self.rex & 8 != 0 { 64 } else { 32 };
            write(dst, b.int_float(bits, self.get(rm, width), width, false));
            return Some(());
        }
        if op == 0x11 {
            match rm {
                Operand::Register(reg) => write(VECTOR + 2 * reg, value),
                _ => self.put(rm, bits, value),
            }
            return Some(());
        }
        let source = match rm {
            Operand::Register(reg) => b.low(Reg(VECTOR + reg * 2), bits),
            _ => self.get(rm, bits),
        };
        match op {
            0x10 if matches!(rm, Operand::Memory(..)) => {
                b.write(dst, source);
                b.write(dst + 1, Imm(0))
            }
            0x10 => write(dst, source),
            0x2c | 0x2d => {
                let width = if self.rex & 8 != 0 { 64 } else { 32 };
                let op = crate::simd::Sse::Integer {
                    width,
                    truncate: op == 0x2c,
                };
                b.write(r, b.step(crate::ir::Op::Sse(op, bits), source, Imm(0)))
            }
            0x2e | 0x2f => {
                if let Operand::Register(reg) = rm {
                    b.comparison.set(Some(crate::simd::Comparison {
                        branch_only: false,
                        signaling: op == 0x2f,
                        guest: b.guest,
                        bits,
                        x: dst,
                        y: Some(VECTOR + reg * 2),
                    }));
                }
                let [x, y] = b.sse_compare(bits, value, source, op == 0x2f);
                b.compare_float(bits, x, y)
            }
            _ => {
                let op = match op {
                    0x51 => Float::Sqrt,
                    0x58 => Float::Add,
                    0x59 => Float::Mul,
                    0x5c => Float::Sub,
                    0x5e => Float::Div,
                    _ => return None,
                };
                if let Operand::Register(reg) = rm {
                    b.scalar.set(Some(crate::simd::Scalar {
                        flags_live: true,
                        guest: b.guest,
                        op,
                        bits,
                        dst,
                        x: dst,
                        y: VECTOR + reg * 2,
                    }));
                }
                write(dst, b.float(op, bits, value, source))
            }
        }
        Some(())
    }
}

impl Reader<'_> {
    /// Legacy MIN and MAX choose the second operand on ties and NaNs.
    /// VEX comparisons extend the eight legacy predicates to 32.
    pub(super) fn float_selection(&mut self, op: u8, vex: bool) -> Option<()> {
        let b = self.b;
        let (bits, scalar) = match (self.word, self.repeat) {
            (false, 0) => (32, false),
            (true, 0) => (64, false),
            (false, 0xf3) => (32, true),
            (false, 0xf2) => (64, true),
            _ => return None,
        };
        let (r, rm) = self.modrm(64)?;
        let predicate = if op == 0xc2 {
            self.byte()? & if vex { 31 } else { 7 }
        } else {
            0
        };
        let base = self.vector_address(rm, !scalar);
        for half in 0..if scalar { 1 } else { 2 } {
            let dst = VECTOR + r * 2 + half;
            let src = match rm {
                Operand::Register(reg) => Reg(VECTOR + reg * 2 + half),
                _ => b.load(
                    b.alu(Add, base?, Imm(u64::from(half) * 8)),
                    if scalar { bits } else { 64 },
                ),
            };
            let mut result = if scalar && bits == 32 {
                b.alu(And, Reg(dst), Imm(0xffff_ffff_0000_0000))
            } else {
                Imm(0)
            };
            for shift in (0..if scalar { bits } else { 64 }).step_by(bits.into()) {
                let offset = Imm(shift.into());
                let lane = |v| b.low(b.alu(Shr, v, offset), bits);
                let (x, y) = (lane(Reg(dst)), lane(src));
                // Bit four reverses the choice of signaling comparison.
                let signaling =
                    op != 0xc2 || (matches!(predicate & 3, 1 | 2) ^ (predicate & 16 != 0));
                let [x, y] = b.sse_compare(bits, x, y, signaling);
                let value = if op == 0xc2 {
                    let [less, equal, unordered] = b.float_order(bits, x, y);
                    let matched = match predicate & 11 {
                        0 => equal,
                        1 => less,
                        2 => b.alu(Or, less, equal),
                        3 => unordered,
                        8 => b.alu(Or, equal, unordered),
                        9 => b.alu(Or, less, unordered),
                        10 => b.alu(Or, b.alu(Or, less, equal), unordered),
                        _ => Imm(0),
                    };
                    let bit = if predicate & 4 == 0 {
                        matched
                    } else {
                        b.invert(matched)
                    };
                    b.low(b.alu(Sub, Imm(0), bit), bits)
                } else {
                    let choose = if op == 0x5d {
                        b.float_order(bits, x, y)[0]
                    } else {
                        b.float_order(bits, y, x)[0]
                    };
                    b.select(choose, x, y)
                };
                result = b.alu(Or, result, b.alu(Shl, value, offset));
            }
            b.write(dst, result);
        }
        Some(())
    }
}

impl Reader<'_> {
    /// SSE3 horizontal and alternating arithmetic, lane duplication
    /// and the unaligned integer load. MOVDDUP reads only eight bytes.
    pub(super) fn sse3(&mut self, op: u8) -> Option<()> {
        let double = match (op, self.word, self.repeat) {
            (0x12 | 0xf0, false, 0xf2) => true,
            (0x12 | 0x16, false, 0xf3) => false,
            (0x7c | 0x7d | 0xd0, true, 0) => true,
            (0x7c | 0x7d | 0xd0, false, 0xf2) => false,
            _ => return None,
        };
        let b = self.b;
        let (r, rm) = self.modrm(64)?;
        let dst = VECTOR + 2 * r;
        if op == 0xf0 {
            b.transfer(self.addr(rm, true)?, dst, true);
            return Some(());
        }
        if double && op == 0x12 {
            let lo = match rm {
                Operand::Register(n) => Reg(VECTOR + 2 * n),
                _ => self.get(rm, 64),
            };
            b.write(dst, lo);
            b.write(dst + 1, lo);
            return Some(());
        }
        let src = self.xmm_source(rm, true)?;
        let old = [Reg(dst), Reg(dst + 1)];
        let split = |x| [b.low(x, 32), b.alu(Shr, x, Imm(32))];
        let pair = |x, y| b.alu(Or, x, b.alu(Shl, y, Imm(32)));
        for half in 0..2 {
            let value = match op {
                0x12 | 0x16 => {
                    let lane = split(src[half])[usize::from(op == 0x16)];
                    pair(lane, lane)
                }
                0xd0 if double => b.float(
                    if half == 0 { Float::Sub } else { Float::Add },
                    64,
                    old[half],
                    src[half],
                ),
                0xd0 => {
                    let [a, b0] = split(old[half]);
                    let [c, d] = split(src[half]);
                    pair(
                        b.float(Float::Sub, 32, a, c),
                        b.float(Float::Add, 32, b0, d),
                    )
                }
                _ => {
                    let how = if op == 0x7c { Float::Add } else { Float::Sub };
                    let [a, c] = if half == 0 { old } else { src };
                    if double {
                        b.float(how, 64, a, c)
                    } else {
                        let reduce = |x| {
                            let [lo, hi] = split(x);
                            b.float(how, 32, lo, hi)
                        };
                        pair(reduce(a), reduce(c))
                    }
                }
            };
            b.write(dst + half as u8, value);
        }
        Some(())
    }
}

impl Reader<'_> {
    /// One MMX register or either half of an XMM register.
    pub(super) fn integer_half(
        &self,
        op: u8,
        x: crate::ir::Value,
        value: crate::ir::Value,
    ) -> Option<crate::ir::Value> {
        let b = self.b;
        Some(match op {
            0x54 | 0xdb => b.alu(And, x, value),
            0x55 | 0xdf => b.alu(And, b.alu(Xor, x, Imm(u64::MAX)), value),
            0x56 | 0xeb => b.alu(Or, x, value),
            0x57 | 0xef => b.alu(Xor, x, value),
            0x64..=0x66 => b.lanes(Lane::Greater(true), 8 << (op - 0x64), x, value),
            0xd5 => b.packed(Mul, 16, x, value),
            0xd8 | 0xd9 | 0xdc | 0xdd | 0xe8 | 0xe9 | 0xec | 0xed => {
                let signed = op & 0x20 != 0;
                let how = if op & 4 == 0 {
                    Lane::SaturatingSub(signed)
                } else {
                    Lane::SaturatingAdd(signed)
                };
                b.lanes(how, 8 << (op & 1), x, value)
            }
            0xda | 0xde => b.lanes(
                if op == 0xda {
                    Lane::Min(false)
                } else {
                    Lane::Max(false)
                },
                8,
                x,
                value,
            ),
            0xea | 0xee => b.lanes(
                if op == 0xea {
                    Lane::Min(true)
                } else {
                    Lane::Max(true)
                },
                16,
                x,
                value,
            ),
            0xe0 | 0xe3 => b.lanes(Lane::Average, if op == 0xe0 { 8 } else { 16 }, x, value),
            0xe4 | 0xe5 => b.lanes(Lane::MultiplyHigh(op == 0xe5), 16, x, value),
            0x74..=0x76 => b.packed(Eq, 8 << (op - 0x74), x, value),
            0xd4 => b.alu(Add, x, value),
            0xf8..=0xfb => b.packed(Sub, 8 << (op - 0xf8), x, value),
            0xfc..=0xfe => b.packed(Add, 8 << (op - 0xfc), x, value),

            _ => return None,
        })
    }
}
