//! String iterations and count-dependent shifts and rotates.

use super::*;

impl Reader<'_> {
    /// One iteration is a block exit. The next fetch tests the count
    /// before any memory access, including a zero count on entry.
    pub(super) fn string(&self, op: u8, bits: u8) {
        let b = self.b;
        let width = if self.short_addr { 32 } else { 64 };
        let count = b.low(Reg(RCX), width);
        if self.repeat != 0 {
            b.step(crate::ir::Op::SkipZero(None), count, b.address(self.next()));
        }
        let size = u64::from(bits / 8);
        let step = b.select(Reg(D), Imm(size.wrapping_neg()), Imm(size));
        let index = |r| {
            b.write(r, b.low(b.alu(Add, Reg(r), step), width));
            b.low(Reg(r), width)
        };
        let kind = op & !1;
        if !self.short_addr && self.segment.is_none() && matches!(kind, 0xa4 | 0xaa) {
            b.forms.borrow_mut().repeat = Some(crate::ir::Repeat {
                bits,
                counted: self.repeat != 0,
                copy: kind == 0xa4,
            });
        }
        let source = if matches!(kind, 0xa4 | 0xa6 | 0xac) {
            let mut addr = index(RSI);
            if let Some(base) = self.segment {
                addr = b.alu(Add, addr, Reg(base))
            }
            b.load(addr, bits)
        } else {
            b.low(Reg(RAX), bits)
        };
        let mut again = Imm(1);
        match kind {
            0xac => self.put(Operand::Register(RAX), bits, source),
            0xa4 | 0xaa => b.store(index(RDI), bits, source),
            _ => {
                let dest = b.load(index(RDI), bits);
                let result = b.low(b.alu(Sub, source, dest), bits);
                b.flags(Sub, source, dest, result, bits);
                let equal = b.alu(Eq, result, Imm(0));
                again = if self.repeat == 0xf3 {
                    equal
                } else {
                    b.invert(equal)
                };
            }
        }
        if self.repeat != 0 {
            let rest = b.low(b.alu(Sub, count, Imm(1)), width);
            b.write(RCX, rest);
            b.branch(
                b.alu(And, again, b.invert(b.alu(Eq, rest, Imm(0)))),
                self.pc,
                self.next(),
            )
        }
    }

    pub(super) fn double_shift(&mut self, op: u8, bits: u8) -> Option<()> {
        let (r, rm) = self.modrm(bits)?;
        let b = self.b;
        let count = if op & 1 == 0 {
            Imm(self.byte()?.into())
        } else {
            Reg(RCX)
        };
        let n = b.low(count, if bits == 64 { 6 } else { 5 });
        let zero = b.alu(Eq, n, Imm(0));
        let rest = b.alu(Sub, Imm(bits.into()), n);
        let x = self.get(rm, bits);
        let y = b.low(Reg(r), bits);
        let (left, right, carry) = if op & 8 == 0 {
            (b.alu(Shl, x, n), b.alu(Shr, y, rest), b.alu(Shr, x, rest))
        } else {
            (
                b.alu(Shl, y, rest),
                b.alu(Shr, x, n),
                b.alu(Shr, x, b.alu(Sub, n, Imm(1))),
            )
        };
        let result = b.select(zero, x, b.low(b.alu(Or, left, right), bits));
        b.flags(And, x, Imm(0), result, bits);
        for flag in [N, Z, P, A] {
            b.flag(flag, |v| b.select(zero, Reg(flag), v));
        }
        b.flag(C, |_| b.select(zero, Reg(C), b.low(carry, 1)));
        b.flag(V, |_| {
            b.select(zero, Reg(V), b.bit(b.alu(Xor, x, result), bits - 1))
        });
        self.put(rm, bits, result);
        Some(())
    }

    pub(super) fn shift(&mut self, op: u8, bits: u8) -> Option<()> {
        let (group, rm) = self.modrm(bits)?;
        let count = match op {
            0xc0 | 0xc1 => Imm(self.byte()?.into()),
            0xd0 | 0xd1 => Imm(1),
            _ => Reg(RCX),
        };
        let b = self.b;
        let kind = group & 7;
        if let Operand::Register(reg) = rm {
            if bits >= 32 && !matches!(kind, 2 | 3) {
                use crate::ir::{Shift, ShiftKind::*};
                b.forms.borrow_mut().shift = Some(Shift {
                    reg,
                    bits,
                    kind: match kind {
                        0 => RotateLeft,
                        1 => RotateRight,
                        4 | 6 => Left,
                        5 => Right,
                        7 => SignedRight,
                        _ => unreachable!(),
                    },
                    count: match count {
                        Imm(n) => Some(n as u8 & (bits - 1)),
                        _ => None,
                    },
                });
            }
        }
        let count = b.low(count, if bits == 64 { 6 } else { 5 });
        let count = if matches!(kind, 2 | 3) && bits < 32 {
            // The ring includes CF. After masking the shift count, at
            // most two conditional subtractions reduce it modulo 9 or 17.
            let reduce = |n, step: u8| {
                b.select(
                    b.alu(Less, n, Imm(step.into())),
                    n,
                    b.alu(Sub, n, Imm(step.into())),
                )
            };
            if bits == 8 {
                reduce(reduce(count, 18), 9)
            } else {
                reduce(count, 17)
            }
        } else {
            count
        };
        let zero = b.alu(Eq, count, Imm(0));
        let x = self.get(rm, bits);
        let sign = b.bit(x, bits - 1);
        let remaining = b.alu(Sub, Imm(bits.into()), count);
        let (result, carry, overflow) = match kind {
            0 | 1 => {
                let n = b.alu(And, count, Imm((bits - 1).into()));
                let other = b.alu(Sub, Imm(bits.into()), n);
                let (l, r) = if kind == 0 { (n, other) } else { (other, n) };
                let v = b.low(b.alu(Or, b.alu(Shl, x, l), b.alu(Shr, x, r)), bits);
                let msb = b.bit(v, bits - 1);
                let carry = if kind == 0 { b.bit(v, 0) } else { msb };
                let high = if kind == 0 { carry } else { b.bit(v, bits - 2) };
                (v, carry, b.alu(Xor, msb, high))
            }
            2 | 3 => {
                let minus_one = b.alu(Sub, count, Imm(1));
                let (direction, incoming, outgoing) = if kind == 2 {
                    (Shl, minus_one, remaining)
                } else {
                    (Shr, remaining, minus_one)
                };
                // Split the wraparound into two shifts so a count of one
                // never needs a host shift by the full register width.
                let other = if kind == 2 { Shr } else { Shl };
                let wrap = b.alu(other, b.alu(other, x, Imm(1)), remaining);
                let shifted = b.alu(direction, x, count);
                let cf = b.alu(Shl, Reg(C), incoming);
                let result = b.low(b.alu(Or, shifted, b.alu(Or, cf, wrap)), bits);
                let carry = b.low(b.alu(Shr, x, outgoing), 1);
                let second = if kind == 2 {
                    carry
                } else {
                    b.bit(result, bits - 2)
                };
                (
                    b.select(zero, x, result),
                    carry,
                    b.alu(Xor, b.bit(result, bits - 1), second),
                )
            }
            4 | 6 => {
                let v = b.low(b.alu(Shl, x, count), bits);
                let c = b.low(b.alu(Shr, x, remaining), 1);
                (v, c, b.alu(Xor, c, b.bit(v, bits - 1)))
            }
            5 | 7 => {
                let signed = kind == 7;
                let src = if signed { b.signed(x, bits) } else { x };
                let v = b.low(b.alu(if signed { Sar } else { Shr }, src, count), bits);
                let c = b.low(b.alu(Shr, src, b.alu(Sub, count, Imm(1))), 1);
                (v, c, if signed { Imm(0) } else { sign })
            }
            _ => return None,
        };
        if kind >= 4 {
            b.flags(And, x, Imm(0), result, bits);
            for flag in [N, Z, A, P] {
                b.flag(flag, |v| b.select(zero, Reg(flag), v))
            }
            b.flag(C, |_| b.select(zero, Reg(C), carry));
            b.flag(V, |_| b.select(zero, Reg(V), overflow));
        } else {
            b.write(C, b.select(zero, Reg(C), carry));
            b.write(V, b.select(zero, Reg(V), overflow))
        }
        self.put(rm, bits, result);
        Some(())
    }
}
