//! F16C works on four or eight values. Integer significands allow all
//! four rounding directions independently of the host and ignore FTZ
//! for half-precision outputs. Accumulate exceptions until the last
//! potentially faulting memory operation has succeeded.
use super::*;

impl Reader<'_> {
    pub(super) fn half_precision(&mut self, v: &Vex) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let b = self.b;
        let mut status = b.step(Op::ReadMxcsr, Imm(0), Imm(0));
        if v.op == 0x13 {
            let source = self.vector_input(rm, if v.long { 128 } else { 64 })?;
            b.lanes_to(r, v.long, |high| {
                let word = source[usize::from(high)];
                let mut lane = [Imm(0); 2];
                for i in 0..4u8 {
                    let input = b.low(b.alu(Shr, word, Imm(u64::from(i * 16))), 16);
                    let (value, invalid) = b.expand_half(input);
                    status = b.alu(Or, status, invalid);
                    let slot = &mut lane[usize::from(i / 2)];
                    *slot = b.alu(Or, *slot, b.alu(Shl, value, Imm(u64::from((i % 2) * 32))));
                }
                Some(lane)
            })?;
        } else {
            let control = self.byte()?;
            let mode = if control & 4 == 0 {
                Imm(u64::from(control & 3))
            } else {
                b.low(b.alu(Shr, status, Imm(13)), 2)
            };
            let mut result = [Imm(0); 2];
            for (n, slot) in result.iter_mut().enumerate().take(1 + usize::from(v.long)) {
                for i in 0..4u8 {
                    let input = b.element_at(pair(r, n != 0), i, 32);
                    let (value, flags) = b.reduce_half(input, mode);
                    status = b.alu(Or, status, flags);
                    *slot = b.alu(Or, *slot, b.alu(Shl, value, Imm(u64::from(16 * i))));
                }
            }
            match rm {
                Operand::Register(dst) => b.write_xmm(dst, result),
                _ if v.long => {
                    b.step(Op::StoreQuad(result[1]), self.addr(rm, true)?, result[0]);
                }
                _ => self.put(rm, 64, result[0]),
            }
        }
        b.step(Op::WriteMxcsr, status, Imm(0));
        Some(())
    }
}

impl Builder {
    fn expand_half(&self, x: Value) -> (Value, Value) {
        let magnitude = self.low(x, 15);
        let sign = self.alu(Shl, self.alu(And, x, Imm(0x8000)), Imm(16));
        let shifted = self.alu(Shl, magnitude, Imm(13));
        let normal = self.alu(Add, shifted, Imm(112 << 23));
        // A subnormal half with leading bit p represents 2^(p-24)
        // times a normalized significand. It always fits in binary32.
        let p = self.alu(Sub, Imm(63), self.alu(Clz, magnitude, Imm(0)));
        let fraction = self.alu(Shl, magnitude, self.alu(Sub, Imm(23), p));
        let sub = self.alu(
            Or,
            self.alu(Shl, self.alu(Add, p, Imm(103)), Imm(23)),
            self.low(fraction, 23),
        );
        let tiny = self.select(self.alu(Eq, magnitude, Imm(0)), Imm(0), sub);
        let finite = self.select(self.alu(Less, magnitude, Imm(1024)), tiny, normal);
        let nan = self.alu(Less, Imm(0x7c00), magnitude);
        let special = self.alu(
            Or,
            shifted,
            self.select(nan, Imm(0x7fc00000), Imm(0x7f800000)),
        );
        let value = self.select(self.alu(Less, magnitude, Imm(0x7c00)), finite, special);
        let invalid = self.alu(And, nan, self.invert(self.bit(x, 9)));
        (self.alu(Or, sign, value), invalid)
    }

    fn reduce_half(&self, x: Value, mode: Value) -> (Value, Value) {
        let x = self.sse_input(32, x);
        let negative = self.bit(x, 31);
        let abs = self.low(x, 31);
        let exponent = self.alu(Shr, abs, Imm(23));
        let tiny = self.alu(Less, exponent, Imm(113));
        let nonzero = self.invert(self.alu(Eq, abs, Imm(0)));
        let denormal = self.alu(And, nonzero, self.alu(Eq, exponent, Imm(0)));
        let significand = self.select(
            self.alu(Eq, exponent, Imm(0)),
            abs,
            self.alu(Or, self.low(abs, 23), Imm(1 << 23)),
        );
        // Rounding needs the retained bits and the comparison of the
        // remainder with half a unit. Beyond 24 places only stickiness
        // can affect the result, even for directed rounding.
        let distance = self.select(
            self.alu(Less, exponent, Imm(102)),
            Imm(25),
            self.alu(Sub, Imm(126), exponent),
        );
        let shift = self.select(tiny, distance, Imm(13));
        let unit = self.alu(Shl, Imm(1), shift);
        let rem = self.alu(And, significand, self.alu(Sub, unit, Imm(1)));
        let inexact = self.invert(self.alu(Eq, rem, Imm(0)));
        let retained = self.select(
            tiny,
            self.alu(Shr, significand, shift),
            self.alu(Sub, self.alu(Shr, abs, Imm(13)), Imm(112 << 10)),
        );
        let half = self.alu(Shr, unit, Imm(1));
        let tie = self.alu(And, self.alu(Eq, half, rem), self.bit(retained, 0));
        let nearest = self.alu(Eq, mode, Imm(0));
        let away = self.alu(Eq, mode, self.alu(Sub, Imm(2), negative));
        let up = self.select(
            nearest,
            self.alu(Or, tie, self.alu(Less, half, rem)),
            self.alu(And, away, inexact),
        );
        let rounded = self.alu(Add, retained, up);
        let overflow = self.alu(Less, Imm(0x7bff), rounded);
        let limit = self.select(self.alu(Or, nearest, away), Imm(0x7c00), Imm(0x7bff));
        let finite = self.select(overflow, limit, rounded);
        let nan = self.alu(Less, Imm(0x7f800000), abs);
        let special = self.select(
            nan,
            self.alu(Or, Imm(0x7e00), self.low(self.alu(Shr, abs, Imm(13)), 10)),
            Imm(0x7c00),
        );
        let exceptional = self.alu(Eq, exponent, Imm(255));
        let value = self.alu(
            Or,
            self.alu(Shl, negative, Imm(15)),
            self.select(exceptional, special, finite),
        );
        let invalid = self.alu(And, nan, self.invert(self.bit(x, 22)));
        let mut flags = Imm(0);
        for (bit, condition) in [
            (1, denormal),
            (3, overflow),
            (
                4,
                self.alu(And, self.alu(Less, rounded, Imm(1024)), inexact),
            ),
            (5, self.alu(Or, inexact, overflow)),
        ] {
            flags = self.alu(Or, flags, self.alu(Shl, condition, Imm(bit)));
        }
        (value, self.select(exceptional, invalid, flags))
    }
}
