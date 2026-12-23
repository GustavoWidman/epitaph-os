//! Host arithmetic supplies rounding and cumulative IEEE status.
//! Keep the guest's NaN choice explicit. For a comparison, order the
//! bit patterns as integers after folding the two zeros together.

pub(crate) mod fused;
pub(crate) mod round;

use crate::ir::{
    mask,
    Alu::{self, *},
    Builder, Op,
    Value::{self, *},
};
use crate::{Arch, A, C, N, P, V, Z};

#[derive(Clone, Copy, Debug)]
pub(super) enum Float {
    Add,
    Sub,
    Mul,
    Div,
    Sqrt,
}

/// Operations with observable SSE exception state, including comparisons
/// whose numeric predicate is computed from the input bit patterns.
#[derive(Clone, Copy, Debug)]
pub(super) enum Sse {
    Compare(bool),
    Precision,
    Reciprocal { root: bool },
    Integer { width: u8, truncate: bool },
}

/// Scalar comparisons with a register or an implicit positive zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Comparison {
    /// A following branch is the only reader of these flags.
    pub branch_only: bool,
    pub signaling: bool,
    pub guest: Arch,
    pub bits: u8,
    pub x: u8,
    pub y: Option<u8>,
}

/// Registers for a scalar arithmetic operation. Arm clears the other
/// lanes and legacy SSE preserves them. The ordinary expression handles
/// NaN selection when the host and guest rules differ.
#[derive(Clone, Copy, Debug)]
pub(super) struct Scalar {
    pub flags_live: bool,
    pub guest: Arch,
    pub op: Float,
    pub bits: u8,
    pub dst: u8,
    pub x: u8,
    pub y: u8,
}

#[derive(Clone, Copy)]
pub(super) enum Lane {
    Greater(bool),
    LeadingZeros,
    Test,
    Shift(bool),
    Min(bool),
    Max(bool),
    Average,
    MultiplyHigh(bool),
    SaturatingAdd(bool),
    SaturatingSub(bool),
}

/// Register-only operations that can use a whole host vector. Slots
/// refer to the low halves. The ordinary steps keep both halves visible
/// to liveness and provide a reference on hosts without a matching op.
#[derive(Clone, Copy, Debug)]
pub(super) struct Vector {
    pub dst: u8,
    pub x: u8,
    pub y: u8,
    pub op: Packed,
    pub bits: u8,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Packed {
    Copy,
    And,
    Or,
    Xor,
    Bic,
    Add,
    Sub,
    Mul,
    Equal,
    Greater,
    Min(bool),
    Max(bool),
    SaturatingAdd(bool),
    SaturatingSub(bool),
    Average,
    Zip(bool),
    Carryless(u8),
    Aes(Aes),
    Sha(Sha),
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Sha {
    Next,
    Message1,
    Message2,
    Rounds(u8),
    Rounds256,
    Schedule1,
    Schedule2,
}

impl Sha {
    pub const K: [u32; 4] = [0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6];
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Aes {
    Round { decrypt: bool, last: bool },
    InverseMix,
    Keygen(u8),
}

pub(super) fn quiet_bit(bits: u8) -> u8 {
    if bits == 64 {
        51
    } else {
        22
    }
}

fn infinity(bits: u8) -> u64 {
    if bits == 64 {
        f64::INFINITY.to_bits()
    } else {
        f32::INFINITY.to_bits().into()
    }
}

impl Builder {
    pub(super) fn int_float(&self, bits: u8, x: Value, width: u8, unsigned: bool) -> Value {
        if !unsigned || width == 32 {
            let arg = if unsigned {
                self.low(x, width)
            } else {
                self.signed(x, width)
            };
            return self.step(Op::SignedFloat(bits), arg, Imm(0));
        }
        // Both hosts can convert signed 64-bit integers. For the upper
        // unsigned half, retain a sticky low bit before scaling back.
        // This keeps halfway cases distinct from values just above them.
        let high = self.bit(x, 63);
        let half = self.alu(Or, self.alu(Shr, x, Imm(1)), self.low(x, 1));
        let rounded = self.step(Op::SignedFloat(bits), self.select(high, half, x), Imm(0));
        let double = self.step(Op::Float(Float::Add, bits), rounded, rounded);
        self.select(high, double, rounded)
    }

    pub(super) fn signaling(&self, value: Value, bits: u8) -> Value {
        self.alu(
            And,
            self.nan(value, bits),
            self.invert(self.bit(value, quiet_bit(bits))),
        )
    }

    pub(super) fn default_nan(&self, value: Value, bits: u8) -> Value {
        let canonical = infinity(bits) | (1 << quiet_bit(bits));
        self.select(
            self.alu(And, self.bit(Reg(crate::FPCR), 25), self.nan(value, bits)),
            Imm(canonical),
            value,
        )
    }

    /// FPUnpack flushes only nonzero subnormals and preserves their sign.
    pub(super) fn arm_input(&self, value: Value, bits: u8, enabled: Value) -> Value {
        let magnitude = self.low(value, bits - 1);
        let tiny = self.alu(
            Less,
            self.alu(Sub, magnitude, Imm(1)),
            Imm((1 << (quiet_bit(bits) + 1)) - 1),
        );
        let flush = self.alu(And, tiny, self.bit(Reg(crate::FPCR), 24));
        self.raise(self.alu(Shl, self.alu(And, enabled, flush), Imm(7)));
        self.select(flush, self.alu(And, value, Imm(1 << (bits - 1))), value)
    }

    /// Round before testing the range. Negative fractions that round to
    /// zero are representable even for an unsigned destination.
    pub(super) fn arm_integer(
        &self,
        bits: u8,
        value: Value,
        width: u8,
        unsigned: bool,
        mode: u64,
    ) -> Value {
        let value = self.arm_input(value, bits, Imm(1));
        let (x, _, inexact) = round::integral(self, value, bits, Imm(mode));
        let (bias, fraction) = if bits == 64 { (1023, 52) } else { (127, 23) };
        let sign = self.bit(x, bits - 1);
        let abs = self.low(x, bits - 1);
        let exponent = self.alu(Shr, abs, Imm(fraction));
        let significand = self.alu(Or, self.low(x, fraction as u8), Imm(1 << fraction));
        let pivot = Imm(bias + fraction);
        let mag = self.select(
            self.alu(Less, exponent, pivot),
            self.alu(Shr, significand, self.alu(Sub, pivot, exponent)),
            self.alu(Shl, significand, self.alu(Sub, exponent, pivot)),
        );
        let mag = self.select(self.alu(Eq, abs, Imm(0)), Imm(0), mag);
        let bound = (bias + u64::from(width) - u64::from(!unsigned)) << fraction;
        let (negative_max, positive_max, negative_limit) = if unsigned {
            (0, mask(width), 1)
        } else {
            (1 << (width - 1), mask(width - 1), bound + 1)
        };
        let fits = self.alu(
            Less,
            abs,
            self.select(sign, Imm(negative_limit), Imm(bound)),
        );
        let result = self.select(
            fits,
            self.select(sign, self.alu(Sub, Imm(0), mag), mag),
            self.select(sign, Imm(negative_max), Imm(positive_max)),
        );
        self.raise(self.select(fits, self.alu(Shl, inexact, Imm(4)), Imm(1)));
        self.low(self.select(self.nan(x, bits), Imm(0), result), width)
    }

    pub(super) fn nan(&self, x: Value, bits: u8) -> Value {
        self.alu(Less, Imm(infinity(bits)), self.low(x, bits - 1))
    }

    pub(super) fn float(&self, how: Float, bits: u8, x: Value, y: Value) -> Value {
        // Square root has just the source operand. A NaN in the old
        // destination must never influence the result.
        let x = if matches!(how, Float::Sqrt) { y } else { x };
        let [x, y] = if self.guest == Arch::Arm {
            [x, y].map(|v| self.arm_input(v, bits, Imm(1)))
        } else {
            [x, y]
        };
        let raw = self.step(Op::Float(how, bits), x, y);
        // An x86 host executes the guest arithmetic with the same
        // operands and MXCSR. Preserve that CPU's NaN selection.
        if self.native_sse {
            return raw;
        }
        let quiet = 1 << quiet_bit(bits);
        let sign = if self.guest == Arch::X86 {
            1 << (bits - 1)
        } else {
            0
        };
        let invalid = Imm(sign | infinity(bits) | quiet);
        let exceptional = self.select(self.nan(y, bits), self.alu(Or, y, Imm(quiet)), invalid);
        let mut nan = self.select(self.nan(x, bits), self.alu(Or, x, Imm(quiet)), exceptional);
        // Intel SDM volume 1, table 4-8. SSE selects its first NaN,
        // quieting it even if the other source is already quiet.
        // Arm prioritizes signaling NaNs.
        if self.guest == Arch::Arm {
            let prefer_y = self.alu(
                And,
                self.signaling(y, bits),
                self.invert(self.signaling(x, bits)),
            );
            nan = self.select(
                self.bit(Reg(crate::FPCR), 25),
                invalid,
                self.select(prefer_y, exceptional, nan),
            );
        }
        self.select(self.nan(raw, bits), nan, raw)
    }

    pub(super) fn packed_float(&self, op: Float, bits: u8, x: Value, y: Value) -> Value {
        if bits == 64 {
            return self.float(op, bits, x, y);
        }
        let lane = |n| {
            let get = |v| self.low(self.alu(Shr, v, Imm(n)), 32);
            self.float(op, 32, get(x), get(y))
        };
        self.alu(Or, lane(0), self.alu(Shl, lane(32), Imm(32)))
    }

    pub(super) fn sse_compare(&self, bits: u8, x: Value, y: Value, signaling: bool) -> [Value; 2] {
        self.step(Op::Sse(Sse::Compare(signaling), bits), x, y);
        // Integer ordering and MIN/MAX selection must see the same
        // signed zeros as the hardware comparison with DAZ set.
        [x, y].map(|v| self.sse_input(bits, v))
    }

    pub(super) fn sse_input(&self, bits: u8, v: Value) -> Value {
        let daz = self.bit(Reg(crate::MXCSR), 6);
        let tiny = self.alu(
            Less,
            self.low(v, bits - 1),
            Imm(if bits == 64 { 1 << 52 } else { 1 << 23 }),
        );
        self.select(
            self.alu(And, tiny, daz),
            self.alu(And, v, Imm(1 << (bits - 1))),
            v,
        )
    }

    /// Return ordered less-than, ordered equality and unordered.
    pub(super) fn float_order(&self, bits: u8, x: Value, y: Value) -> [Value; 3] {
        let key = |v| {
            let magnitude = self.low(v, bits - 1);
            let sign = Imm(1 << (bits - 1));
            self.select(
                self.bit(v, bits - 1),
                self.alu(Sub, sign, magnitude),
                self.alu(Add, sign, magnitude),
            )
        };
        let unordered = self.alu(Or, self.nan(x, bits), self.nan(y, bits));
        let (left, right) = (key(x), key(y));
        let less = self.alu(And, self.invert(unordered), self.alu(Less, left, right));
        let equal = self.alu(And, self.invert(unordered), self.alu(Eq, left, right));
        [less, equal, unordered]
    }

    pub(super) fn compare_float(&self, bits: u8, x: Value, y: Value) {
        let [less, equal, unordered] = self.float_order(bits, x, y);
        match self.guest {
            Arch::Arm => {
                self.write(N, less);
                self.write(Z, equal);
                self.write(C, self.invert(less));
                self.write(V, unordered)
            }
            Arch::X86 => {
                self.write(C, self.alu(Or, less, unordered));
                self.write(P, unordered);
                self.write(Z, self.alu(Or, equal, unordered));
                for flag in [N, V, A] {
                    self.write(flag, Imm(0))
                }
            }
        }
    }

    /// SSE2 and Advanced SIMD use the same lane order. Restrict
    /// intermediate results to a half vector only after comparison.
    pub(super) fn lanes(&self, op: Lane, bits: u8, x: Value, y: Value) -> Value {
        use Lane::*;
        let mut result = Imm(0);
        let max = mask(bits);
        let sign = 1u64 << (bits - 1);
        for shift in (0..64).step_by(bits as usize) {
            let get = |v| self.low(self.alu(Shr, v, Imm(shift)), bits);
            let (a, b) = (get(x), get(y));
            let greater = |signed: bool| {
                let key = |v| {
                    if signed {
                        self.alu(Xor, v, Imm(sign))
                    } else {
                        v
                    }
                };
                self.alu(Less, key(b), key(a))
            };
            let lane = match op {
                LeadingZeros => self.alu(Sub, self.alu(Clz, a, Imm(0)), Imm(u64::from(64 - bits))),
                Test => self.alu(Sub, self.alu(Eq, self.alu(And, a, b), Imm(0)), Imm(1)),
                Shift(signed) => {
                    // Only the low byte of the shift operand participates.
                    let n = self.low(b, 8);
                    let limit = Imm(bits.into());
                    let left = self.select(self.alu(Less, n, limit), self.alu(Shl, a, n), Imm(0));
                    let distance = self.alu(Sub, Imm(256), n);
                    let valid = self.alu(Less, distance, limit);
                    let right = if signed {
                        self.alu(
                            Sar,
                            self.signed(a, bits),
                            self.select(valid, distance, Imm((bits - 1).into())),
                        )
                    } else {
                        self.select(valid, self.alu(Shr, a, distance), Imm(0))
                    };
                    self.select(self.bit(n, 7), right, left)
                }
                Greater(signed) => self.alu(Sub, Imm(0), greater(signed)),
                Min(signed) => self.select(greater(signed), b, a),
                Max(signed) => self.select(greater(signed), a, b),
                Average => self.alu(Shr, self.alu(Add, self.alu(Add, a, b), Imm(1)), Imm(1)),
                MultiplyHigh(signed) => {
                    let extend = |v| if signed { self.signed(v, bits) } else { v };
                    self.alu(Shr, self.alu(Mul, extend(a), extend(b)), Imm(bits.into()))
                }
                SaturatingAdd(signed) | SaturatingSub(signed) => {
                    let add = matches!(op, SaturatingAdd(_));
                    // Bias signed operands into the unsigned order. The
                    // intermediate needs one extra bit at either end.
                    let biased = |v| {
                        if signed {
                            self.alu(Xor, v, Imm(sign))
                        } else {
                            v
                        }
                    };
                    let rhs = if signed { self.signed(b, bits) } else { b };
                    let sum = self.alu(if add { Add } else { Sub }, biased(a), rhs);
                    let saturated = self.select(
                        self.bit(sum, 63),
                        Imm(0),
                        self.select(self.alu(Less, Imm(max), sum), Imm(max), sum),
                    );
                    biased(saturated)
                }
            };
            result = self.alu(Or, result, self.alu(Shl, self.low(lane, bits), Imm(shift)))
        }
        result
    }

    pub(super) fn shift_lanes(&self, how: Alu, width: u8, x: Value, count: u8) -> Value {
        self.shift_lanes_by(how, width, x, Imm(count.into()))
    }

    /// An SSE packed shift takes a full 64-bit count, saturating at
    /// the lane width. Arithmetic shifts continue to copy the sign bit.
    pub(super) fn shift_lanes_by(&self, how: Alu, width: u8, x: Value, count: Value) -> Value {
        let valid = self.alu(Less, count, Imm(width.into()));
        let n = if how == Sar {
            self.select(valid, count, Imm((width - 1).into()))
        } else {
            count
        };
        let mut value = Imm(0);
        for bit in (0..64).step_by(width as usize) {
            let part = self.alu(Shr, x, Imm(bit));
            let source = if how == Sar {
                self.signed(part, width)
            } else {
                self.low(part, width)
            };
            let shifted = self.alu(how, source, n);
            value = self.alu(Or, value, self.alu(Shl, self.low(shifted, width), Imm(bit)))
        }
        if how == Sar {
            value
        } else {
            self.select(valid, value, Imm(0))
        }
    }

    pub(super) fn interleave(&self, bits: u8, x: Value, y: Value) -> [Value; 2] {
        let mut halves = [Imm(0); 2];
        for n in 0..64 / bits {
            for (source, v) in [(0, x), (1, y)] {
                let shift = (2 * n + source) * bits;
                let part = &mut halves[usize::from(shift / 64)];
                let lane = self.low(self.alu(Shr, v, Imm(u64::from(n * bits))), bits);
                *part = self.alu(Or, *part, self.alu(Shl, lane, Imm(u64::from(shift % 64))));
            }
        }
        halves
    }

    pub(super) fn packed(&self, op: Alu, bits: u8, x: Value, y: Value) -> Value {
        let mut result = Imm(0);
        for at in (0..64).step_by(bits as usize) {
            let lane = |v| self.low(self.alu(Shr, v, Imm(at)), bits);
            let v = self.alu(op, lane(x), lane(y));
            let v = if op == Eq {
                self.alu(Sub, Imm(0), v)
            } else {
                v
            };
            result = self.alu(
                Or,
                result,
                self.alu(Shl, self.alu(And, v, Imm(mask(bits))), Imm(at)),
            )
        }
        result
    }
}
