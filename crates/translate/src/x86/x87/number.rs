//! Binary arithmetic with a 64-bit explicit significand. The wide
//! accumulator places the units bit at position 126, leaving one bit
//! for a carry and 63 places below the retained significand.

use core::cmp::Ordering;

const BIAS: i32 = 16383;
const SPECIAL: i32 = BIAS + 1;
const INTEGER: u64 = 1 << 63;
const QUIET: u64 = 1 << 62;
const POINT: u32 = 126;
pub(super) const INVALID: u16 = 1;
pub(super) const DENORMAL: u16 = 2;
const DIVIDE_ZERO: u16 = 4;
const OVERFLOW: u16 = 8;
const UNDERFLOW: u16 = 16;
pub(super) const INEXACT: u16 = 32;
pub(super) const ROUNDED_UP: u16 = 1 << 9;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Number {
    pub negative: bool,
    exponent: i32,
    significand: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Format {
    precision: u32,
    maximum: i32,
}

impl Format {
    pub(super) fn extended(control: u16) -> Self {
        let precision = match (control >> 8) & 3 {
            0 => 24,
            2 => 53,
            _ => 64,
        };
        Self {
            precision,
            maximum: BIAS,
        }
    }
    fn binary(bits: u8) -> Self {
        match bits {
            32 => Self {
                precision: 24,
                maximum: 127,
            },
            64 => Self {
                precision: 53,
                maximum: 1023,
            },
            _ => unreachable!(),
        }
    }
}

fn sticky(x: u128, n: u32) -> u128 {
    if n >= 128 {
        return u128::from(x != 0);
    }
    let lost = x & ((1u128 << n) - 1);
    (x >> n) | u128::from(lost != 0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Rounding {
    Nearest,
    Down,
    Up,
    Zero,
}

impl Rounding {
    pub(super) fn new(control: u16) -> Self {
        [Self::Nearest, Self::Down, Self::Up, Self::Zero][usize::from((control >> 10) & 3)]
    }
    fn increment(self, negative: bool) -> bool {
        matches!((self, negative), (Self::Up, false) | (Self::Down, true))
    }
    fn round(self, negative: bool, mag: u128, drop: u32) -> (u128, u16) {
        if drop == 0 {
            return (mag, 0);
        }
        let whole = mag.checked_shr(drop).unwrap_or(0);
        let remainder = mag - whole.checked_shl(drop).unwrap_or(0);
        if remainder == 0 {
            return (whole, 0);
        }
        let up = if self == Self::Nearest {
            (1u128)
                .checked_shl(drop - 1)
                .is_some_and(|half| remainder > half || (remainder == half && whole & 1 != 0))
        } else {
            self.increment(negative)
        };
        (
            whole + u128::from(up),
            INEXACT | if up { ROUNDED_UP } else { 0 },
        )
    }
}

impl Number {
    pub(super) const INDEFINITE: Self = Self {
        negative: true,
        exponent: SPECIAL,
        significand: INTEGER | QUIET,
    };

    fn zero(negative: bool) -> Self {
        Self {
            negative,
            ..Self::default()
        }
    }
    fn infinity(negative: bool) -> Self {
        Self {
            negative,
            exponent: SPECIAL,
            significand: INTEGER,
        }
    }
    pub(super) fn is_zero(self) -> bool {
        self.significand == 0
    }
    fn infinite(self) -> bool {
        self.exponent == SPECIAL && self.significand == INTEGER
    }
    pub(super) fn nan(self) -> bool {
        self.exponent == SPECIAL && self.significand != INTEGER
    }
    pub(super) fn signaling(self) -> bool {
        self.nan() && self.significand & QUIET == 0
    }
    pub(super) fn quiet(mut self) -> Self {
        if self.nan() {
            self.significand |= QUIET;
        }
        self
    }

    /// Normalize an integer scaled by 2^(exponent-63).
    fn normalize(negative: bool, exponent: i32, significand: u64) -> Self {
        if significand == 0 {
            return Self::zero(negative);
        }
        let shift = significand.leading_zeros();
        Self {
            negative,
            exponent: exponent - shift as i32,
            significand: significand << shift,
        }
    }

    pub(super) fn integer(x: i64) -> Self {
        Self::normalize(x < 0, 63, x.unsigned_abs())
    }

    pub(super) fn extended(significand: u64, high: u16) -> Self {
        let negative = high >> 15 != 0;
        let field = high & 0x7fff;
        if field != 0 && significand & INTEGER == 0 {
            return Self::INDEFINITE;
        }
        Self::normalize(negative, i32::from(field.max(1)) - BIAS, significand)
    }

    pub(super) fn parts(self) -> (u64, u16) {
        let sign = u16::from(self.negative) << 15;
        if self.is_zero() {
            return (0, sign);
        }
        let field = self.exponent + BIAS;
        if field <= 0 {
            return (self.significand >> (1 - field), sign);
        }
        (self.significand, sign | field as u16)
    }

    pub(super) fn binary(raw: u64, bits: u8) -> (Self, u16) {
        let fmt = Format::binary(bits);
        let negative = raw >> (bits - 1) & 1 != 0;
        let field = ((raw >> (fmt.precision - 1)) as i32) & (2 * fmt.maximum + 1);
        let fraction = (raw << (64 - fmt.precision)) & !INTEGER;
        if field == 0 {
            return (
                Self::normalize(negative, 1 - fmt.maximum, fraction),
                if fraction == 0 { 0 } else { DENORMAL },
            );
        }
        let exponent = if field > 2 * fmt.maximum {
            SPECIAL
        } else {
            field - fmt.maximum
        };
        let value = Self {
            negative,
            exponent,
            significand: INTEGER | fraction,
        };
        (value.quiet(), if value.signaling() { INVALID } else { 0 })
    }

    /// Round once at the destination precision, including gradual
    /// underflow. The input's low bit includes all discarded nonzero bits.
    fn rounded(
        negative: bool,
        mut exponent: i32,
        mut mag: u128,
        fmt: Format,
        mode: Rounding,
    ) -> (Self, u16) {
        if mag == 0 {
            return (Self::zero(negative), 0);
        }
        let top = 127 - mag.leading_zeros();
        if top > POINT {
            mag = sticky(mag, 1);
        } else {
            mag <<= POINT - top;
        }
        exponent += top as i32 - POINT as i32;
        let tiny = (1 - fmt.maximum - exponent).max(0) as u32;
        let drop = POINT + 1 - fmt.precision + tiny;
        let (rounded, mut status) = mode.round(negative, mag, drop);
        if status & INEXACT != 0
            && crate::simd::round::tiny_after_rounding(
                mag,
                fmt.precision,
                tiny,
                mode == Rounding::Nearest,
                mode.increment(negative),
            )
        {
            status |= UNDERFLOW;
        }
        if rounded == 0 {
            return (Self::zero(negative), status);
        }
        let leading = 127 - rounded.leading_zeros();
        exponent += (leading + drop) as i32 - POINT as i32;
        if exponent > fmt.maximum {
            let infinity = mode == Rounding::Nearest || mode.increment(negative);
            let value = if infinity {
                Self::infinity(negative)
            } else {
                Self {
                    negative,
                    exponent: fmt.maximum,
                    significand: u64::MAX << (64 - fmt.precision),
                }
            };
            return (
                value,
                OVERFLOW | INEXACT | if infinity { ROUNDED_UP } else { 0 },
            );
        }
        let significand = if leading == 64 {
            INTEGER
        } else {
            (rounded as u64) << (63 - leading)
        };
        (
            Self {
                negative,
                exponent,
                significand,
            },
            status,
        )
    }

    pub(super) fn encode(self, bits: u8, mode: Rounding) -> (u64, u16) {
        let fmt = Format::binary(bits);
        let (x, status) = if self.exponent == SPECIAL {
            (self.quiet(), if self.signaling() { INVALID } else { 0 })
        } else {
            Self::rounded(
                self.negative,
                self.exponent,
                u128::from(self.significand) << 63,
                fmt,
                mode,
            )
        };
        let sign = u64::from(x.negative) << (bits - 1);
        if x.is_zero() {
            return (sign, status);
        }
        let field = if x.exponent == SPECIAL {
            2 * fmt.maximum + 1
        } else {
            x.exponent + fmt.maximum
        };
        let (field, fraction) = if field <= 0 {
            (0, x.significand >> (1 - field))
        } else {
            (field, x.significand & !INTEGER)
        };
        (
            sign | (field as u64) << (fmt.precision - 1) | fraction >> (64 - fmt.precision),
            status,
        )
    }

    pub(super) fn to_integer(self, bits: u8, mode: Rounding) -> (u64, u16) {
        let limit = 1u64 << (bits - 1);
        if self.exponent >= i32::from(bits) {
            return (limit, INVALID);
        }
        let (value, status) = mode.round(
            self.negative,
            self.significand.into(),
            (63 - self.exponent) as u32,
        );
        if value >= u128::from(limit) + u128::from(self.negative) {
            return (limit, INVALID);
        }
        let magnitude = value as u64;
        (
            if self.negative {
                magnitude.wrapping_neg()
            } else {
                magnitude
            },
            status,
        )
    }

    fn magnitude(self) -> (bool, i32, u64) {
        (!self.is_zero(), self.exponent, self.significand)
    }
    pub(super) fn compare(self, other: Self) -> Option<Ordering> {
        if self.nan() || other.nan() {
            return None;
        }
        if self.is_zero() && other.is_zero() {
            return Some(Ordering::Equal);
        }
        if self.negative != other.negative {
            return Some(other.negative.cmp(&self.negative));
        }
        let cmp = self.magnitude().cmp(&other.magnitude());
        Some(if self.negative { cmp.reverse() } else { cmp })
    }

    pub(super) fn arithmetic(self, mut rhs: Self, op: super::Binary, control: u16) -> (Self, u16) {
        use super::Binary::*;
        let mode = Rounding::new(control);
        let fmt = Format::extended(control);
        if self.nan() || rhs.nan() {
            let invalid = self.signaling() || rhs.signaling();
            let x = if !rhs.nan()
                || (self.nan()
                    && (self.significand, !self.negative) >= (rhs.significand, !rhs.negative))
            {
                self
            } else {
                rhs
            };
            return (x.quiet(), if invalid { INVALID } else { 0 });
        }
        let negative = self.negative ^ rhs.negative;
        let invalid = (Self::INDEFINITE, INVALID);
        match op {
            Add | Sub => {
                rhs.negative ^= matches!(op, Sub);
                let (x, y) = if self.magnitude() < rhs.magnitude() {
                    (rhs, self)
                } else {
                    (self, rhs)
                };
                if x.infinite() {
                    return if y.infinite() && x.negative != y.negative {
                        invalid
                    } else {
                        (x, 0)
                    };
                }
                let a = u128::from(x.significand) << 63;
                let b = if y.is_zero() {
                    0
                } else {
                    sticky(
                        u128::from(y.significand) << 63,
                        (x.exponent - y.exponent) as u32,
                    )
                };
                let same = x.negative == y.negative;
                if !same && a == b {
                    return (Self::zero(mode == Rounding::Down), 0);
                }
                Self::rounded(
                    x.negative,
                    x.exponent,
                    if same { a + b } else { a - b },
                    fmt,
                    mode,
                )
            }
            Mul => {
                if self.infinite() || rhs.infinite() {
                    return if self.is_zero() || rhs.is_zero() {
                        invalid
                    } else {
                        (Self::infinity(negative), 0)
                    };
                }
                Self::rounded(
                    negative,
                    self.exponent + rhs.exponent,
                    u128::from(self.significand) * u128::from(rhs.significand),
                    fmt,
                    mode,
                )
            }
            Div => {
                if (self.infinite() && rhs.infinite()) || (self.is_zero() && rhs.is_zero()) {
                    return invalid;
                }
                if self.infinite() {
                    return (Self::infinity(negative), 0);
                }
                if rhs.is_zero() {
                    return (Self::infinity(negative), DIVIDE_ZERO);
                }
                if rhs.infinite() {
                    return (Self::zero(negative), 0);
                }
                let n = u128::from(self.significand) << 63;
                let d = u128::from(rhs.significand);
                let tail = (n % d) << 3;
                let q = ((n / d) << 3) | (tail / d) | u128::from(tail % d != 0);
                Self::rounded(negative, self.exponent - rhs.exponent + 60, q, fmt, mode)
            }
        }
    }
}

impl Number {
    /// FPREM and FPREM1 reduce at most 63 quotient bits per iteration.
    /// A partial reduction removes a multiple of eight, so that the
    /// completing iteration supplies all three quotient bits.
    pub(super) fn remainder(self, divisor: Self, nearest: bool) -> (Self, u16) {
        use super::{C0, C2, C3};
        if self.nan() || divisor.nan() {
            return self.arithmetic(divisor, super::Binary::Add, 0x037f);
        }
        if divisor.is_zero() || self.infinite() {
            return (Self::INDEFINITE, INVALID);
        }
        let delta = self.exponent - divisor.exponent;
        if self.is_zero() || divisor.infinite() || delta < -1 {
            return (self, 0);
        }
        let partial = delta >= 64;
        let shift = if partial { 32 + delta % 32 } else { delta };
        let dividend = u128::from(self.significand) << shift.max(0);
        let d = u128::from(divisor.significand) << (-shift).max(0);
        let mut q = dividend / d;
        let mut r = dividend % d;
        let flip = !partial && nearest && (r * 2 > d || (r * 2 == d && q & 1 != 0));
        if flip {
            r = d - r;
            q += 1;
        }
        let value = Self::normalize(self.negative ^ flip, self.exponent - shift.max(0), r as u64);
        let flags = if partial {
            C2
        } else {
            (if q & 4 != 0 { C0 } else { 0 })
                | (if q & 2 != 0 { C3 } else { 0 })
                | (if q & 1 != 0 { ROUNDED_UP } else { 0 })
        };
        (value, flags)
    }

    pub(super) fn integral(self, control: u16) -> (Self, u16) {
        if self.nan() {
            return (self.quiet(), if self.signaling() { INVALID } else { 0 });
        }
        if self.exponent >= 63 || self.is_zero() {
            return (self, 0);
        }
        let (value, status) = Rounding::new(control).round(
            self.negative,
            self.significand.into(),
            (63 - self.exponent) as u32,
        );
        (Self::normalize(self.negative, 63, value as u64), status)
    }

    /// The integer square root gives 64 significant bits. Its remainder
    /// distinguishes a root strictly above half an ulp from one below.
    pub(super) fn sqrt(self, control: u16) -> (Self, u16) {
        if self.nan() || self.is_zero() {
            return (self.quiet(), if self.signaling() { INVALID } else { 0 });
        }
        if self.negative {
            return (Self::INDEFINITE, INVALID);
        }
        if self.infinite() {
            return (self, 0);
        }
        let radicand = u128::from(self.significand) << (63 + (self.exponent & 1));
        let root = radicand.isqrt();
        let rem = radicand - root * root;
        let mag = root << 63 | u128::from(rem > root) << 62 | u128::from(rem != 0);
        Self::rounded(
            false,
            self.exponent >> 1,
            mag,
            Format::extended(control),
            Rounding::new(control),
        )
    }
}

#[test]
fn underflow_requires_a_tiny_rounded_significand() {
    let (result, flags) = Number::rounded(
        false,
        -127,
        (1u128 << (POINT + 1)) - 1,
        Format::binary(32),
        Rounding::Nearest,
    );
    assert_eq!(result.exponent, -126);
    assert_eq!(flags & (INEXACT | UNDERFLOW), INEXACT);
}

impl Number {
    // Truncated significands of log2(10), log2(e), pi, log10(2) and
    // ln(2). The constant loads round without setting PE or C1.
    pub(super) fn constant(index: u8, control: u16) -> Self {
        let (lo, exp, nearest_up) = match index {
            1 => (0xd49a784bcd1b8afe, 0x4000, false),
            2 => (0xb8aa3b295c17f0bb, 0x3fff, true),
            3 => (0xc90fdaa22168c234, 0x4000, true),
            4 => (0x9a209a84fbcff798, 0x3ffd, true),
            5 => (0xb17217f7d1cf79ab, 0x3ffe, true),
            _ => unreachable!(),
        };
        let round = match Rounding::new(control) {
            Rounding::Nearest => nearest_up,
            Rounding::Up => true,
            _ => false,
        };
        Self::extended(lo + u64::from(round), exp)
    }

    pub(super) fn extract(self) -> (Self, Self, u16) {
        if self.is_zero() {
            return (Self::infinity(true), self, DIVIDE_ZERO);
        }
        if self.infinite() {
            return (Self::infinity(false), self, 0);
        }
        if self.nan() {
            return (self.quiet(), self.quiet(), u16::from(self.signaling()));
        }
        let flags = if self.exponent < 1 - BIAS {
            DENORMAL
        } else {
            0
        };
        (
            Self::integer(self.exponent.into()),
            Self {
                exponent: 0,
                ..self
            },
            flags,
        )
    }

    pub(super) fn scale(self, other: Self, control: u16) -> (Self, u16) {
        if self.nan() || other.nan() {
            return self.arithmetic(other, super::Binary::Add, control);
        }
        if other.infinite() {
            if self.is_zero() && !other.negative || self.infinite() && other.negative {
                return (Self::INDEFINITE, INVALID);
            }
            return (
                if other.negative {
                    Self::zero(self.negative)
                } else {
                    Self::infinity(self.negative)
                },
                0,
            );
        }
        if self.is_zero() || self.infinite() {
            return (self, 0);
        }
        let delta = if other.exponent >= 15 {
            if other.negative {
                -65536
            } else {
                65536
            }
        } else {
            other.to_integer(32, Rounding::Zero).0 as i32
        };
        let (result, mut flags) = Self::rounded(
            self.negative,
            self.exponent + delta,
            u128::from(self.significand) << (POINT - 63),
            Format::extended(0x37f),
            Rounding::new(control),
        );
        if self.exponent < 1 - BIAS || !other.is_zero() && other.exponent < 1 - BIAS {
            flags |= DENORMAL;
        }
        (result, flags)
    }
}
