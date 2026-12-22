//! Round once, including when the product alone would overflow or
//! underflow. Keep the full significand of a double product (106 bits)
//! and align only after deciding which operand is larger.

use crate::{ir::mask, Mxcsr, State};

/// A fused operation whose memory operand has already been captured.
/// The dispatcher can complete it without touching guest memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fma {
    pub(crate) dst: u8,
    pub(crate) operands: Operands,
    pub(crate) bits: u8,
    pub(crate) count: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operands {
    X86 {
        input: u8,
        opcode: u8,
    },
    Arm {
        registers: [u8; 3],
        negate: bool,
        subtract: bool,
        element: Option<u8>,
    },
    /// FRECPS, or FRSQRTS when `root`: the negated product of two
    /// registers fused with a constant.
    ArmStep {
        registers: [u8; 2],
        root: bool,
    },
}

impl Fma {
    pub(crate) fn encode(self, w: &mut crate::codec::Writer<'_>) {
        w.put_u8(self.dst);
        w.put_u8(self.bits);
        w.put_u8(self.count);
        match self.operands {
            Operands::X86 { input, opcode } => {
                w.put_u8(0);
                w.put_u8(input);
                w.put_u8(opcode);
            }
            Operands::Arm {
                registers,
                negate,
                subtract,
                element,
            } => {
                w.put_u8(1);
                for reg in registers {
                    w.put_u8(reg);
                }
                w.put_bool(negate);
                w.put_bool(subtract);
                w.put_opt(element, crate::codec::Writer::put_u8);
            }
            Operands::ArmStep { registers, root } => {
                w.put_u8(2);
                for reg in registers {
                    w.put_u8(reg);
                }
                w.put_bool(root);
            }
        }
    }

    pub(crate) fn decode(r: &mut crate::codec::Reader<'_>) -> Option<Self> {
        let dst = r.get_u8()?;
        let bits = r.get_u8()?;
        let count = r.get_u8()?;
        if !matches!(bits, 32 | 64) || count == 0 {
            return None;
        }
        let width = usize::from(count) * usize::from(bits);
        let operands = match r.get_u8()? {
            0 => {
                let input = r.get_u8()?;
                let opcode = r.get_u8()?;
                if dst >= 16 || input >= 16 || width > 256 || !matches!(opcode >> 4, 9..=11) {
                    return None;
                }
                Operands::X86 { input, opcode }
            }
            1 => {
                let registers = r.get_array::<3>()?;
                let negate = r.get_bool()?;
                let subtract = r.get_bool()?;
                let element = r.get_opt(crate::codec::Reader::get_u8)?;
                if dst >= 32
                    || registers.iter().any(|&reg| reg >= 32)
                    || width > 128
                    || element.is_some_and(|el| usize::from(el) * usize::from(bits) >= 128)
                {
                    return None;
                }
                Operands::Arm {
                    registers,
                    negate,
                    subtract,
                    element,
                }
            }
            2 => {
                let registers = r.get_array::<2>()?;
                let root = r.get_bool()?;
                if dst >= 32 || registers.iter().any(|&reg| reg >= 32) || width > 128 {
                    return None;
                }
                Operands::ArmStep { registers, root }
            }
            _ => return None,
        };
        Some(Self {
            dst,
            operands,
            bits,
            count,
        })
    }

    pub(crate) fn scalar_arm(self) -> bool {
        self.count == 1 && matches!(self.operands, Operands::Arm { element: None, .. })
    }

    /// Fuse each element with the incoming destination, preserving
    /// the other scalar elements and clearing unused upper lanes.
    pub fn complete(self, state: &mut State) {
        let bits = self.bits;
        let format = Format::new(bits);
        let (input, opcode) = match self.operands {
            Operands::X86 { input, opcode } => (input, opcode),
            Operands::Arm {
                registers,
                negate,
                subtract,
                element,
            } => {
                // Snapshot all sources before overwriting an aliased lane.
                let source = registers.map(|r| state.v[usize::from(r)]);
                let mut result = [0; 2];
                for lane in 0..self.count {
                    let extract = |r: usize, index: u8| {
                        let bit = index * bits;
                        (source[r][usize::from(bit / 64)] >> (bit % 64)) & mask(bits)
                    };
                    let mut values = [
                        extract(0, lane),
                        extract(1, element.unwrap_or(lane)),
                        extract(2, lane),
                    ];
                    if negate {
                        values[0] ^= format.sign;
                    }
                    if subtract {
                        values[2] ^= format.sign;
                    }
                    let value = format.arm_fused(values, state.fpcr, &mut state.fpsr);
                    let bit = lane * bits;
                    result[usize::from(bit / 64)] |= value << (bit % 64);
                }
                state.v[usize::from(self.dst)] = result;
                return;
            }
            Operands::ArmStep { registers, root } => {
                let source = registers.map(|r| state.v[usize::from(r)]);
                let mut result = [0; 2];
                for lane in 0..self.count {
                    let bit = lane * bits;
                    let [a, b] =
                        source.map(|v| (v[usize::from(bit / 64)] >> (bit % 64)) & mask(bits));
                    let value = format.arm_step(a, b, root, state.fpcr, &mut state.fpsr);
                    result[usize::from(bit / 64)] |= value << (bit % 64);
                }
                state.v[usize::from(self.dst)] = result;
                return;
            }
        };
        let last = core::mem::take(&mut state.fma_input);
        for i in 0..self.count {
            let bit = usize::from(i) * usize::from(bits);
            let shift = bit % 64;
            let word = (bit / 64) % 2;
            let half = 16 * (bit / 128);
            let dst = half + usize::from(self.dst);
            let a = state.v[dst][word];
            let b = state.v[half + usize::from(input)][word];
            let c = last[bit / 64];
            let operands = match opcode >> 4 {
                9 => [a, c, b],
                10 => [b, a, c],
                11 => [b, c, a],
                _ => unreachable!(),
            }
            .map(|x| (x >> shift) & mask(bits));
            let kind = opcode & 15;
            let negate = kind >= 12;
            let subtract = if kind < 8 {
                kind & 1 == i & 1
            } else {
                kind & 2 != 0
            };
            let value = format.fused(operands, negate, subtract, &mut state.mxcsr);
            state.v[dst][word] = (a & !(mask(bits) << shift)) | (value << shift);
        }
        if u16::from(bits) * u16::from(self.count) <= 128 {
            state.v[16 + usize::from(self.dst)] = [0; 2];
        }
    }
}

struct Format {
    sign: u64,
    fraction: u32,
    bias: i32,
    infinity: u64,
}

impl Format {
    fn new(bits: u8) -> Self {
        let fraction = if bits == 32 { 23 } else { 52 };
        let sign = 1 << (bits - 1);
        let bias = if bits == 32 { 127 } else { 1023 };
        Self {
            sign,
            fraction,
            bias,
            infinity: sign - (1 << fraction),
        }
    }

    fn arm_fused(&self, inputs: [u64; 3], control: u64, flags: &mut u64) -> u64 {
        self.arm_sum(inputs, None, control, flags)
    }

    /// 2 - a * b, or (3 - a * b) / 2 when `root`, rounded once.
    fn arm_step(&self, a: u64, b: u64, root: bool, control: u64, flags: &mut u64) -> u64 {
        let two = (self.bias as u64 + 1) << self.fraction;
        let three = two | 1 << (self.fraction - 1);
        let addend = if root { three } else { two };
        self.arm_sum([a ^ self.sign, b, addend], Some(root), control, flags)
    }

    /// FPMulAdd, or the sum of a reciprocal step when `step` says which.
    fn arm_sum(
        &self,
        mut inputs: [u64; 3],
        step: Option<bool>,
        control: u64,
        flags: &mut u64,
    ) -> u64 {
        let quiet = 1 << (self.fraction - 1);
        let default = self.infinity | quiet;
        let flush = control & (1 << 24) != 0;
        let magnitude = |x: u64| x & !self.sign;
        if flush {
            for x in &mut inputs {
                if (1..1 << self.fraction).contains(&magnitude(*x)) {
                    *x &= self.sign;
                    *flags |= 128;
                }
            }
        }
        // FPMulAdd considers the addend first within each NaN class.
        let [x, y, z] = inputs;
        let ordered = [z, x, y];
        let propagate = |x| {
            if control & (1 << 25) != 0 {
                default
            } else {
                x | quiet
            }
        };
        if let Some(v) = ordered
            .into_iter()
            .find(|&v| magnitude(v) > self.infinity && v & quiet == 0)
        {
            *flags |= 1;
            return propagate(v);
        }
        if (magnitude(x) == 0 && magnitude(y) == self.infinity)
            || (magnitude(y) == 0 && magnitude(x) == self.infinity)
        {
            // A step gives two, or one and a half, without an exception.
            let one = (self.bias as u64) << self.fraction;
            return match step {
                None => {
                    *flags |= 1;
                    default
                }
                Some(false) => (self.bias as u64 + 1) << self.fraction,
                Some(true) => one | quiet,
            };
        }
        if let Some(v) = ordered.into_iter().find(|&v| magnitude(v) > self.infinity) {
            return propagate(v);
        }
        let mode = control >> 22 & 3;
        let mut status = Mxcsr(((mode & 1) << 14) | ((mode & 2) << 12) | (u64::from(flush) << 15));
        let halve = step == Some(true);
        let value = self.arithmetic(inputs, false, false, &mut status, true, halve);
        *flags |= (status.0 & 1) | ((status.0 >> 1) & 0x1e);
        if magnitude(value) > self.infinity {
            default
        } else {
            value
        }
    }

    fn fused(&self, inputs: [u64; 3], negate: bool, subtract: bool, status: &mut Mxcsr) -> u64 {
        self.arithmetic(inputs, negate, subtract, status, false, false)
    }

    fn arithmetic(
        &self,
        inputs: [u64; 3],
        negate: bool,
        subtract: bool,
        status: &mut Mxcsr,
        arm: bool,
        halve: bool,
    ) -> u64 {
        let quiet = 1 << (self.fraction - 1);
        let magnitude = |x: u64| x & !self.sign;
        let nan = |x: &u64| magnitude(*x) > self.infinity;
        if let Some(value) = inputs.iter().find(|x| nan(x)) {
            if inputs.iter().any(|x| nan(x) && x & quiet == 0) {
                status.0 |= 1;
            }
            return value | quiet;
        }
        let unit = 1 << self.fraction;
        let [a, b, c] = inputs.map(|x| {
            let m = magnitude(x);
            if m != 0 && m < unit {
                if status.0 & 0x40 != 0 {
                    return 0;
                }
                status.0 |= 2;
            }
            m
        });
        let product_sign = (inputs[0] ^ inputs[1]) & self.sign ^ if negate { self.sign } else { 0 };
        let add_sign = inputs[2] & self.sign ^ if subtract { self.sign } else { 0 };
        if a == self.infinity || b == self.infinity {
            if a == 0 || b == 0 || (c == self.infinity && product_sign != add_sign) {
                status.0 |= 1;
                return self.sign | self.infinity | quiet;
            }
            return product_sign | self.infinity;
        }
        if c == self.infinity {
            return add_sign | self.infinity;
        }
        let decode = |x: u64| {
            let exp = (x >> self.fraction) as i32;
            let mantissa = if exp == 0 { x } else { (x & (unit - 1)) | unit };
            (
                u128::from(mantissa),
                exp.max(1) - self.bias - self.fraction as i32,
            )
        };
        let (x, ex) = decode(a);
        let (y, ey) = decode(b);
        let (z, ez) = decode(c);
        let product = x * y;
        let top = |m: u128, e| {
            if m == 0 {
                i32::MIN
            } else {
                e + m.ilog2() as i32
            }
        };
        let highest = top(product, ex + ey).max(top(z, ez));
        let zero = if status.0 >> 13 & 3 == 1 {
            self.sign
        } else {
            0
        };
        if highest == i32::MIN {
            return if product_sign == add_sign {
                product_sign
            } else {
                zero
            };
        }
        // Bit 127 is reserved for carry. Only an operand too small
        // for cancellation can lose bits. Jam its tail into bit zero.
        let scale = highest - 126;
        let align = |m: u128, e: i32| {
            if m == 0 {
                0
            } else if e >= scale {
                m << (e - scale)
            } else {
                let drop = (scale - e).min(127);
                (m >> drop) | u128::from(m.trailing_zeros() < drop as u32)
            }
        };
        let p = align(product, ex + ey);
        let q = align(z, ez);
        let (sum, sign) = if product_sign == add_sign {
            (p + q, product_sign)
        } else if p > q {
            (p - q, product_sign)
        } else if q > p {
            (q - p, add_sign)
        } else {
            return zero;
        };
        self.round(sum, scale - i32::from(halve), sign, status, arm)
    }

    fn round(&self, sum: u128, scale: i32, sign: u64, status: &mut Mxcsr, arm: bool) -> u64 {
        let exponent = sum.ilog2() as i32 + scale + self.bias;
        let mode = status.0 >> 13 & 3;
        let away = mode == if sign == 0 { 2 } else { 1 };
        let drop = exponent.max(1) - self.bias - self.fraction as i32 - scale;
        let (mut mantissa, inexact) = if drop <= 0 {
            ((sum << -drop) as u64, false)
        } else if drop > 128 {
            (u64::from(away), true)
        } else {
            let half = 1u128 << (drop - 1);
            let low = sum & (half | (half - 1));
            let kept = sum.checked_shr(drop as u32).unwrap_or(0) as u64;
            let up = if mode == 0 {
                low > half || (low == half && kept & 1 != 0)
            } else {
                away && low != 0
            };
            (kept + u64::from(up), low != 0)
        };
        if exponent <= 0
            && (arm
                || super::round::tiny_after_rounding(
                    sum,
                    self.fraction + 1,
                    (1 - exponent) as u32,
                    mode == 0,
                    away,
                ))
        {
            if status.0 & 0x8000 != 0 {
                status.0 |= if arm { 0x10 } else { 0x30 };
                return sign;
            }
            if inexact {
                status.0 |= 0x10;
            }
        }
        if inexact {
            status.0 |= 0x20;
        }
        // The implicit one supplies the low bit of the exponent. A
        // carry out of the rounded significand increments it directly.
        let overflow = || sign | (self.infinity - u64::from(mode != 0 && !away));
        if exponent > 2 * self.bias {
            status.0 |= 0x28;
            return overflow();
        }
        mantissa += ((exponent.max(1) - 1) as u64) << self.fraction;
        if mantissa >= self.infinity {
            status.0 |= 0x28;
            return overflow();
        }
        sign | mantissa
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn halfway_product_is_tiny_at_full_precision() {
        for (bits, one, min) in [(32, 0x3f800000, 1 << 23), (64, 0x3ff0000000000000, 1 << 52)] {
            for flush in [0, 0x8000] {
                let mut status = Mxcsr(0x1f80 | flush);
                let value = Format::new(bits).fused([one - 1, min, 0], false, false, &mut status);
                assert_eq!(status.0 & 63, 0x30);
                assert_eq!(value, if flush == 0 { min } else { 0 });
            }
        }
    }

    #[test]
    fn fused_rounding() {
        let mut seed = 0x882e_ba45_097f_1934u64;
        for bits in [32, 64] {
            let format = Format::new(bits);
            for _ in 0..100_000 {
                let input = core::array::from_fn(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed & mask(bits)
                });
                let actual = format.fused(input, false, false, &mut Mxcsr::default());
                if bits == 64 {
                    let [a, b, c] = input.map(f64::from_bits);
                    let expected = a.mul_add(b, c);
                    if !expected.is_nan() {
                        assert_eq!(actual, expected.to_bits(), "{input:x?}");
                    }
                } else {
                    let [a, b, c] = input.map(|x| f32::from_bits(x as u32));
                    let expected = a.mul_add(b, c);
                    if !expected.is_nan() {
                        assert_eq!(actual, u64::from(expected.to_bits()), "{input:x?}");
                    }
                }
            }
        }
    }

    #[test]
    fn fused_nan_order_and_zero_signs() {
        // Intel SDM volume 1, table 14-17 gives the product's
        // arguments priority over the addend, even for negative FMA.
        let format = Format::new(64);
        let quiet = 0x7ff8_0000_0000_0171;
        let signaling = 0xfff0_0000_0000_0222;
        let one = 1f64.to_bits();
        let inf = f64::INFINITY.to_bits();
        for (args, result, flags) in [
            ([quiet, signaling, signaling], quiet, 1),
            ([one, signaling, quiet], signaling | 1 << 51, 1),
            ([0, inf, quiet], quiet, 0),
            ([0, inf, one], 0xfff8_0000_0000_0000, 1),
            ([0, one, 0], 1 << 63, 0),
        ] {
            let mut status = Mxcsr::default();
            assert_eq!(format.fused(args, true, true, &mut status), result);
            assert_eq!(status.0 & 63, flags);
        }
        for mode in 0..4 {
            let mut status = Mxcsr(0x1f80 | mode << 13);
            let result = format.fused([one; 3], false, true, &mut status);
            assert_eq!(result, u64::from(mode == 1) << 63);
        }
    }

    #[test]
    fn fused_cancellation() {
        let format = Format::new(64);
        let tiny = f64::from_bits(1);
        for (input, result, flags) in [
            ([f64::MAX, 2.0, -f64::MAX], f64::MAX, 0),
            (
                [1.0 + f64::EPSILON, 1.0 - f64::EPSILON, -1.0],
                -f64::EPSILON * f64::EPSILON,
                0,
            ),
            ([tiny, 0.5, tiny], tiny + tiny, 0x32),
            ([tiny, 2.0, -tiny], tiny, 2),
            ([1.0, f64::MAX, f64::MAX], f64::INFINITY, 0x28),
        ] {
            let mut status = Mxcsr::default();
            assert_eq!(
                format.fused(input.map(f64::to_bits), false, false, &mut status),
                result.to_bits()
            );
            assert_eq!(status.0 & 63, flags);
        }
    }

    #[test]
    fn tininess_and_flush_modes() {
        let f = Format::new(32);
        let args = [0x3f7ff800, 0x00800400, 0];
        for env in [0x1f80, 0x9f80, 0x1fc0, 0x9fc0] {
            for rc in 0..4 {
                let mut status = Mxcsr(env | rc << 13);
                let normal = matches!(rc, 0 | 2);
                let result = f.fused(args, false, false, &mut status);
                assert_eq!(
                    result,
                    if normal {
                        0x800000
                    } else if env & 0x8000 != 0 {
                        0
                    } else {
                        0x7fffff
                    }
                );
                assert_eq!(status.0 & 63, if normal { 32 } else { 48 });
            }
        }
        let mut flags = 0;
        assert_eq!(f.arm_fused(args, 1 << 24, &mut flags), 0);
        assert_eq!(flags, 8);
    }
    #[test]
    fn arm_nan_priority_and_flush() {
        let f = Format::new(32);
        for (input, mode, want, status) in [
            ([0x7fc00001, 0, 0x7fc00002], 0, 0x7fc00002, 0),
            ([0x7f800001, 0, 0x7fc00002], 0, 0x7fc00001, 1),
            ([0xff800001, 0, 0x7fc00002], 2, 0x7fc00000, 1),
            ([0, 0x7f800000, 0x7fc00002], 0, 0x7fc00000, 1),
            ([1, 0x7f800000, 0], 1, 0x7fc00000, 129),
        ] {
            let mut flags = 0;
            assert_eq!(f.arm_fused(input, mode << 24, &mut flags), want);
            assert_eq!(flags, status);
        }
    }
}
