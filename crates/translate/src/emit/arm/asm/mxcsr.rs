//! MXCSR has independent input and output flush controls. Keep Arm in
//! gradual underflow mode and apply those two controls at lane boundaries.

use super::{Arm, Machine, Or, Place};
use crate::MXCSR;

const MRS_FPCR: u32 = 0xd53b4400;
const MRS_FPSR: u32 = 0xd53b4420;
const MSR_FPCR: u32 = 0xd51b4400;
const MSR_FPSR: u32 = 0xd51b4420;

impl Arm {
    // V4 and V5 are scratch across an Arm guest arithmetic instruction.
    // Saving here leaves the spill frame at a fixed offset from SP.
    pub(in crate::emit::arm) fn arm_control(&mut self, enter: bool) {
        if enter {
            self.word(MRS_FPCR | 4);
            self.word(MRS_FPSR | 5);
            self.move_to_float(64, 4, 4);
            self.move_to_float(64, 5, 5);
            self.raw_memory(true, 3, Place::State(crate::FPCR));
            self.word(MSR_FPCR | 3);
            self.word(MSR_FPSR | 31);
        } else {
            self.word(MRS_FPSR | 4);
            self.raw_memory(true, 3, Place::State(crate::FPSR));
            self.logical(Or, 32, 3, 3, 4);
            self.raw_memory(false, 3, Place::State(crate::FPSR));
            self.float_to_integer_reg(64, 4, 4);
            self.float_to_integer_reg(64, 5, 5);
            self.word(MSR_FPCR | 4);
            self.word(MSR_FPSR | 5);
        }
    }

    fn install_rounding(&mut self, source: u32) {
        // Rounding toward negative and positive infinity exchange codes.
        self.extract(4, source, 13, 1);
        self.extract(5, source, 14, 1);
        self.or_shifted(4, 31, 4, 23);
        self.or_shifted(4, 4, 5, 22);
        self.word(MSR_FPCR | 4);
        // Flags already present reside in State. New ones accumulate
        // until STMXCSR, a fault or a return to the dispatcher.
        self.word(MSR_FPSR | 31);
    }

    fn collect_status(&mut self, dst: u32) {
        self.raw_memory(true, dst, Place::State(MXCSR));
        self.word(MRS_FPSR | 4);
        self.extract(5, 4, 0, 1);
        self.logical(Or, 32, dst, dst, 5);
        self.extract(5, 4, 1, 4);
        self.or_shifted(dst, dst, 5, 2);
    }

    pub(in crate::emit::arm) fn sse_environment(&mut self, enter: bool) {
        // X1 carries the table on entry and the exit token on return.
        if enter {
            self.word(MRS_FPCR | 4);
            self.word(MRS_FPSR | 5);
            self.push_pair(4, 5);
            self.raw_memory(true, 3, Place::State(MXCSR));
            self.install_rounding(3);
        } else {
            self.collect_status(3);
            self.raw_memory(false, 3, Place::State(MXCSR));
            self.pop_pair(4, 5);
            self.word(MSR_FPCR | 4);
            self.word(MSR_FPSR | 5);
        }
    }

    pub(in crate::emit::arm) fn read_mxcsr(&mut self) {
        self.collect_status(1);
    }

    pub(in crate::emit::arm) fn write_mxcsr(&mut self) {
        self.extract(3, 1, 16, 16);
        let valid = self.branch_zero(3, true);
        // A reserved bit raises #GP before either register changes.
        self.constant(3, crate::GENERAL_PROTECTION);
        const LDR_XZR_X3: u32 = 0xf940007f;
        self.word(LDR_XZR_X3);
        self.bind(valid);
        self.raw_memory(false, 1, Place::State(MXCSR));
        self.install_rounding(1);
    }
}

use crate::simd::{Float, Sse};

enum Denormal {
    Ignore,
    Report,
    Binary(u32),
    Dividend(u32),
    Root,
}

impl Arm {
    pub(in crate::emit::arm) fn move_to_float(&mut self, bits: u8, d: u32, n: u32) {
        const FMOV_S_W: u32 = 0x1e270000;
        const FMOV_D_X: u32 = 0x9e670000;
        self.word(if bits == 64 { FMOV_D_X } else { FMOV_S_W } | n << 5 | d);
    }

    // Work on copies. The destination can alias either source, and a
    // NaN fallback still needs the original inputs. No step changes NZCV.
    fn lane(&mut self, bits: u8, src: u32, dst: u32, output: bool, report: Denormal) {
        let fraction = if bits == 64 { 52 } else { 23 };
        self.float_to_integer_reg(bits, 3, src);
        if src != dst {
            self.move_to_float(bits, dst, 3);
        }
        self.extract(4, 3, fraction, u32::from(bits) - fraction - 1);
        let normal = self.branch_zero(4, false);
        self.extract(4, 3, 0, fraction);
        let zero = self.branch_zero(4, true);
        self.raw_memory(true, 5, Place::State(MXCSR));
        self.extract(4, 5, if output { 15 } else { 6 }, 1);
        let keep = self.branch_zero(4, true);
        self.alu(super::And, 3, 3, Place::Immediate(1 << (bits - 1)));
        self.move_to_float(bits, dst, 3);
        if output {
            // Flushing an exact subnormal also raises UE and PE.
            self.alu(Or, 5, 5, Place::Immediate(0x30));
            self.raw_memory(false, 5, Place::State(MXCSR));
            self.bind(keep);
        } else if !matches!(report, Denormal::Ignore) {
            let done = self.jump(false);
            self.bind(keep);
            // NaN propagation and SQRT of a negative operand take
            // precedence over the denormal-operand exception.
            let mut zero_divisor = None;
            let skip = match report {
                Denormal::Root => {
                    self.extract(4, 3, u32::from(bits) - 1, 1);
                    Some(self.branch_zero(4, false))
                }
                Denormal::Binary(other) | Denormal::Dividend(other) => {
                    self.float_to_integer_reg(bits, 3, other);
                    let divisor_zero = if matches!(report, Denormal::Dividend(_)) {
                        self.extract(4, 3, 0, u32::from(bits) - 1);
                        Some(self.branch_zero(4, true))
                    } else {
                        None
                    };
                    self.extract(4, 3, fraction, u32::from(bits) - fraction - 1);
                    self.alu(
                        super::Xor,
                        4,
                        4,
                        Place::Immediate(if bits == 64 { 2047 } else { 255 }),
                    );
                    let finite = self.branch_zero(4, false);
                    self.extract(4, 3, 0, fraction);
                    let nan = self.branch_zero(4, false);
                    self.bind(finite);
                    zero_divisor = divisor_zero;
                    Some(nan)
                }
                _ => None,
            };
            self.alu(Or, 5, 5, Place::Immediate(2));
            self.raw_memory(false, 5, Place::State(MXCSR));
            if let Some(skip) = skip {
                self.bind(skip);
            }
            if let Some(skip) = zero_divisor {
                self.bind(skip);
            }
            self.bind(done);
        } else {
            self.bind(keep);
        }
        self.bind(zero);
        self.bind(normal);
    }

    // Only the least normal result can straddle the boundary. Repeat
    // that operation with twice the numerator, avoiding exponent clamping
    // without changing the destination precision or rounding mode. At
    // this boundary even a minimum subnormal multiplier leaves enough
    // headroom to double the other factor exactly.
    fn rounded_tininess(&mut self, bits: u8, scaled: impl FnOnce(&mut Self)) {
        let precision = if bits == 64 { 53 } else { 24 };
        let limit = crate::simd::round::doubled_normal(precision) as u64;
        self.float_to_integer_reg(bits, 3, 0);
        self.extract(3, 3, 0, u32::from(bits) - 1);
        self.alu(super::Xor, 3, 3, Place::Immediate(limit >> 1));
        let other = self.branch_zero(3, false);
        self.word(MRS_FPSR | 4);
        scaled(self);
        self.float_to_integer_reg(bits, 3, 6);
        self.alu(super::And, 3, 3, Place::Immediate(limit));
        let tiny = self.branch_zero(3, true);
        // Remove this operation's UFC, retaining earlier sticky flags.
        self.alu(super::And, 4, 4, Place::Immediate(!8));
        self.logical(Or, 32, 4, 4, 5);
        let done = self.jump(false);
        self.bind(tiny);
        self.raw_memory(true, 3, Place::State(MXCSR));
        self.extract(3, 3, 15, 1);
        let gradual = self.branch_zero(3, true);
        self.float_to_integer_reg(bits, 3, 0);
        self.alu(super::And, 3, 3, Place::Immediate(1 << (bits - 1)));
        self.move_to_float(bits, 0, 3);
        self.bind(gradual);
        self.bind(done);
        self.word(MSR_FPSR | 4);
        self.bind(other);
    }

    fn save_numerator(&mut self, bits: u8, x: u32) -> u32 {
        self.word(MRS_FPSR | 5);
        if x != 0 {
            return x;
        }
        // FMOV S6,S0 or FMOV D6,D0 before V0 receives the result.
        self.word(0x1e204006 | (u32::from(bits == 64) << 22));
        6
    }

    pub(in crate::emit::arm) fn sse_arithmetic(&mut self, op: Float, bits: u8, x: u32, y: u32) {
        let numerator = matches!(op, Float::Mul | Float::Div).then(|| self.save_numerator(bits, x));
        self.scalar_fp(op, bits, x, y);
        if let Some(n) = numerator {
            self.rounded_tininess(bits, |a| {
                a.scalar_result(6, Float::Add, bits, n, n);
                a.scalar_result(6, op, bits, 6, y);
            });
        }
    }

    pub(in crate::emit::arm) fn sse_scalar(&mut self, op: Float, bits: u8, x: u32, y: u32) {
        if !matches!(op, Float::Sqrt) {
            self.lane(
                bits,
                x,
                0,
                false,
                if matches!(op, Float::Div) {
                    Denormal::Dividend(y)
                } else {
                    Denormal::Binary(y)
                },
            );
        }
        self.lane(
            bits,
            y,
            1,
            false,
            if matches!(op, Float::Sqrt) {
                Denormal::Root
            } else {
                Denormal::Binary(0)
            },
        );
        self.sse_arithmetic(op, bits, 0, 1);
        self.lane(bits, 0, 0, true, Denormal::Ignore);
    }

    pub(in crate::emit::arm) fn sse_comparison(
        &mut self,
        bits: u8,
        signaling: bool,
        x: u32,
        y: u32,
    ) {
        self.lane(bits, x, 0, false, Denormal::Binary(y));
        self.lane(bits, y, 1, false, Denormal::Binary(0));
        self.compare_lanes(bits, signaling, 0, 1);
    }

    pub(in crate::emit::arm) fn compare_lanes(
        &mut self,
        bits: u8,
        signaling: bool,
        x: u32,
        y: u32,
    ) {
        const FCMP: u32 = 0x1e202000;
        const SIGNAL: u32 = 1 << 4;
        self.word(
            FCMP | (u32::from(bits == 64) << 22)
                | y << 16
                | x << 5
                | if signaling { SIGNAL } else { 0 },
        );
    }

    pub(in crate::emit::arm) fn sse_operation(&mut self, op: Sse, bits: u8) {
        let precision = u32::from(bits == 64) << 22;
        self.move_to_float(bits, 0, 1);
        match op {
            Sse::Compare(signaling) => {
                self.move_to_float(bits, 1, 2);
                self.read_nzcv(2);
                self.sse_comparison(bits, signaling, 0, 1);
                self.write_nzcv(2);
            }
            Sse::Reciprocal { root } => {
                // Estimates always flush and never report exceptions.
                // Rounded division also meets the estimate error bound.
                const FZ: u64 = 1 << 24;
                const FMOV_S1_ONE: u32 = 0x1e2e1001;
                self.word(MRS_FPCR | 3);
                self.word(MRS_FPSR | 4);
                self.constant(5, FZ);
                self.word(MSR_FPCR | 5);
                if root {
                    self.scalar_fp(Float::Sqrt, bits, 0, 0);
                }
                self.word(FMOV_S1_ONE);
                self.scalar_fp(Float::Div, bits, 1, 0);
                self.float_to_integer_reg(bits, 1, 0);
                self.word(MSR_FPCR | 3);
                self.word(MSR_FPSR | 4);
            }
            Sse::Precision => {
                const FCVT_D_S: u32 = 0x1e22c000;
                const FCVT_S_D: u32 = 0x1e624000;
                if self.sse {
                    self.lane(bits, 0, 0, false, Denormal::Report);
                }
                if self.sse && bits == 64 {
                    self.save_numerator(64, 0);
                }
                self.word(if bits == 32 { FCVT_D_S } else { FCVT_S_D });
                if self.sse && bits == 64 {
                    self.rounded_tininess(32, |a| {
                        a.scalar_result(6, Float::Add, 64, 6, 6);
                        a.word(FCVT_S_D | 6 << 5 | 6);
                    });
                }
                let to = 96 - bits;
                if self.sse {
                    self.lane(to, 0, 0, true, Denormal::Ignore);
                }
                self.float_to_integer_reg(to, 1, 0);
            }
            Sse::Integer { width, truncate } => {
                const FRINTX: u32 = 0x1e274000;
                const FCVTZS: u32 = 0x1e380000;
                self.lane(bits, 0, 0, false, Denormal::Ignore);
                if !truncate {
                    self.word(MRS_FPSR | 5);
                    self.word(MSR_FPSR | 31);
                    self.word(FRINTX | precision);
                }
                // Negative overflow already saturates to the signed minimum.
                // FCMP clears C only for an ordered value below +2^(width-1).
                // Use that test for positive overflow and either sign of NaN
                // without draining or clearing the accumulated FP exceptions.
                const LOWER: u8 = 3;
                let limit = 1u64 << (width - 1);
                let threshold = if bits == 64 {
                    (limit as f64).to_bits()
                } else {
                    u64::from((limit as f32).to_bits())
                };
                self.constant(3, threshold);
                self.move_to_float(bits, 1, 3);
                self.word(FCVTZS | precision | (u32::from(width == 64) << 31) | 1);
                self.constant(3, limit);
                self.read_nzcv(4);
                self.compare_fp(bits, 0, 1);
                self.conditional_select(width, 1, 1, 3, LOWER);
                self.write_nzcv(4);
                if !truncate {
                    // Invalid takes priority over inexact for this lane.
                    self.word(MRS_FPSR | 3);
                    self.extract(4, 3, 0, 1);
                    let valid = self.branch_zero(4, true);
                    self.alu(super::And, 3, 3, Place::Immediate(!16));
                    self.bind(valid);
                    self.logical(Or, 32, 3, 3, 5);
                    self.word(MSR_FPSR | 3);
                }
            }
        }
    }
}
