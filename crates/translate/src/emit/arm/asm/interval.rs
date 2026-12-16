//! One input check can cover a run of scalar double arithmetic. Limit
//! each live-in exponent to a central range and propagate two powers
//! of two. The magnitude bound excludes overflow. The quantum (the
//! spacing of the finest possible exact result) excludes subnormals
//! even on cancellation. Rounding can only coarsen that spacing.

use super::{And, Arm, Or, Place, ARM_VECTOR_BASE, VECTOR};
use crate::{
    ir::Instruction,
    simd::{Float, Packed},
    FlagSource, Site,
};
use alloc::vec::Vec;

#[derive(Clone, Copy)]
struct Bound {
    magnitude: i32,
    quantum: i32,
}

// Biased exponents 896..1151 give -127..128. The lowest significand
// bit is 52 places below the exponent. Both signs are admissible.
const INPUT: Bound = Bound {
    magnitude: 129,
    quantum: -179,
};

impl Bound {
    fn combine(self, other: Self, op: Float) -> Option<Self> {
        let result = match op {
            Float::Add | Float::Sub => Self {
                magnitude: self.magnitude.max(other.magnitude) + 1,
                quantum: self.quantum.min(other.quantum),
            },
            Float::Mul => Self {
                magnitude: self.magnitude + other.magnitude,
                quantum: self.quantum + other.quantum,
            },
            _ => return None,
        };
        (result.magnitude <= 1023 && result.quantum >= -1022).then_some(result)
    }
}

fn index(slot: u8) -> usize {
    usize::from((slot - VECTOR) / 2)
}

fn prefix(insns: &[Instruction]) -> Option<(usize, u16)> {
    let mut values = [None; 16];
    let mut inputs = 0;
    let mut operations = 0;
    let mut count = 0;
    for i in insns {
        let mut read = |slot| {
            let idx = index(slot);
            values[idx].unwrap_or_else(|| {
                inputs |= 1u16 << idx;
                INPUT
            })
        };
        if let Some(s) = i.scalar.filter(|s| s.bits == 64) {
            let Some(bound) = read(s.x).combine(read(s.y), s.op) else {
                break;
            };
            values[index(s.dst)] = Some(bound);
            operations += 1;
        } else if let Some(v) = i.vector.filter(|v| matches!(v.op, Packed::Copy)) {
            let bound = read(v.x);
            values[index(v.dst)] = Some(bound);
        } else if let Some(c) = i.comparison.filter(|c| c.bits == 64 && c.branch_only) {
            // A proved result can be zero but cannot be denormal. The
            // same limits also cover a fresh operand of the final FCMP.
            read(c.x);
            read(c.y?);
            count += 1;
            break;
        } else {
            break;
        }
        count += 1;
    }
    (operations >= 3).then_some((count, inputs))
}

impl Arm {
    pub(in crate::emit::arm) fn bounded_arithmetic(
        &mut self,
        insns: &[Instruction],
    ) -> Option<(usize, usize)> {
        if !self.native_flags {
            return None;
        }
        let (count, mut inputs) = prefix(insns)?;
        // Subtract 896 from each biased exponent. Bits 8..10 are
        // clear exactly in the accepted interval. The sign bit is
        // above that mask. No instruction here modifies NZCV.
        const ADD_LSR: u32 = 0x8b400000;
        self.constant(3, (-896i64) as u64);
        let mut first = true;
        while inputs != 0 {
            let r = u32::from(ARM_VECTOR_BASE) + inputs.trailing_zeros();
            inputs &= inputs - 1;
            self.float_to_integer_reg(64, 1, r);
            let dst = if first { 2 } else { 1 };
            self.word(ADD_LSR | 1 << 16 | 52 << 10 | 3 << 5 | dst);
            if !first {
                self.logical(Or, 64, 2, 2, 1);
            }
            first = false;
        }
        self.alu(And, 2, 2, Place::Immediate(0x700));
        Some((count, self.branch_zero(2, true)))
    }
    pub(in crate::emit::arm) fn arithmetic_run(
        &mut self,
        insns: &[Instruction],
        sites: &mut Vec<Site>,
    ) {
        // Scalar destinations clear the upper lane on Arm. Keep low
        // results in V0..V6 until the end of this fault-free run. Full
        // copies still propagate the correct upper lane immediately.
        let mut low = [None; 16];
        let flush = |m: &mut Arm, low: &mut [Option<u32>; 16]| {
            for (n, r) in low.iter_mut().enumerate() {
                if let Some(src) = r.take() {
                    m.insert_low_lane(u32::from(ARM_VECTOR_BASE) + n as u32, src, 64);
                }
            }
        };
        let reg = |low: &[Option<u32>; 16], slot| {
            low[index(slot)].unwrap_or(u32::from(ARM_VECTOR_BASE) + index(slot) as u32)
        };
        for i in insns {
            sites.push(Site {
                pc: i.pc,
                flags: FlagSource::Inverted,
                offset: self.code.len(),
            });
            if let Some(s) = i.scalar {
                let tmp = (0..7)
                    .find(|&r| !low.contains(&Some(r)))
                    .unwrap_or_else(|| {
                        flush(self, &mut low);
                        0
                    });
                self.scalar_result(tmp, s.op, 64, reg(&low, s.x), reg(&low, s.y));
                low[index(s.dst)] = Some(tmp);
            } else if let Some(c) = i.comparison {
                self.compare_lanes(64, c.signaling, reg(&low, c.x), reg(&low, c.y.unwrap()));
            } else {
                let v = i.vector.unwrap();
                self.neon(v);
                low[index(v.dst)] = low[index(v.x)];
            }
        }
        flush(self, &mut low);
    }
}
