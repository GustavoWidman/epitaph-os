//! One input check can cover a run of scalar double arithmetic. Limit
//! each live-in exponent to a central range and propagate two powers
//! of two. The magnitude bound excludes overflow. The quantum (the
//! spacing of the finest possible exact result) excludes subnormals
//! even on cancellation. Rounding can only coarsen that spacing.

use super::{And, Arm, Machine, Or, Place, ARM_VECTOR_BASE, VECTOR};
use crate::{
    ir::Instruction,
    simd::{Float, Packed},
    unit::{replay::fits, Node},
    Exit, Features, FlagSource, Site,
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

#[derive(Default, Clone, Copy)]
struct Bounds {
    values: [Option<Bound>; 16],
    inputs: u16,
}

impl Bounds {
    fn prefix(&mut self, insns: &[Instruction]) -> Option<usize> {
        let Self { values, inputs } = self;
        let mut operations = 0;
        let mut count = 0;
        for i in insns {
            let mut read = |slot| {
                let idx = index(slot);
                values[idx].unwrap_or_else(|| {
                    *inputs |= 1u16 << idx;
                    INPUT
                })
            };
            if let Some(s) = i.forms.scalar.filter(|s| s.bits == 64) {
                let Some(bound) = read(s.x).combine(read(s.y), s.op) else {
                    break;
                };
                values[index(s.dst)] = Some(bound);
                operations += 1;
            } else if let Some(v) = i.forms.vector.filter(|v| matches!(v.op, Packed::Copy)) {
                let bound = read(v.x);
                values[index(v.dst)] = Some(bound);
            } else if let Some(c) = i.forms.comparison.filter(|c| c.bits == 64 && c.branch_only) {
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
        (operations >= 3).then_some(count)
    }
}

impl Arm {
    pub(in crate::emit::arm) fn bounded_arithmetic(
        &mut self,
        insns: &[Instruction],
    ) -> Option<(usize, usize)> {
        if !self.native_flags {
            return None;
        }
        let mut bounds = Bounds::default();
        let count = bounds.prefix(insns)?;
        Some((count, self.range_guard(bounds.inputs, 0, true)))
    }

    fn range_guard(&mut self, mut inputs: u16, mut high: u16, fast: bool) -> usize {
        // Subtract 896 from each biased exponent. Bits 8..10 are
        // clear exactly in the accepted interval. The sign bit is
        // above that mask. No instruction here modifies NZCV.
        const ADD_LSR: u32 = 0x8b400000;
        self.constant(3, (-896i64) as u64);
        self.mov(2, 31);
        while inputs != 0 {
            let r = u32::from(ARM_VECTOR_BASE) + inputs.trailing_zeros();
            inputs &= inputs - 1;
            self.float_to_integer_reg(64, 1, r);
            // Zero is an exact multiple of every quantum. Compare
            // the whole lane so even the smallest subnormal fails.
            let zero = self.branch_zero(1, true);
            self.word(ADD_LSR | 1 << 16 | 52 << 10 | 3 << 5 | 1);
            self.logical(Or, 64, 2, 2, 1);
            self.bind(zero);
        }
        self.alu(And, 2, 2, Place::Immediate(0x700));
        while high != 0 {
            let r = u32::from(ARM_VECTOR_BASE) + high.trailing_zeros();
            high &= high - 1;
            self.vector_half(true, 1, r, 1);
            self.logical(Or, 64, 2, 2, 1);
        }
        self.branch_zero(2, fast)
    }
    pub(in crate::emit::arm) fn arithmetic_run(
        &mut self,
        insns: &[Instruction],
        sites: &mut Vec<Site>,
        clear: bool,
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
        let mut copy = None;
        for (pos, i) in insns.iter().enumerate() {
            sites.push(Site {
                pc: i.pc,
                flags: FlagSource::Inverted,
                offset: self.code.len(),
            });
            if let Some(s) = i.forms.scalar {
                if clear {
                    // A full copy immediately overwritten in its low
                    // lane can supply both operands directly.
                    let from = copy.take();
                    let input = |r| reg(&low, if r == s.dst { from.unwrap_or(r) } else { r });
                    self.scalar_result(reg(&low, s.dst), s.op, 64, input(s.x), input(s.y));
                    continue;
                }
                let tmp = (0..7)
                    .find(|&r| !low.contains(&Some(r)))
                    .unwrap_or_else(|| {
                        flush(self, &mut low);
                        0
                    });
                self.scalar_result(tmp, s.op, 64, reg(&low, s.x), reg(&low, s.y));
                low[index(s.dst)] = Some(tmp);
            } else if let Some(c) = i.forms.comparison {
                self.compare_lanes(64, c.signaling, reg(&low, c.x), reg(&low, c.y.unwrap()));
            } else {
                let v = i.forms.vector.unwrap();
                if clear
                    && insns
                        .get(pos + 1)
                        .and_then(|next| next.forms.scalar)
                        .is_some_and(|s| s.dst == v.dst)
                {
                    copy = Some(v.x);
                } else {
                    self.neon(v);
                    low[index(v.dst)] = low[index(v.x)];
                }
            }
        }
        flush(self, &mut low);
    }
}

impl Arm {
    /// Propagate the same proof along fallthrough edges. Each side exit
    /// commits the preceding block before testing its original condition.
    /// The other entries and a failed guard use the ordinary blocks.
    pub(in crate::emit::arm) fn arithmetic_chain<'a>(
        &mut self,
        mut node: &'a Node,
        nodes: &'a [Node],
        features: Features,
        sites: &mut Vec<Site>,
        branches: &mut Vec<crate::emit::Edge>,
    ) {
        let mut bounds = Bounds::default();
        let mut chain = Vec::new();
        // Bound duplication even when a loop satisfies the proof for
        // many successive iterations.
        while chain.len() < 4 {
            let i = &node.instructions;
            let Some(last) = i.last() else { break };
            if !matches!(node.exit, Exit::Branch(..))
                || last.condition.is_none()
                || last.forms.repeat.is_some()
            {
                break;
            }
            let mut next = bounds;
            let Some(n) = next.prefix(i) else { break };
            if n >= i.len() {
                break;
            }
            let compare = i[n - 1].forms.comparison.is_some() && n + 1 == i.len();
            // Accept a terminal counting branch. A load, store or
            // other possible exit ends the trace before this block.
            if !compare
                && !i[n..i.len() - 1].iter().all(|i| {
                    i.arithmetic.is_some()
                        && i.steps
                            .iter()
                            .all(|s| matches!(s.op, crate::ir::Op::Compute(_)))
                })
            {
                break;
            }
            chain.push((node, n));
            bounds = next;
            if !compare {
                break;
            }
            let next = |x: &&Node| x.pc == node.targets[0] && fits(node.leaves, x);
            let Some(successor) = nodes.iter().find(next) else {
                break;
            };
            if chain.iter().any(|(x, _)| x.pc == successor.pc) {
                break;
            }
            node = successor;
        }
        if chain.len() < 2 {
            return;
        }
        // A64 scalar instructions clear bits 127:64. Walk copies
        // backwards to find which incoming high halves would change
        // if the results went straight to the guest registers.
        let mut high = 0u16;
        for &(block, n) in chain.iter().rev() {
            for i in block.instructions[..n].iter().rev() {
                if let Some(s) = i.forms.scalar {
                    high |= 1 << index(s.dst);
                } else if let Some(v) = i.forms.vector {
                    let bit = 1 << index(v.dst);
                    if high & bit != 0 {
                        high = (high & !bit) | (1 << index(v.x));
                    }
                }
            }
        }
        let fallback = self.range_guard(bounds.inputs, high, false);
        for &(block, n) in &chain {
            let (prefix, tail) = block.instructions.split_at(n);
            self.arithmetic_run(prefix, sites, true);
            crate::emit::body(self, features, tail, sites, Some(block.exit));
            branches.push((
                self.condition(tail.last().unwrap().condition),
                block.targets[1],
                block.leaves,
            ));
        }
        let last = chain.last().unwrap().0;
        branches.push((self.jump(false), last.targets[0], last.leaves));
        self.bind(fallback);
    }
}
