//! Flags that are only calculated when somebody looks at them. Most loops
//! end in an addition or a comparison and begin with a few loads before
//! the flags change again. A fault or a signal can see them in between, so
//! they have to be right there, but nothing else reads PF and AF. While the
//! operands stay in their registers, the instruction can be repeated for its
//! flags where they are seen: in the recovery of a fault, in the way out to
//! a signal and on an edge to code that expects them ready.

use super::Node;
use crate::{
    ir::{mask, Alu, Arithmetic, Carry, Instruction, Op, Value},
    registers,
    simd::Comparison,
    Arch, Exit, A, C, N, P, V, Z,
};
use alloc::vec::Vec;

pub(crate) const FLAGS: u128 = (1 << C) | (1 << Z) | (1 << N) | (1 << V) | CALCULATED;
/// The flags without a home in NZCV.
pub(crate) const CALCULATED: u128 = (1 << P) | (1 << A);
/// The longest node that is worth a second copy.
const LONGEST: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    Register(u8),
    Immediate(i32),
}

/// The instruction that sets the flags, on a host that holds the guest's
/// general registers in its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Replay {
    pub(crate) op: Alu,
    pub(crate) bits: u8,
    pub(crate) lhs: u8,
    pub(crate) rhs: Operand,
    /// The left operand has given way to the result.
    pub(crate) undo: bool,
    /// NZCV does not hold the other flags either.
    pub(crate) whole: bool,
}

/// Flags that a node leaves to those of its successors that need them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Deferred {
    Arithmetic(Replay),
    /// The branch reads the host's flags as the comparison sets them. The
    /// operands do not change before it, and as the exceptions accumulate,
    /// a second comparison adds none.
    Comparison(Comparison),
}

/// Whether an edge can lead straight to a node: it expects the same recipe,
/// or nothing reads the flags that are not ready.
pub(crate) fn fits(leaves: Option<Deferred>, to: &Node) -> bool {
    let missing = match leaves {
        None => 0,
        Some(Deferred::Arithmetic(r)) if to.arrives == Some(r) => return true,
        Some(Deferred::Arithmetic(r)) if !r.whole => CALCULATED,
        Some(_) => FLAGS,
    };
    to.arrives.is_none() && to.inputs & missing == 0
}

impl Replay {
    fn new(a: Arithmetic, whole: bool) -> Option<Self> {
        let Value::Reg(lhs @ 0..16) = a.args[0] else {
            return None;
        };
        let rhs = match a.args[1] {
            Value::Reg(r @ 0..16) => Operand::Register(r),
            Value::Imm(k) => {
                let shift = 64 - a.bits;
                Operand::Immediate(i32::try_from(((k << shift) as i64) >> shift).ok()?)
            }
            _ => return None,
        };
        let undo = a.dst == Some(lhs);
        let same = rhs == Operand::Register(lhs);
        let known = match a.op {
            Alu::Sub | Alu::Xor => true,
            Alu::Add => !(undo && same),
            Alu::And | Alu::Or => !undo,
            _ => false,
        };
        let kept = undo || a.dst.is_none_or(|dst| rhs != Operand::Register(dst));
        (known && kept && !a.high_byte && a.carry != Carry::InputOutput).then_some(Self {
            op: a.op,
            bits: a.bits,
            lhs,
            rhs,
            undo,
            whole: whole && a.carry == Carry::Output,
        })
    }

    /// The operation that turns the result into the left operand again.
    pub(crate) fn inverse(self) -> Alu {
        match self.op {
            Alu::Add => Alu::Sub,
            Alu::Sub => Alu::Add,
            op => op,
        }
    }

    fn reads(self, r: u8) -> bool {
        self.lhs == r || self.rhs == Operand::Register(r)
    }

    /// CF, ZF, SF, OF, PF and AF from the registers of an Arm host.
    pub(crate) fn flags(self, regs: &[u64; 31]) -> [u64; 6] {
        let read = |guest: u8| regs[usize::from(registers(Arch::Arm)[usize::from(guest)].1)];
        let value = read(self.lhs);
        let b = match self.rhs {
            Operand::Register(r) => read(r),
            Operand::Immediate(k) => i64::from(k) as u64,
        };
        let (a, result) = if self.undo {
            (self.inverse().eval(value, b), value)
        } else {
            (value, self.op.eval(value, b))
        };
        let [a, b, result] = [a, b, result].map(|x| x & mask(self.bits));
        let sign = |x: u64| (x >> (self.bits - 1)) & 1;
        let (carry, overflow) = match self.op {
            Alu::Add => (result < a, sign((a ^ result) & (b ^ result))),
            Alu::Sub => (a < b, sign((a ^ b) & (a ^ result))),
            _ => (false, 0),
        };
        [
            carry.into(),
            (result == 0).into(),
            sign(result),
            overflow,
            (result as u8).count_ones().is_multiple_of(2).into(),
            ((a ^ b ^ result) >> 4) & 1,
        ]
    }
}

fn flag(v: Value) -> bool {
    matches!(v, Value::Reg(r) if FLAGS & (1 << r) != 0)
}

/// Whether a guest could see its flags before the instruction completes.
fn observes(i: &Instruction) -> bool {
    i.steps
        .iter()
        .any(|s| s.live && !matches!(s.op, Op::Compute(_) | Op::Float(..) | Op::Sse(..)))
}

/// Whether the instruction leaves the flags alone and no host register that
/// a recipe needs changes before it completes.
fn plain(i: &Instruction) -> bool {
    let forms = &i.forms;
    i.arithmetic.is_none()
        && i.condition.is_none()
        && forms.shift.is_none()
        && forms.selection.is_none()
        && forms.comparison.is_none()
        && forms.repeat.is_none()
        && forms.stack.is_none()
        && !i.steps.iter().filter(|s| s.live).any(|s| {
            !matches!(
                s.op,
                Op::Compute(_)
                    | Op::Load(..)
                    | Op::IndexedLoad(..)
                    | Op::Store(..)
                    | Op::Transfer { .. }
                    | Op::Float(..)
                    | Op::Sse(..)
            ) || s.inputs().any(flag)
        })
        && !i
            .writes
            .iter()
            .any(|&(r, v)| flag(Value::Reg(r)) || flag(v))
}

/// The arithmetic that the flags at the end of a node come from.
fn last(node: &Node) -> Option<(usize, Replay)> {
    let (branch, body) = node.instructions.split_last()?;
    let direct = match node.exit {
        Exit::Direct(_) => true,
        // PF has no condition code and shows up as a value to test.
        Exit::Branch(..) if branch.condition.is_some() && branch.forms.repeat.is_none() => false,
        _ => return None,
    };
    let body = if direct { &node.instructions } else { body };
    let mut written = 0u128;
    for (at, i) in body.iter().enumerate().rev() {
        if let Some(a) = i.arithmetic {
            let recipe = Replay::new(a, direct)?;
            let intact = (0..16).all(|r| !recipe.reads(r) || written & (1 << r) == 0);
            return (intact && a.live & CALCULATED != 0).then_some((at, recipe));
        }
        if !plain(i) || observes(i) {
            return None;
        }
        written |= i.writes.iter().fold(0, |all, w| all | 1 << w.0);
    }
    None
}

/// The end of the part of a node where a recipe holds: the address of the
/// instruction that replaces the flags. None if something needs them ready
/// or the operands are gone while they can still be seen.
pub(crate) fn end(node: &Node, recipe: Replay) -> Option<u64> {
    let mut gone = false;
    for i in &node.instructions {
        if gone && observes(i) {
            return None;
        }
        if let Some(a) = i.arithmetic {
            let replaced = match a.carry {
                Carry::Output => a.op != Alu::Mul,
                // CF comes from NZCV.
                Carry::Preserve => !recipe.whole,
                Carry::InputOutput => false,
            };
            let reads = i.steps.iter().filter(|s| s.live).flat_map(|s| s.inputs());
            return (replaced && !reads.chain(a.args).any(flag)).then_some(i.pc);
        }
        // The other form of a comparison reads memory.
        if i.forms.comparison.is_some() {
            return Some(i.pc);
        }
        if !plain(i) {
            return None;
        }
        gone |= i.writes.iter().any(|w| recipe.reads(w.0));
    }
    None
}

/// Leaves out flags that can be had by repeating an instruction. A node that
/// is only entered with one recipe expects that recipe. The head of a loop
/// is also entered from outside with the flags ready, so the way back gets a
/// copy of it.
pub(super) fn defer(nodes: &mut Vec<Node>) {
    let ends: Vec<_> = nodes.iter().map(|n| last(n).map(|(_, r)| r)).collect();
    let mut copies = Vec::new();
    for at in 0..nodes.len() {
        let pc = nodes[at].pc;
        let mut sources = nodes.iter().zip(&ends).filter(|(n, _)| {
            n.targets.contains(&pc) || matches!(n.exit, Exit::Call(next) if next == pc)
        });
        let first = sources.next().and_then(|(_, r)| *r);
        let alike = at != 0 && sources.all(|(_, r)| *r == first);
        if let Some(recipe) = first.filter(|_| alike) {
            nodes[at].arrives = Some(recipe).filter(|&r| end(&nodes[at], r).is_some());
            continue;
        }
        if nodes[at].instructions.len() > LONGEST {
            continue;
        }
        let back = nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.back_edges().any(|to| to == pc))
            .find_map(|(from, _)| Some((from, ends[from]?)))
            .filter(|&(_, r)| end(&nodes[at], r).is_some());
        copies.extend(back.map(|(from, recipe)| {
            let copy = Node {
                source: Vec::new(),
                arrives: Some(recipe),
                ..nodes[at].clone()
            };
            (from, copy)
        }));
    }
    copies.sort_by_key(|c| c.0);
    // The way back falls through to the copy.
    for (from, copy) in copies.into_iter().rev() {
        nodes.insert(from + 1, copy);
    }
    for at in 0..nodes.len() {
        let Some((n, recipe)) = last(&nodes[at]) else {
            continue;
        };
        let wanted = |to: &Node| to.arrives == Some(recipe) && nodes[at].targets.contains(&to.pc);
        if !nodes.iter().any(wanted) {
            continue;
        }
        nodes[at].leaves = Some(Deferred::Arithmetic(recipe));
        let kept = if recipe.whole { !FLAGS } else { !CALCULATED };
        nodes[at].instructions[n].arithmetic.as_mut().unwrap().live &= kept;
    }
}

/// MOV RDX,[RAX]; TEST RDX,RDX; JNE out; ADD RAX,8; JMP start; out: SYSCALL
#[cfg(test)]
pub(super) const SEARCH: &[u8] = &[
    0x48, 0x8b, 0x10, 0x48, 0x85, 0xd2, 0x75, 6, 0x48, 0x83, 0xc0, 8, 0xeb, 0xf2, 0x0f, 0x05,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{unit, Features, FlagSource};

    /// Sums and differences without a limit on their width give the carry and
    /// the overflow.
    #[test]
    fn flags_match_wide_arithmetic() {
        const EDGES: [u64; 12] = [
            0,
            1,
            0xf,
            0x10,
            0x7f,
            0x80,
            0xff,
            0x7fff,
            0x8000,
            0x7fff_ffff,
            0x8000_0000,
            u64::MAX >> 1,
        ];
        let values = || EDGES.into_iter().flat_map(|v| [v, !v]);
        let hosts = registers(Arch::Arm);
        for bits in [8u8, 16, 32, 64] {
            let signed = |v: u64| i128::from(((v << (64 - bits)) as i64) >> (64 - bits));
            for op in [Alu::Add, Alu::Sub, Alu::And, Alu::Or, Alu::Xor] {
                for (a, b) in values().flat_map(|a| values().map(move |b| (a, b))) {
                    let [x, y] = [a, b].map(|v| i128::from(v & mask(bits)));
                    let (wide, exact) = match op {
                        Alu::Add => (x + y, signed(a) + signed(b)),
                        Alu::Sub => (x - y, signed(a) - signed(b)),
                        Alu::And => (x & y, signed(a) & signed(b)),
                        Alu::Or => (x | y, signed(a) | signed(b)),
                        _ => (x ^ y, signed(a) ^ signed(b)),
                    };
                    let result = wide as u64 & mask(bits);
                    let half = match op {
                        Alu::Add => (x & 15) + (y & 15) > 15,
                        Alu::Sub => (x & 15) < (y & 15),
                        // x86 leaves it undefined.
                        _ => (x ^ y ^ wide) & 16 != 0,
                    };
                    let expected = [
                        wide < 0 || wide > i128::from(mask(bits)),
                        result == 0,
                        signed(result) < 0,
                        exact != signed(result),
                        (result as u8).count_ones().is_multiple_of(2),
                        half,
                    ];
                    for undo in [false, true] {
                        let immediate = i32::try_from(b as i64).ok().map(Operand::Immediate);
                        for rhs in [Some(Operand::Register(12)), immediate]
                            .into_iter()
                            .flatten()
                        {
                            let recipe = Replay {
                                op,
                                bits,
                                lhs: 3,
                                rhs,
                                undo,
                                whole: true,
                            };
                            if undo && matches!(op, Alu::And | Alu::Or) {
                                continue;
                            }
                            let mut regs = [0x5a5a_5a5a_5a5a_5a5a; 31];
                            regs[usize::from(hosts[3].1)] = if undo { op.eval(a, b) } else { a };
                            regs[usize::from(hosts[12].1)] = b;
                            let flags = recipe.flags(&regs);
                            assert_eq!(flags, expected.map(u64::from), "{recipe:?} {a:x} {b:x}");
                        }
                    }
                }
            }
        }
    }

    /// Four instructions of the guest and a jump take six instructions, and
    /// the load knows on each of its two ways in where its flags come from.
    #[test]
    fn a_search_calculates_no_flags() {
        let features = Features {
            private_memory: true,
            ..Features::default()
        };
        let text = unit(Arch::X86, Arch::Arm, features, 0, 0, |pc| {
            SEARCH.get(pc as usize..)
        })
        .unwrap()
        .text;
        let sites = |pc| text.sites.iter().filter(move |s| s.pc == pc);
        let loads: alloc::vec::Vec<_> = sites(0).map(|s| s.flags).collect();
        let recipe = Replay {
            op: Alu::Add,
            bits: 64,
            lhs: 0,
            rhs: Operand::Immediate(8),
            undo: true,
            whole: true,
        };
        assert_eq!(loads, [FlagSource::Inverted, FlagSource::Replay(recipe)]);
        let [from, to] = [8, 14].map(|pc| sites(pc).next().unwrap().offset);
        assert!(to - from <= 6 * 4, "{} bytes", to - from);
    }
}
