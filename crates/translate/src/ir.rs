//! Each instruction reads the state at its start, in program order.
//! The writes take effect together after the last possible fault. A
//! temporary has one definition and lives at most one instruction.

use crate::{Arch, Exit, A, C, N, P, PC, SLOTS, V, Z};
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Value {
    Imm(u64),
    Reg(u8),
    Temp(usize),
}
use Value::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Alu {
    Add,
    AddShift(u8),
    SignExtend(u8),
    /// Replace one byte or the low word while preserving every other bit.
    Insert {
        at: u8,
        bits: u8,
    },
    Sub,
    And,
    Or,
    Xor,
    Mul,
    High,
    SignedHigh,
    Div,
    Clz,
    Ctz,
    ReverseBytes(u8),
    Shl,
    Shr,
    Sar,
    Eq,
    Less,
}
use Alu::*;

impl Alu {
    pub(super) fn eval(self, a: u64, b: u64) -> u64 {
        match self {
            Add => a.wrapping_add(b),
            AddShift(s) => a.wrapping_add(b << s),
            SignExtend(bits) => {
                let shift = 64 - bits;
                (((a << shift) as i64) >> shift) as u64
            }
            Insert { at, bits } => (a & !(mask(bits) << at)) | ((b & mask(bits)) << at),
            Sub => a.wrapping_sub(b),
            And => a & b,
            Or => a | b,
            Xor => a ^ b,
            Mul => a.wrapping_mul(b),
            High => ((u128::from(a) * u128::from(b)) >> 64) as u64,
            SignedHigh => ((i128::from(a as i64) * i128::from(b as i64)) >> 64) as u64,
            Div => a.checked_div(b).unwrap_or(0),
            Clz => a.leading_zeros().into(),
            Ctz => a.trailing_zeros().into(),
            ReverseBytes(bits) => a.swap_bytes() >> (64 - bits),
            Shl => a.wrapping_shl(b as u32),
            Shr => a.wrapping_shr(b as u32),
            Sar => (a as i64).wrapping_shr(b as u32) as u64,
            Eq => u64::from(a == b),
            Less => u64::from(a < b),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Atomic {
    Negate,
    Add,
    Or,
    And,
    Xor,
    Swap,
    /// Compare with the low bits of this guest register.
    Compare(u8),
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Op {
    Atomic(u8, Atomic),
    /// Accumulate the low bytes of the second operand, least significant first.
    Crc {
        bits: u8,
        castagnoli: bool,
    },
    Population,
    /// CMPXCHG8B or CMPXCHG16B, with the width of one half. Commits RDX:RAX and ZF only
    /// after a successful exclusive store, even on a mismatch.
    ComparePair(u8),
    /// The reservation holds the expected pair. Store these two
    /// registers if it still matches and return zero on success.
    StoreExclusivePair(u8, u8),
    /// A single full vector transfer. No later operation in this
    /// instruction can fault, so a successful load commits both lanes.
    Transfer {
        load: bool,
        slot: u8,
    },
    /// A masked-off element must not touch its address.
    MaskedStore {
        bits: u8,
        disabled: Value,
    },
    /// Atomically add zero to one byte when a store spans pages.
    ProbeWrite,
    /// Read a selected element, otherwise return zero without
    /// evaluating the address as a host memory operand.
    MaskedLoad(u8),
    /// Publish a completed gather element or capture an exit operand.
    Commit(u8),
    /// Store two computed words with one 128-bit transfer. The
    /// operands are the address, low word and this high word.
    StoreQuad(Value),
    Fence {
        full: bool,
    },
    Sse(crate::simd::Sse, u8),
    ReadMxcsr,
    WriteMxcsr,
    Float(crate::simd::Float, u8),
    SignedFloat(u8),
    Compute(Alu),
    Load(u8, i16),
    /// Base plus index, optionally scaled by the transfer width.
    IndexedLoad(u8, bool),
    Store(u8, i16),
    /// Return before touching memory if the first operand is zero.
    /// A failed exclusive store also sets its status register.
    SkipZero(Option<u8>),
}

/// Reflected polynomials use the same bit order as the hardware operations.
pub(super) fn polynomial(castagnoli: bool) -> u32 {
    if castagnoli {
        0x82f6_3b78
    } else {
        0xedb8_8320
    }
}

#[derive(Debug)]
pub(super) struct Step {
    pub(super) op: Op,
    pub(super) args: [Value; 2],
    pub(super) live: bool,
}

impl Step {
    pub(super) fn inputs(&self) -> impl Iterator<Item = Value> {
        let extra = match self.op {
            Op::StoreQuad(high) | Op::MaskedStore { disabled: high, .. } => Some(high),
            _ => None,
        };
        self.args.into_iter().chain(extra)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Carry {
    Output,
    InputOutput,
    Preserve,
}

/// Operands for host arithmetic and flag selection. Other hosts can
/// still use the ordinary operations and flag expressions.
#[derive(Clone, Copy, Debug)]
pub(super) struct Arithmetic {
    /// AH through BH occupy bits 8 through 15 of their register.
    pub high_byte: bool,
    pub carry: Carry,
    pub op: Alu,
    pub args: [Value; 2],
    pub bits: u8,
    pub dst: Option<u8>,
    pub live: u128,
}

mod forms;
pub(crate) use forms::*;

#[derive(Debug)]
pub(super) struct Instruction {
    /// Host arithmetic reads FPCR and contributes exceptions to FPSR.
    pub arm_fp: bool,
    pub arm: Option<ArmForm>,
    pub stack: Option<Stack>,
    pub sse: Option<SseForm>,
    pub selection: Option<Selection>,
    pub shifted: Option<Shifted>,
    pub shift: Option<Shift>,
    pub repeat: Option<Repeat>,
    pub comparison: Option<crate::simd::Comparison>,
    pub scalar: Option<crate::simd::Scalar>,
    pub vector: Option<crate::simd::Vector>,
    /// Register-only VEX operation and its L bit.
    pub wide: Option<(crate::simd::Vector, bool)>,
    pub(super) arithmetic: Option<Arithmetic>,
    pub(super) condition: Option<u8>,
    pub(super) pc: u64,
    pub(super) predicate: Option<Value>,
    pub(super) steps: Vec<Step>,
    pub(super) writes: Vec<(u8, Value)>,
}

pub(super) struct Builder {
    pub arm: Cell<Option<ArmForm>>,
    pub stack: Cell<Option<Stack>>,
    pub sse: Cell<Option<SseForm>>,
    pub selection: Cell<Option<Selection>>,
    pub shifted: Cell<Option<Shifted>>,
    pub shift: Cell<Option<Shift>>,
    pub repeat: Cell<Option<Repeat>>,
    pub comparison: Cell<Option<crate::simd::Comparison>>,
    pub scalar: Cell<Option<crate::simd::Scalar>>,
    pub vector: Cell<Option<crate::simd::Vector>>,
    pub wide: Cell<Option<(crate::simd::Vector, bool)>>,
    pub(super) guest: Arch,
    pub(super) native_sse: bool,
    pub(super) guest_bit_counts: bool,
    pub(super) exit: Cell<Option<Exit>>,
    predicate: Cell<Option<Value>>,
    pub(super) arithmetic: Cell<Option<Arithmetic>>,
    pub(super) branch_code: Cell<Option<u8>>,
    steps: RefCell<Vec<Step>>,
    writes: RefCell<Vec<(u8, Value)>>,
}

pub(super) fn mask(bits: u8) -> u64 {
    u64::MAX >> (64 - bits)
}

impl Builder {
    pub(super) fn new(guest: Arch) -> Self {
        Self {
            arm: Cell::new(None),
            stack: Cell::new(None),
            sse: Cell::new(None),
            selection: Cell::new(None),
            shifted: Cell::new(None),
            shift: Cell::new(None),
            repeat: Cell::new(None),
            comparison: Cell::new(None),
            scalar: Cell::new(None),
            vector: Cell::new(None),
            wide: Cell::new(None),
            guest,
            native_sse: false,
            guest_bit_counts: false,
            exit: Cell::new(None),
            predicate: Cell::new(None),
            arithmetic: Cell::new(None),
            branch_code: Cell::new(None),
            steps: RefCell::default(),
            writes: RefCell::default(),
        }
    }
    pub(super) fn finish(self, pc: u64) -> Instruction {
        // A guest store or supervisor entry may clear the local monitor.
        // This also catches a store that puts the same value back.
        if self.guest == Arch::Arm
            && (self.exit.get() == Some(Exit::Trap)
                || self.steps.borrow().iter().any(|s| {
                    matches!(
                        s.op,
                        Op::Store(..)
                            | Op::Atomic(..)
                            | Op::StoreExclusivePair(..)
                            | Op::Transfer { load: false, .. }
                    )
                }))
        {
            self.write(crate::RESERVATION, Imm(0));
        }
        let arm_fp = self.guest == Arch::Arm
            && self
                .steps
                .borrow()
                .iter()
                .any(|s| matches!(s.op, Op::Float(..) | Op::SignedFloat(_) | Op::Sse(..)));
        Instruction {
            arm_fp,
            arm: self.arm.get(),
            stack: self.stack.get(),
            sse: self.sse.get(),
            selection: self.selection.get(),
            shifted: self.shifted.get(),
            shift: self.shift.get(),
            repeat: self.repeat.get(),
            comparison: self.comparison.get(),
            scalar: self.scalar.get(),
            vector: self.vector.get(),
            wide: self.wide.get(),
            pc,
            predicate: self.predicate.get(),
            arithmetic: self.arithmetic.get(),
            condition: self.branch_code.get(),
            steps: self.steps.into_inner(),
            writes: self.writes.into_inner(),
        }
    }
    pub(super) fn step(&self, op: Op, a: Value, b: Value) -> Value {
        let mut steps = self.steps.borrow_mut();
        let id = steps.len();
        steps.push(Step {
            op,
            args: [a, b],
            live: false,
        });
        Temp(id)
    }
    pub(super) fn alu(&self, op: Alu, a: Value, b: Value) -> Value {
        match (a, b, op) {
            (Imm(x), Imm(y), _) => Imm(op.eval(x, y)),
            (_, Imm(0), Add | Sub | Or | Xor | Shl | Shr | Sar) | (_, Imm(u64::MAX), And) => a,
            (_, Imm(0), And | Mul) => Imm(0),
            _ if a == b && matches!(op, Sub | Xor) => Imm(0),
            _ => self.step(Op::Compute(op), a, b),
        }
    }
    pub(super) fn low(&self, a: Value, bits: u8) -> Value {
        if let Temp(t) = a {
            let steps = self.steps.borrow();
            let step = &steps[t];
            match step.op {
                Op::Load(width, _) | Op::Atomic(width, _) if width <= bits => return a,
                Op::Compute(And) if matches!(step.args[1],Imm(k) if k<=mask(bits)) => return a,
                Op::Compute(ReverseBytes(width)) if width <= bits => return a,
                Op::Compute(Eq | Less) => return a,
                _ => {}
            }
        }
        self.alu(And, a, Imm(mask(bits)))
    }
    pub(super) fn signed(&self, a: Value, bits: u8) -> Value {
        let shift = Imm((64 - bits).into());
        self.alu(Sar, self.alu(Shl, a, shift), shift)
    }
    pub(super) fn bit(&self, a: Value, n: u8) -> Value {
        self.low(self.alu(Shr, a, Imm(n.into())), 1)
    }
    pub(super) fn invert(&self, a: Value) -> Value {
        self.alu(Xor, a, Imm(1))
    }
    pub(super) fn select(&self, cond: Value, yes: Value, no: Value) -> Value {
        if cond == Imm(1) || yes == no {
            return yes;
        }
        if cond == Imm(0) {
            return no;
        }
        let m = self.alu(Sub, Imm(0), cond);
        self.alu(Xor, no, self.alu(And, m, self.alu(Xor, yes, no)))
    }
    pub(super) fn fence(&self) {
        self.step(Op::Fence { full: true }, Imm(0), Imm(0));
    }
    /// An ordering constraint already satisfied by x86 TSO.
    pub(super) fn ordered(&self) {
        self.step(Op::Fence { full: false }, Imm(0), Imm(0));
    }
    pub(super) fn atomic(&self, op: Atomic, bits: u8, address: Value, source: Value) -> Value {
        self.step(Op::Atomic(bits, op), address, source)
    }
    pub(super) fn transfer(&self, addr: Value, slot: u8, load: bool) {
        self.step(Op::Transfer { load, slot }, addr, Imm(0));
    }
    pub(super) fn base_offset(&self, addr: Value) -> Option<(u8, u64)> {
        match addr {
            Reg(r @ 0..=15) => Some((r, 0)),
            Temp(t) => {
                let steps = self.steps.borrow();
                match (steps[t].op, steps[t].args) {
                    (Op::Compute(Add), [Reg(r @ 0..=15), Imm(d)]) => Some((r, d)),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    pub(super) fn load(&self, addr: Value, bits: u8) -> Value {
        self.step(Op::Load(bits, 0), addr, Imm(0))
    }
    pub(super) fn store(&self, addr: Value, bits: u8, data: Value) {
        self.step(Op::Store(bits, 0), addr, data);
    }
    pub(super) fn write(&self, r: u8, value: Value) {
        // Capture old registers before a parallel copy, e.g. LDP with
        // writeback or XCHG. All computed values are already snapshots.
        let value = if let Reg(_) = value {
            self.step(Op::Compute(Add), value, Imm(0))
        } else {
            value
        };
        self.writes.borrow_mut().push((r, value));
    }
    /// All lanes of one instruction contribute to a single sticky update.
    pub(super) fn raise(&self, flags: Value) {
        let mut writes = self.writes.borrow_mut();
        if let Some((_, status)) = writes.iter_mut().find(|(r, _)| *r == crate::FPSR) {
            *status = self.alu(Or, *status, flags);
        } else {
            writes.push((crate::FPSR, self.alu(Or, Reg(crate::FPSR), flags)));
        }
    }
    /// Revise a pending flag when an instruction preserves it or makes
    /// the update conditional. No guest write has taken effect yet.
    pub(super) fn flag(&self, r: u8, update: impl FnOnce(Value) -> Value) {
        self.arithmetic.set(None);
        let mut writes = self.writes.borrow_mut();
        let (_, value) = writes.iter_mut().find(|(slot, _)| *slot == r).unwrap();
        *value = update(*value);
    }
    pub(super) fn jump(&self, target: Value, exit: Exit) {
        // A lone indirect jump has no parallel writes that could
        // overwrite a register target before the lookup.
        if matches!(exit, Exit::Indirect | Exit::Return) && self.writes.borrow().is_empty() {
            self.writes.borrow_mut().push((PC, target));
        } else {
            self.write(PC, target);
        }
        self.exit.set(Some(exit));
    }
    pub(super) fn branch(&self, cond: Value, taken: u64, next: u64) {
        self.predicate.set(Some(cond));
        self.jump(
            self.select(cond, Imm(taken), Imm(next)),
            Exit::Branch(taken, next),
        );
    }
    pub(super) fn condition(&self, code: u8) -> Value {
        let sign = self.alu(Xor, Reg(N), Reg(V));
        let base = match (self.guest, code >> 1) {
            (Arch::Arm, 0) | (Arch::X86, 2) => Reg(Z),
            (Arch::Arm, 1) | (Arch::X86, 1) => Reg(C),
            (Arch::Arm, 2) | (Arch::X86, 4) => Reg(N),
            (Arch::Arm, 3) | (Arch::X86, 0) => Reg(V),
            (Arch::Arm, 4) => self.alu(And, Reg(C), self.invert(Reg(Z))),
            (Arch::Arm, 5) => self.invert(sign),
            (Arch::Arm, 6) => self.invert(self.alu(Or, Reg(Z), sign)),
            (Arch::Arm, _) => return Imm(1),
            (Arch::X86, 3) => self.alu(Or, Reg(C), Reg(Z)),
            (Arch::X86, 5) => Reg(P),
            (Arch::X86, 6) => sign,
            (Arch::X86, _) => self.alu(Or, Reg(Z), sign),
        };
        if code & 1 != 0 {
            self.invert(base)
        } else {
            base
        }
    }
    /// The sign of the operands still decides overflow with a carry
    /// input. If the unsigned comparison ties, the extra bit decides.
    pub(super) fn with_carry(&self, op: Alu, x: Value, y: Value, bits: u8, flags: bool) -> Value {
        let complement = op == Sub && self.guest == Arch::Arm;
        let input = if complement {
            self.invert(Reg(C))
        } else {
            Reg(C)
        };
        let result = self.low(self.alu(op, self.alu(op, x, y), input), bits);
        if flags {
            self.flags(op, x, y, result, bits);
            let tie = self.alu(Eq, x, if op == Sub { y } else { result });
            self.flag(C, |v| self.select(tie, Reg(C), v));
        }
        result
    }

    pub(super) fn reverse_bits(&self, mut x: Value) -> Value {
        for (distance, mask) in [
            (1, 0x5555555555555555),
            (2, 0x3333333333333333),
            (4, 0x0f0f0f0f0f0f0f0f),
        ] {
            let l = self.alu(Shl, self.alu(And, x, Imm(mask)), Imm(distance));
            let r = self.alu(And, self.alu(Shr, x, Imm(distance)), Imm(mask));
            x = self.alu(Or, l, r)
        }
        self.alu(ReverseBytes(64), x, Imm(0))
    }

    pub(super) fn flags(&self, op: Alu, x: Value, y: Value, result: Value, bits: u8) {
        self.write(Z, self.alu(Eq, result, Imm(0)));
        self.write(N, self.bit(result, bits - 1));
        let diff = self.alu(Xor, x, y);
        let (carry, overflow) = match op {
            Add | Sub => {
                let (carry, signs) = if op == Add {
                    (
                        self.alu(Less, result, x),
                        self.alu(Xor, diff, Imm(u64::MAX)),
                    )
                } else {
                    let borrow = self.alu(Less, x, y);
                    (
                        if self.guest == Arch::Arm {
                            self.invert(borrow)
                        } else {
                            borrow
                        },
                        diff,
                    )
                };
                (
                    carry,
                    self.bit(self.alu(And, signs, self.alu(Xor, x, result)), bits - 1),
                )
            }
            _ => (Imm(0), Imm(0)),
        };
        self.write(C, carry);
        self.write(V, overflow);
        if self.guest == Arch::X86 {
            self.write(A, self.bit(self.alu(Xor, diff, result), 4));
            let mut parity = result;
            for distance in [4, 2, 1] {
                parity = self.alu(Xor, parity, self.alu(Shr, parity, Imm(distance)));
            }
            self.write(P, self.invert(self.low(parity, 1)));
        }
    }
}

/// A value needed on any exit stays live. So does every register on entry
/// to an instruction that can fault, even one whose result nobody reads.
pub(super) fn prune(block: &mut [Instruction]) {
    liveness(block, ALL, true);
}

pub(super) const ALL: u128 = u128::MAX >> (128 - SLOTS);

/// Intermediate iterations only compute the input set. Discarding a
/// write before a back edge reaches a fixed point would lose loop inputs.
pub(super) fn liveness(block: &mut [Instruction], mut live: u128, prune: bool) -> u128 {
    for i in block.iter_mut().rev() {
        // Definitions precede every use. Mark their existing bits on
        // the backward walk, including on fixed-point iterations.
        for step in &mut i.steps {
            step.live = false;
        }
        let output = live;
        let keep = |&(r, _): &(u8, Value)| output & (1 << r) != 0;
        if prune {
            i.writes.retain(keep);
            if let Some(scalar) = &mut i.scalar {
                const NZCV: u128 = (1 << N) | (1 << Z) | (1 << C) | (1 << V);
                scalar.flags_live = output & NZCV != 0;
            }
        }
        for &(r, _) in &i.writes {
            live &= !(1 << r);
        }
        let mut mark = |v| match v {
            Reg(r) => live |= 1 << r,
            Temp(t) => i.steps[t].live = true,
            Imm(_) => {}
        };
        for &write in &i.writes {
            if keep(&write) {
                mark(write.1)
            }
        }
        if let Some(arith) = i.arithmetic.filter(|a| a.live != 0) {
            for v in arith.args {
                mark(v)
            }
        }
        let mut fault = false;
        for n in (0..i.steps.len()).rev() {
            let (defs, rest) = i.steps.split_at_mut(n);
            let step = &mut rest[0];
            let effect = !matches!(
                step.op,
                Op::Compute(_)
                    | Op::Sse(..)
                    | Op::Float(..)
                    | Op::SignedFloat(_)
                    | Op::Crc { .. }
                    | Op::Population
            );
            fault |= effect && !matches!(step.op, Op::Fence { .. });
            // An unused arithmetic result can still raise an exception.
            step.live |=
                effect || matches!(step.op, Op::Sse(..) | Op::Float(..) | Op::SignedFloat(_));
            if step.live {
                for arg in step.inputs() {
                    match arg {
                        Reg(r) => live |= 1 << r,
                        Temp(t) => defs[t].live = true,
                        Imm(_) => {}
                    }
                }
            }
        }
        if i.arm_fp {
            live |= (1 << crate::FPCR) | (1 << crate::FPSR);
        }
        if fault {
            live = ALL
        }
    }
    live
}

/// The output set is final before instruction selection. A native ALU
/// keeps just its inputs and any faults that precede the commit.
pub(super) fn native_flags(i: &mut Instruction) {
    if let Some(mut op) = i.arithmetic {
        op.live = i.writes.iter().fold(0, |live, (r, _)| live | (1u128 << r));
        if op.live == 0 {
            return;
        }
        op.dst = op.dst.filter(|d| op.live & (1 << d) != 0);
        if op.bits <= 32 {
            for value in &mut op.args {
                if let Temp(t) = *value {
                    let step = &i.steps[t];
                    if matches!(step.op, Op::Compute(And)) && step.args[1] == Imm(mask(op.bits)) {
                        *value = step.args[0];
                    }
                }
            }
        }
        i.arithmetic = Some(op);
    } else if i.condition.is_none() {
        return;
    }
    i.writes.clear();
    liveness(core::slice::from_mut(i), ALL, true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fault_can_observe_an_overwritten_register() {
        for access in [false, true] {
            let first = Builder::new(Arch::X86);
            first.write(0, Imm(7));
            let last = Builder::new(Arch::X86);
            if access {
                last.load(Reg(1), 64);
            }
            last.write(0, Imm(8));
            let mut block = [first.finish(0), last.finish(1)];
            prune(&mut block);
            assert_eq!(block[0].writes.contains(&(0, Imm(7))), access);
            assert_eq!(block[1].writes, [(0, Imm(8))]);
            assert!(block[1].steps.iter().all(|s| s.live));
        }
    }
}
