//! System V AMD64. RDI points to state. RAX and RCX are the operands,
//! RDX holds the upper half of wide products.

mod asm;
mod atomic;
mod forms;
use asm::{LOAD, STORE};
mod division;
mod shifted;
mod vector;

use super::{Machine, Op, Place};
use crate::ir::{Alu, Alu::*, Arithmetic, Atomic, Instruction, Value};
use crate::{registers, Arch};
use alloc::vec::Vec;

#[derive(Default)]
pub(super) struct X86(Vec<u8>, Option<usize>, [Option<u8>; 2]);

impl X86 {
    pub(super) fn new(nodes: &[super::Node]) -> Self {
        let mut counts = [0usize; 32];
        for node in nodes {
            // Call continuations can re-enter after another unit has
            // reused the locals. Wide arithmetic needs RDX and atomics
            // also need RSI, which normally hold the temporaries.
            if matches!(node.exit, crate::Exit::Call(_)) {
                return Self::default();
            }
            for i in &node.instructions {
                let mut read = |v| {
                    if let Value::Reg(r @ 0..=31) = v {
                        counts[r as usize] += 1
                    }
                };
                for s in i.steps.iter().filter(|s| s.live) {
                    if matches!(
                        s.op,
                        Op::Atomic(..)
                            | Op::ComparePair(_)
                            | Op::StoreExclusivePair(..)
                            | Op::Compute(High | SignedHigh | Div)
                    ) {
                        return Self::default();
                    }
                    for v in s.args {
                        read(v)
                    }
                }
                for &(r, v) in &i.writes {
                    read(Value::Reg(r));
                    read(v)
                }
                if let Some(op) = i.arithmetic.filter(|a| a.live != 0) {
                    for v in op.args {
                        read(v)
                    }
                    if let Some(r) = op.dst {
                        read(Value::Reg(r))
                    }
                }
            }
        }
        for &(slot, _) in registers(Arch::X86) {
            counts[slot as usize] = 0;
        }
        let mut x = Self::default();
        for slot in &mut x.2 {
            let (r, &score) = counts.iter().enumerate().max_by_key(|&(_, n)| n).unwrap();
            if score < 4 {
                break;
            }
            *slot = Some(r as u8);
            counts[r] = 0;
        }
        x
    }

    fn save_flags(&mut self, op: Arithmetic) {
        // Each flag home holds a canonical zero or one, so SETcc only
        // needs to update the low byte. The stores preserve RFLAGS.
        for (slot, cc) in [
            (crate::C, if op.op == Sub { 3 } else { 2 }),
            (crate::Z, 4),
            (crate::N, 8),
            (crate::V, 0),
        ] {
            if op.live & (1 << slot) != 0 {
                self.set_condition(slot, cc)
            }
        }
    }

    // A load on a loop back edge must leave RFLAGS intact even while
    // forming its address. Restrict this path to MOV and indexed MOV.
    fn loop_load(&mut self, i: &Instruction) -> bool {
        let &[(dst, Value::Temp(t))] = i.writes.as_slice() else {
            return false;
        };
        if dst >= 32
            || i.steps
                .iter()
                .enumerate()
                .any(|(n, s)| n != t && s.live && !matches!(s.op, Op::Compute(_)))
        {
            return false;
        }
        let Op::Load(bits, 0) = i.steps[t].op else {
            return false;
        };
        let addr = i.steps[t].args[0];
        if let Value::Reg(base @ 0..=31) = addr {
            let b = self.input(base, 0);
            let target = Place::State(dst);
            self.load(bits, self.reg(target).unwrap_or(0), b, None, 0);
            if self.reg(target).is_none() {
                self.write(target)
            }
            true
        } else {
            self.indexed_load(i, dst, bits, addr)
        }
    }

    fn reg(&self, from: Place) -> Option<u8> {
        match from {
            Place::Register(r) => Some(r),
            Place::State(g) if self.1.is_some() => registers(Arch::X86)
                .iter()
                .find(|p| p.0 == g)
                .map(|p| p.1)
                .or_else(|| {
                    self.2
                        .iter()
                        .position(|r| *r == Some(g))
                        .map(|i| 10 + i as u8)
                }),
            _ => None,
        }
    }
    // A scalar load can use a pinned base and index even when the
    // destination still lives in State. RAX and RCX are scratch.

    fn input(&mut self, slot: u8, scratch: u8) -> u8 {
        let place = Place::State(slot);
        self.reg(place).unwrap_or_else(|| {
            self.materialize(scratch, place);
            scratch
        })
    }
    fn indexed_load(&mut self, i: &Instruction, dst: u8, bits: u8, address: Value) -> bool {
        use Value::*;
        let Temp(t) = address else { return false };
        let address = &i.steps[t];
        let (Op::Compute(Add), [Reg(base), offset]) = (address.op, address.args) else {
            return false;
        };
        let (index, disp) = match offset {
            Imm(k) => {
                let Ok(d) = i32::try_from(k as i64) else {
                    return false;
                };
                (None, d)
            }
            Reg(r) => (Some((0, r)), 0),
            Temp(t) => {
                let step = &i.steps[t];
                let (Op::Compute(Shl), [Reg(r), Imm(s @ 1..=3)]) = (step.op, step.args) else {
                    return false;
                };
                (Some((s as u8, r)), 0)
            }
        };
        let b = self.input(base, 0);
        let x = index.map(|(s, r)| (s, self.input(r, 1)));
        let target = Place::State(dst);
        self.load(bits, self.reg(target).unwrap_or(0), b, x, disp);
        if self.reg(target).is_none() {
            self.write(target)
        }
        true
    }
    // IMUL and ADD can both consume a state slot as a memory operand.
    // Truncation to a W register is implicit in their 32-bit form.
    fn accumulate(&mut self, i: &Instruction, dst: u8, mut result: usize) -> bool {
        use Value::*;
        let mut wide = true;
        let s = &i.steps[result];
        if let (Op::Compute(And), [Temp(t), Imm(0xffff_ffff)]) = (s.op, s.args) {
            result = t;
            wide = false;
        }
        let add = &i.steps[result];
        let (Op::Compute(Add), [Reg(acc), Temp(t)]) = (add.op, add.args) else {
            return false;
        };
        let mul = &i.steps[t];
        let (Op::Compute(Mul), [Reg(a), Reg(b)]) = (mul.op, mul.args) else {
            return false;
        };
        self.materialize(0, Place::State(a));
        self.multiply_add(wide, b, acc);
        self.write(Place::State(dst));
        true
    }
}
impl Machine for X86 {
    fn saves_rbx(&self) -> bool {
        self.1.is_some()
    }
    fn loop_body(
        &mut self,
        node: &super::Node,
        features: crate::Features,
        sites: &mut Vec<crate::Site>,
    ) -> bool {
        use crate::{FlagSource, Site};
        let [body @ .., cmp, branch] = node.instructions.as_slice() else {
            return false;
        };
        let (Some(cc), Some(op)) = (branch.condition, cmp.arithmetic) else {
            return false;
        };
        let [Value::Reg(r @ 0..=31), Value::Imm(k)] = op.args else {
            return false;
        };
        if op.op != Sub
            || op.dst.is_some()
            || op.live == 0
            || (op.bits == 64 && i32::try_from(k as i64).is_err())
        {
            return false;
        }
        // Only faults may observe the previous comparison before the
        // loop computes a new one. Reject partial writes and early exits.
        if body.iter().any(|i| {
            i.arithmetic.is_some()
                || i.condition.is_some()
                || i.writes
                    .iter()
                    .any(|&(s, _)| (crate::C..=crate::A).contains(&s))
                || i.steps.iter().filter(|s| s.live).any(|s| {
                    !matches!(s.op, Op::Compute(_) | Op::Load(..))
                        || s.args
                            .iter()
                            .any(|v| matches!(v, Value::Reg(crate::C..=crate::A)))
                })
        }) {
            return false;
        }
        let end = body
            .iter()
            .rposition(|i| {
                i.steps
                    .iter()
                    .any(|s| s.live && matches!(s.op, Op::Load(..)))
            })
            .map_or(0, |n| n + 1);
        let (loads, rest) = body.split_at(end);
        let start = self.0.len();
        let first = sites.len();
        for i in loads {
            sites.push(Site {
                pc: i.pc,
                offset: self.0.len(),
                flags: FlagSource::Inverted,
            });
            if !self.loop_load(i) {
                self.0.truncate(start);
                sites.truncate(first);
                return false;
            }
        }
        // The first iteration has incoming flags in State. Give its loads
        // distinct fault PCs from the same loads after the back edge.
        let mut back = start;
        if !loads.is_empty() {
            let len = self.0.len() - start;
            let skip = self.jump(false);
            back = self.0.len();
            self.0.extend_from_within(start..start + len);
            for n in first..first + loads.len() {
                let site = sites[n];
                sites.push(Site {
                    offset: back + (site.offset - start),
                    flags: FlagSource::ArmCompare,
                    ..site
                });
            }
            self.patch(skip, self.0.len());
        }
        super::body(self, features, rest, sites, false);
        sites.push(Site {
            pc: cmp.pc,
            offset: self.0.len(),
            flags: FlagSource::Inverted,
        });
        assert!(self.immediate(7, Place::State(r), k, op.bits));
        sites.push(Site {
            pc: branch.pc,
            offset: self.0.len(),
            flags: FlagSource::ArmCompare,
        });
        let jump = self.condition(Some(cc));
        self.patch(jump, back);
        self.save_flags(op);
        true
    }
    fn cache(&mut self, load: bool) {
        for (n, r) in self.2.into_iter().enumerate() {
            if let Some(r) = r {
                self.raw_memory(
                    if load { LOAD } else { STORE },
                    10 + n as u8,
                    Place::State(r),
                );
            }
        }
    }
    fn locals(&self) -> [Option<u8>; 2] {
        self.2
    }
    fn temps(&self) -> &'static [u8] {
        if self.2[0].is_some() {
            &[2, 6]
        } else if self.1.is_some() {
            &[10, 11]
        } else {
            &[8, 9, 10, 11]
        }
    }
    fn code(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
    fn frame(&mut self, size: usize, enter: bool) {
        self.assemble_frame(size, enter)
    }
    fn enter(&mut self) {
        const SAVED: [u8; 6] = [3, 5, 12, 13, 14, 15];
        for r in SAVED {
            self.push(r)
        }
        self.push(6);
        self.mov(15, 4);
        for &(slot, r) in registers(Arch::X86) {
            self.raw_memory(LOAD, r, Place::State(slot))
        }
        let start = self.jump(false);
        self.1 = Some(self.0.len());
        self.mov(4, 15);
        self.pop(6);
        for &(slot, r) in registers(Arch::X86) {
            self.raw_memory(STORE, r, Place::State(slot))
        }
        for r in SAVED.into_iter().rev() {
            self.pop(r)
        }
        self.return_pop(0);
        self.patch(start, self.0.len());
    }
    fn call(&mut self, next: u64) -> usize {
        self.mov(0, 15);
        self.subtract_stack_pointer(); // SUB RAX,RSP
        self.test_stack_depth(); // TEST EAX,4096
        let room = self.jump_equal(true);
        self.mov(4, 15);
        self.bind_short(room);
        self.materialize(0, Place::Immediate(next));
        self.push(0);
        self.call_relative()
    }
    fn matched_return(&mut self) {
        self.memory(LOAD, 0, Place::State(crate::PC));
        self.compare_stack_base(); // CMP RSP,R15
        let empty = self.jump_equal(true);
        self.compare_return_address(); // CMP [RSP+8],RAX
        let miss = self.jump_equal(false);
        self.return_pop(8);
        self.bind_short(miss);
        self.mov(4, 15);
        self.bind_short(empty);
    }
    fn divide(&mut self, div: crate::Division) -> Vec<usize> {
        self.integer_division(div)
    }
    fn indirect(&mut self) {
        self.memory(LOAD, 0, Place::State(crate::PC));
        self.mov(1, 0);
        self.shift_table_index(); // SHL RCX,2
        self.mask_table_index(); // AND ECX,0xfff0
        self.load_table(); // MOV RDX,[R15]
        self.compare_table_tag(); // CMP [RDX+RCX],RAX
        let miss = self.jump_equal(false);
        self.test_table_target(); // CMP [RDX+RCX+8],0
        let empty = self.jump_equal(true);
        self.jump_table_target(); // JMP [RDX+RCX+8]
        self.bind_short(empty);
        self.bind_short(miss)
    }
    fn leave(&mut self, token: usize) {
        if let Some(epilogue) = self.1 {
            self.read(false, Place::Immediate(token as u64));
            let at = self.jump(false);
            self.patch(at, epilogue);
        } else {
            self.return_pop(0)
        }
    }
    fn arithmetic(&mut self, op: Arithmetic, [a, b]: [Place; 2], _: crate::FlagSource) {
        let compare = matches!((op.op,op.dst,b),(Sub,None,Place::Immediate(k)) if self.immediate(7,a,k,op.bits));
        if !compare {
            self.materialize(0, a);
            self.materialize(1, b);
            self.arithmetic_pair(op);
            if let Some(dst) = op.dst {
                self.write(Place::State(dst));
            }
        }
        self.save_flags(op)
    }
    fn condition(&mut self, code: Option<u8>) -> usize {
        self.assemble_condition(code)
    }
    fn jump(&mut self, conditional: bool) -> usize {
        self.assemble_jump(conditional)
    }
    fn patch(&mut self, at: usize, to: usize) {
        self.assemble_patch(at, to)
    }
    fn read(&mut self, second: bool, from: Place) {
        self.materialize(u8::from(second), from)
    }
    fn write(&mut self, to: Place) {
        if let Some(r) = self.reg(to) {
            self.mov(r, 0)
        } else {
            self.raw_memory(STORE, 0, to)
        }
    }
    fn copy(&mut self, from: Place, to: Place) {
        if from == to {
            return;
        }
        if let Some(dst) = self.reg(to) {
            self.materialize(dst, from)
        } else if let Some(src) = self.reg(from) {
            self.raw_memory(STORE, src, to)
        } else {
            self.read(false, from);
            self.write(to)
        }
    }
    fn numeric(&mut self, scalar: crate::simd::Scalar) -> Option<usize> {
        self.scalar_number(scalar)
    }
    fn specialized(&self, i: &crate::ir::Instruction) -> bool {
        matches!(i.arm, Some(crate::ir::ArmForm::StorePair { .. }))
            || self.1.is_some()
                && (i.arm.is_some()
                    || i.comparison.is_some_and(|c| c.guest == Arch::Arm)
                    || i.vector.is_some()
                    || (i.shifted.is_some() && i.arithmetic.is_none_or(|a| a.live != 0)))
    }
    fn instruction(&mut self, i: &Instruction, _: crate::Features) -> bool {
        if self.specialized(i) {
            if let Some(form) = i.arm {
                self.arm_form(form, i);
                return true;
            }
            if let Some(c) = i.comparison {
                if !i.writes.is_empty() {
                    self.compare_scalar(c)
                }
                return true;
            }
            if let Some(op) = i.shifted {
                self.shifted(op, i);
                return true;
            }
            if !i.writes.is_empty() {
                self.sse2(i.vector.unwrap())
            }
            return true;
        }
        let &[(dst, Value::Temp(t))] = i.writes.as_slice() else {
            return false;
        };
        if dst >= 32
            || self.1.is_none()
            || i.steps
                .iter()
                .enumerate()
                .any(|(id, s)| s.live && id != t && !matches!(s.op, Op::Compute(_)))
        {
            return false;
        }
        if let (Op::Compute(how @ (Add | Sub)), [Value::Reg(r), Value::Imm(k)]) =
            (i.steps[t].op, i.steps[t].args)
        {
            if r == dst && self.immediate(if how == Add { 0 } else { 5 }, Place::State(dst), k, 64)
            {
                return true;
            }
        }
        match i.steps[t].op {
            Op::Load(bits, 0) => self.indexed_load(i, dst, bits, i.steps[t].args[0]),
            Op::Compute(And | Add) => self.accumulate(i, dst, t),
            _ => false,
        }
    }
    fn select(&mut self, op: Op, args: [Place; 2], out: Place, _: crate::Features) -> bool {
        if let Op::Load(bits, 0) = op {
            if let Some(a) = self.reg(args[0]) {
                self.load(bits, self.reg(out).unwrap_or(0), a, None, 0);
                if self.reg(out).is_none() {
                    self.write(out)
                }
                return true;
            }
        }
        let Op::Compute(alu) = op else { return false };
        let [a, b] = args;
        let Some(dst) = self.reg(out) else {
            return false;
        };
        let move_lhs = self.reg(a) != Some(dst);
        // A last-use temporary can occupy either operand. Copying the
        // left input over the right one would lose its original value.
        if move_lhs && self.reg(b) == Some(dst) {
            return false;
        }
        self.register_alu(alu, a, b, dst)
    }
    fn apply(&mut self, op: Op, features: crate::Features) {
        match op {
            Op::Population => self.population(features.popcnt),
            Op::Crc { bits, castagnoli } => self.crc(bits, castagnoli, features.crc32),
            Op::SignedFloat(bits) => self.signed_to_float(bits),
            Op::Float(op, bits) => self.float_binary(op, bits),
            Op::Transfer { load, slot } => self.transfer_vector(slot, load),
            Op::Fence => self.mfence(),
            Op::ComparePair(bits) => self.compare_pair(bits),
            Op::StoreExclusivePair(first, second) => self.store_exclusive_pair(first, second),
            Op::Atomic(bits, kind) => self.atomic(kind, bits),
            Op::SkipZero(_) => unreachable!(),
            Op::Compute(alu) => self.accumulator_alu(alu),
            Op::IndexedLoad(..) | Op::Load(_, 1.. | ..=-1) | Op::Store(_, 1.. | ..=-1) => {
                unreachable!()
            }
            Op::Load(bits, 0) => self.indirect_access(true, bits),
            Op::Store(bits, 0) => self.indirect_access(false, bits),
        }
    }
}

pub(super) use asm::direct;

pub(crate) fn arm_condition(op: Alu, code: u8) -> Option<u8> {
    let base = match code >> 1 {
        0 => 4,
        1 if op == Sub => 3,
        1 => 2,
        2 => 8,
        3 => 0,
        4 if op == Sub => 7,
        5 => 13,
        6 => 15,
        _ => return None,
    };
    Some(base ^ (code & 1))
}

#[cfg(feature = "profile")]
mod probes;
#[cfg(feature = "profile")]
pub(super) use probes::*;
