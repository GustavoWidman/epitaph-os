//! System V AMD64. RDI points to state. RAX and RCX are the operands,
//! RDX holds the upper half of wide products.

mod address;
mod asm;
mod atomic;
mod forms;
mod mxcsr;
use asm::{LOAD, STORE};
mod division;
mod lookup;
mod neon;
mod shifted;
mod vector;

use super::{Machine, Op, Place};
use crate::ir::{Alu, Alu::*, Arithmetic, Atomic, Instruction, Value};
use crate::{registers, Arch};
use alloc::vec::Vec;

#[derive(Default)]
pub(super) struct X86 {
    relocations: super::Relocations,
    code: Vec<u8>,
    epilogue: Option<usize>,
    /// The jumps to a way out that is not in this code, if it is not.
    exits: Option<Vec<usize>>,
    locals: [Option<u8>; 2],
    sse: bool,
    /// The host's control word follows FPCR.
    arm: bool,
}

impl X86 {
    pub(super) fn with_sse(mut self, enabled: bool) -> Self {
        self.sse = enabled;
        self
    }
    pub(super) fn with_arm(mut self, enabled: bool) -> Self {
        self.arm = enabled;
        self
    }
    pub(super) fn new(nodes: &[super::Node]) -> Self {
        let mut counts = [0usize; 32];
        let loops = |n: &super::Node| n.targets.contains(&n.pc);
        // A cold call on the way out of a loop should not evict its
        // indices. Without a loop the reload at each return dominates.
        if !nodes.iter().any(loops) && nodes.iter().any(|n| matches!(n.exit, crate::Exit::Call(_)))
        {
            return Self::default();
        }
        for node in nodes {
            // Give a repeated use priority over one use in each of
            // the other blocks. Four pays for a load and a spill.
            let weight = if loops(node) { nodes.len().max(4) } else { 1 };
            for i in &node.instructions {
                let mut read = |v| {
                    if let Value::Reg(r @ 0..=31) = v {
                        counts[r as usize] += weight
                    }
                };
                // Wide arithmetic and atomics need the same RDX and
                // RSI that hold temporaries when locals are in use.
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
                    for v in s.inputs() {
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
        for slot in &mut x.locals {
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

    fn reg(&self, from: Place) -> Option<u8> {
        match from {
            Place::Register(r) => Some(r),
            Place::State(g) if self.epilogue.is_some() => registers(Arch::X86)
                .iter()
                .find(|p| p.0 == g)
                .map(|p| p.1)
                .or_else(|| {
                    self.locals
                        .iter()
                        .position(|r| *r == Some(g))
                        .map(|i| 10 + i as u8)
                }),
            _ => None,
        }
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
    fn relocations(&mut self) -> &mut super::Relocations {
        &mut self.relocations
    }
    fn saves_rbx(&self) -> bool {
        self.epilogue.is_some()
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
        // SUBS of a loop counter has the same NZCV recovery rule
        // as CMP. Commit the decrement before testing the back edge.
        let group = match op.dst {
            None => 7,
            Some(d) if d == r && (op.bits == 64 || self.reg(Place::State(r)).is_some()) => 5,
            _ => return false,
        };
        if op.op != Sub
            || op.carry != crate::ir::Carry::Output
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
        let start = self.code.len();
        let first = sites.len();
        for i in loads {
            sites.push(Site {
                pc: i.pc,
                offset: self.code.len(),
                flags: FlagSource::Inverted,
            });
            if !self.loop_load(i) {
                self.code.truncate(start);
                sites.truncate(first);
                return false;
            }
        }
        // The first iteration has incoming flags in State. Give its loads
        // distinct fault PCs from the same loads after the back edge.
        let mut back = start;
        if !loads.is_empty() {
            let len = self.code.len() - start;
            let skip = self.jump(false);
            back = self.code.len();
            self.code.extend_from_within(start..start + len);
            for n in first..first + loads.len() {
                let site = sites[n];
                sites.push(Site {
                    offset: back + (site.offset - start),
                    flags: FlagSource::ArmCompare,
                    ..site
                });
            }
            self.patch(skip, self.code.len());
        }
        super::body(self, features, rest, sites, None);
        sites.push(Site {
            pc: cmp.pc,
            offset: self.code.len(),
            flags: FlagSource::Inverted,
        });
        assert!(self.immediate(group, Place::State(r), k, op.bits));
        sites.push(Site {
            pc: branch.pc,
            offset: self.code.len(),
            flags: FlagSource::ArmCompare,
        });
        let jump = self.condition(Some(cc));
        self.patch(jump, back);
        self.save_flags(op);
        true
    }
    fn cache(&mut self, load: bool) {
        for (n, r) in self.locals.into_iter().enumerate() {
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
        self.locals
    }
    fn temps(&self) -> &'static [u8] {
        if self.locals[0].is_some() {
            &[2, 6]
        } else if self.epilogue.is_some() {
            &[10, 11]
        } else {
            &[8, 9, 10, 11]
        }
    }
    fn code(&mut self) -> &mut Vec<u8> {
        &mut self.code
    }
    fn frame(&mut self, size: usize, enter: bool) {
        self.assemble_frame(size, enter)
    }
    fn arm_next_lane(&mut self) {
        self.arm_flushed(Self::accumulate_status);
    }
    fn arm_environment(&mut self, enter: bool) {
        self.arm_flushed(|m| m.arm_control(enter));
    }
    fn compare_fast(&mut self, c: crate::simd::Comparison) -> Option<usize> {
        if self.epilogue.is_none() || c.guest != Arch::Arm {
            return None;
        }
        let slow = self.flush_enabled();
        self.compare_scalar(c);
        let done = self.jump(false);
        self.patch(slow, self.code.len());
        Some(done)
    }
    fn environment(&mut self, enter: bool) {
        if self.sse {
            self.sse_environment(enter);
        } else if self.arm {
            self.arm_gate(enter);
        }
    }
    fn link(&mut self) -> usize {
        // E9 has a one-byte opcode. Align its four-byte displacement so
        // the runtime can replace that field with a single aligned store.
        while !(self.code.len() + 1).is_multiple_of(4) {
            self.code.push(0x90);
        }
        self.jump(false)
    }
    fn countdown(&mut self, address: u64, pc: u64) {
        // Linked x86 hosts keep guest flags in their state slots.
        self.literal(0, address, crate::unit::Fixup::Counter);
        // Sample zero before decrementing. Use a register copy for the
        // update so two simultaneous visitors can lose a count but cannot
        // decrement zero, even if promotion has yet to redirect this entry.
        self.load_count();
        let hot = self.jump_equal(true);
        self.store_decremented_count();
        let cold = self.jump_equal(false);
        self.bind_short(hot);
        self.read(false, Place::Address(pc));
        self.write(Place::State(crate::PC));
        self.leave(0);
        self.bind_short(cold);
    }
    fn enter(&mut self) -> usize {
        self.environment(true);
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
        let leave = self.code.len();
        self.epilogue = Some(leave);
        self.mov(4, 15);
        self.pop(6);
        for &(slot, r) in registers(Arch::X86) {
            self.raw_memory(STORE, r, Place::State(slot))
        }
        for r in SAVED.into_iter().rev() {
            self.pop(r)
        }
        self.environment(false);
        self.return_pop(0);
        self.patch(start, self.code.len());
        leave
    }
    fn enter_target(&mut self) {
        self.jump_state(core::mem::offset_of!(crate::State, target));
    }
    fn share_gate(&mut self) {
        self.epilogue = Some(0);
        self.exits = Some(Vec::new());
    }
    fn exits(&mut self) -> Vec<usize> {
        self.exits.take().unwrap_or_default()
    }
    fn call(&mut self, next: u64) -> usize {
        self.predict_return(next);
        self.call_relative()
    }
    fn indirect_call(&mut self, next: u64) -> usize {
        self.cache(false);
        self.lookup(Some(next), None).unwrap()
    }
    fn jump_target(&mut self, from: Place) {
        self.materialize(0, from);
    }
    fn matched_return(&mut self) {
        self.compare_stack_base(); // CMP RSP,R15
        let empty = self.jump_equal(true);
        self.compare_return_address(); // CMP [RSP+8],RAX
        let miss = self.jump_equal(false);
        self.return_pop(8);
        self.bind_short(miss);
        self.mov(4, 15);
        self.bind_short(empty);
    }
    fn fused(&mut self, op: crate::Fma) -> Vec<usize> {
        self.scalar_fma(op)
    }
    fn divide(&mut self, div: crate::Division) -> Vec<usize> {
        self.integer_division(div)
    }
    fn poll(&mut self, offset: u16) -> usize {
        const CMP_DWORD_RDI_IMM8: [u8; 2] = [0x83, 0xbf];
        self.code.extend(CMP_DWORD_RDI_IMM8);
        self.code.extend(u32::from(offset).to_le_bytes());
        self.code.push(0);
        self.assemble_condition(Some(5)) // JNE
    }
    fn indirect(&mut self, signal: Option<u16>) {
        self.lookup(None, signal);
    }
    fn leave(&mut self, token: usize) {
        if let Some(epilogue) = self.epilogue {
            if let Some(base) = self.relocations.base.filter(|_| token != 0) {
                self.literal(0, token as u64, crate::unit::Fixup::Token(token - base));
            } else {
                self.read(false, Place::Immediate(token as u64));
            }
            let at = self.jump(false);
            match &mut self.exits {
                Some(exits) => exits.push(at),
                None => self.patch(at, epilogue),
            }
        } else {
            self.environment(false);
            self.return_pop(0)
        }
    }
    fn arithmetic(&mut self, op: Arithmetic, [a, b]: [Place; 2], _: crate::FlagSource) {
        let immediate = match (op.op, op.dst, a, b) {
            (Sub, None, _, Place::Immediate(k)) => self.immediate(7, a, k, op.bits),
            (Add | Sub, Some(d), Place::State(r), Place::Immediate(k))
                if d == r && op.carry == crate::ir::Carry::Output =>
            {
                self.immediate(if op.op == Add { 0 } else { 5 }, a, k, op.bits)
            }
            _ => false,
        };
        if !immediate {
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
    fn store_quad(&mut self, addr: Place, words: [Place; 2], _: crate::Features) {
        const MOVQ_XMM0_RAX: [u8; 5] = [0x66, 0x48, 0x0f, 0x6e, 0xc0];
        const MOVQ_XMM1_RAX: [u8; 5] = [0x66, 0x48, 0x0f, 0x6e, 0xc8];
        const PUNPCKLQDQ: [u8; 4] = [0x66, 0x0f, 0x6c, 0xc1];
        self.read(false, words[0]);
        self.code.extend(MOVQ_XMM0_RAX);
        self.read(false, words[1]);
        self.code.extend(MOVQ_XMM1_RAX);
        self.code.extend(PUNPCKLQDQ);
        self.read(false, addr);
        self.movdqu_indirect(false);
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
        if matches!(i.forms.arm, Some(crate::ir::ArmForm::Neon(_))) {
            return false;
        }
        matches!(i.forms.arm, Some(crate::ir::ArmForm::StorePair { .. }))
            || self.epilogue.is_some()
                && (i.forms.arm.is_some()
                    || i.forms.vector.is_some()
                    || (i.forms.shifted.is_some() && i.arithmetic.is_none_or(|a| a.live != 0)))
    }
    fn packed_number(&mut self, i: &Instruction) -> Option<usize> {
        if let Some(crate::ir::ArmForm::Neon(w)) = i.forms.arm {
            return self.neon_number(w);
        }
        None
    }
    fn instruction(&mut self, i: &Instruction, features: crate::Features) -> bool {
        if let Some(crate::ir::ArmForm::Neon(w)) = i.forms.arm {
            return self.neon(w, features.ssse3);
        }
        if self.specialized(i) {
            if let Some(form) = i.forms.arm {
                self.arm_form(form, i);
                return true;
            }
            if let Some(op) = i.forms.shifted {
                self.shifted(op, i);
                return true;
            }
            if !i.writes.is_empty() {
                self.sse2(i.forms.vector.unwrap())
            }
            return true;
        }
        let &[(dst, Value::Temp(t))] = i.writes.as_slice() else {
            return false;
        };
        if dst >= 32
            || self.epilogue.is_none()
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
            Op::Sse(op, bits) => self.sse_operation(op, bits),
            Op::ReadMxcsr => self.read_mxcsr(),
            Op::WriteMxcsr => self.write_mxcsr(),
            Op::StoreQuad(_) | Op::Commit(_) => unreachable!(),
            Op::MaskedLoad(bits) => {
                const TEST_ECX: [u8; 2] = [0x85, 0xc9];
                self.code.extend(TEST_ECX);
                let read = self.jump_equal(false);
                self.mov(0, 1);
                let skip = self.jump(false);
                self.bind_short(read);
                self.indirect_access(true, bits);
                let end = self.code.len();
                self.patch(skip, end);
            }
            Op::MaskedStore { .. } | Op::ProbeWrite => unreachable!(),
            Op::Population => self.population(features.popcnt),
            Op::Crc { bits, castagnoli } => self.crc(bits, castagnoli, features.crc32),
            Op::SignedFloat(bits) => self.signed_to_float(bits),
            Op::Float(op, bits) => self.float_binary(op, bits),
            Op::Transfer { load, slot } => self.transfer_vector(slot, load),
            Op::Fence { full: true } => self.mfence(),
            Op::Fence { full: false } => {}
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
