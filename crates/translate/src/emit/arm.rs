//! AAPCS64. X0 is the state pointer. X1 and X2 are the operands.
//! Keep X18 free on platforms where it belongs to the system.

mod address;
pub(crate) use address::addresses;
mod asm;
mod atomic;
mod division;
mod flags;
mod narrow;
mod pairs;
mod shifts;
mod stack;
mod strings;
mod upper;
mod vector;

use super::{Machine, Op, Place};
use crate::ir::{Alu::*, Atomic};
use crate::{registers, Arch, FlagSource, ARM_VECTOR_BASE, VECTOR};
use alloc::vec::Vec;
use asm::branch;

#[derive(Default)]
pub(super) struct Arm {
    code: Vec<u8>,
    epilogue: Option<usize>,
    ordered: Vec<Ordered>,
    nan_paths: Vec<NanPath>,
    float_branch: Option<crate::simd::Comparison>,
    stack: Option<stack::Prepared>,
    native_flags: bool,
    flagm: bool,
    sse: bool,
    #[cfg(feature = "profile")]
    iterations: super::profile::Iterations,
}

struct NanPath {
    branch: usize,
    resume: usize,
    code: Vec<u8>,
}

struct Ordered {
    offset: usize,
    plain: u32,
    load: bool,
}

impl Arm {
    pub(super) fn with_sse(mut self, enabled: bool) -> Self {
        self.sse = enabled;
        self
    }
    pub(super) fn new(native_flags: bool, flagm: bool) -> Self {
        Self {
            native_flags,
            flagm,
            ..Self::default()
        }
    }
    // Keep inverted carry at links. A subtraction already has the
    // required polarity, so unsigned comparisons map directly to B.cond.
    fn invert_carry(&mut self) {
        if self.flagm {
            self.cfinv(); // CFINV
            return;
        }
        self.read_nzcv(5); // MRS X5,NZCV
        self.flip_carry_bit(5, 5); // EOR X5,X5,#1<<29
        self.write_nzcv(5); // MSR NZCV,X5
    }

    fn restore_carry(&mut self) {
        if self.flagm {
            self.rotate_carry_in(5); // RMIF X5,#28,#2
        } else {
            self.extract(5, 5, 29, 1); // UBFX X5,X5,#29,#1
            self.read_nzcv(4); // MRS X4,NZCV
            self.insert_bits(4, 5, 29, 1); // BFI X4,X5,#29,#1
            self.write_nzcv(4); // MSR NZCV,X4
        }
    }

    fn get_flag(&mut self, slot: u8, d: u32) {
        match slot {
            crate::P => {
                self.mov(d, 27);
                for shift in [4, 2, 1] {
                    self.eor_lsr(d, d, d, shift);
                }
                self.invert_low_bit(d, d);
                self.and_low(d, d, 0);
            }
            crate::A => self.extract(d, 28, 4, 1), // UBFX Xd,X28,#4,#1
            _ => {
                let cc = match slot {
                    crate::C => 3,
                    crate::Z => 0,
                    crate::N => 4,
                    crate::V => 6,
                    _ => unreachable!(),
                };
                self.conditional_bit(d, cc);
            }
        }
    }

    fn set_flag(&mut self, slot: u8, r: u32) {
        match slot {
            crate::P => self.invert_low_bit(27, r), // Parity of !P as a single bit.
            crate::A => self.ubfm(28, r, 60, 59),   // LSL X28,Xr,#4
            _ => {
                let bit = match slot {
                    crate::C => 29,
                    crate::Z => 30,
                    crate::N => 31,
                    crate::V => 28,
                    _ => unreachable!(),
                };
                self.read_nzcv(5);
                let source = if slot == crate::C {
                    self.invert_low_bit(4, r);
                    4
                } else {
                    r
                };
                self.insert_bits(5, source, bit, 1); // BFI X5,Xs,#bit,#1
                self.write_nzcv(5);
            }
        }
    }

    fn transfer_flags(&mut self, load: bool) {
        if !self.native_flags {
            return;
        }
        for slot in crate::C..=crate::A {
            if load {
                self.raw_memory(true, 3, Place::State(slot));
                self.set_flag(slot, 3)
            } else {
                self.get_flag(slot, 3);
                self.raw_memory(false, 3, Place::State(slot))
            }
        }
    }

    fn memory(&mut self, load: bool, r: u32, place: Place) {
        if let (Some(_), Place::State(slot)) = (self.epilogue, place) {
            if self.native_flags && (crate::C..=crate::A).contains(&slot) {
                if load {
                    self.get_flag(slot, r)
                } else {
                    self.set_flag(slot, r)
                }
                return;
            }
            if let Some(&(_, host)) = registers(Arch::Arm).get(slot as usize) {
                let (dst, src) = if load {
                    (r, u32::from(host))
                } else {
                    (u32::from(host), r)
                };
                self.mov(dst, src);
                return;
            }
            if (VECTOR..VECTOR + 32).contains(&slot) {
                let lane = u32::from((slot - VECTOR) & 1);
                let v = u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
                self.vector_half(load, r, v, lane);
                return;
            }
        }
        self.raw_memory(load, r, place)
    }
    fn reg(&self, place: Place) -> Option<u32> {
        match place {
            Place::Register(r) => Some(r.into()),
            Place::State(slot) if self.epilogue.is_some() => registers(Arch::Arm)
                .get(slot as usize)
                .map(|&(_, r)| r.into()),
            _ => None,
        }
    }
    fn operand(&mut self, place: Place, second: bool) -> u32 {
        if let Some(r) = self.reg(place) {
            return r;
        }
        self.read(second, place);
        1 + u32::from(second)
    }

    fn homes(&mut self, load: bool) {
        for &(slot, r) in registers(Arch::Arm) {
            self.raw_memory(load, r.into(), Place::State(slot))
        }
        // X1 carries the exit token through the shared epilogue.
        self.add_immediate(2, 0, u32::from(VECTOR) * 8);
        for n in 0..16 {
            self.quad_offset(load, u32::from(ARM_VECTOR_BASE) + n, 2, n);
        }
    }
}

impl Machine for Arm {
    fn vector_run(
        &mut self,
        insns: &[crate::ir::Instruction],
        features: crate::Features,
        flags: FlagSource,
        sites: &mut Vec<crate::Site>,
    ) -> usize {
        if insns[0].wide.is_some() {
            self.upper_run(insns, flags, sites)
        } else {
            self.sha_run(insns, features, flags, sites)
        }
    }
    fn arithmetic_trace(
        &mut self,
        node: &crate::unit::Node,
        nodes: &[crate::unit::Node],
        features: crate::Features,
        sites: &mut Vec<crate::Site>,
        branches: &mut Vec<(usize, u64)>,
    ) {
        self.arithmetic_chain(node, nodes, features, sites, branches)
    }
    fn guarded_prefix(
        &mut self,
        insns: &[crate::ir::Instruction],
        features: crate::Features,
    ) -> Option<(usize, usize)> {
        self.bounded_arithmetic(insns).or_else(|| {
            (features.private_memory && self.native_flags).then(|| self.pair_guard(insns))?
        })
    }
    fn fast_prefix(&mut self, insns: &[crate::ir::Instruction], sites: &mut Vec<crate::Site>) {
        if insns[0].scalar.is_some() || insns[0].vector.is_some() {
            self.arithmetic_run(insns, sites, false)
        } else {
            self.paired(insns, sites)
        }
    }
    fn numeric(&mut self, scalar: crate::simd::Scalar) -> Option<usize> {
        self.scalar_number(scalar)
    }
    fn finish_numeric(&mut self, branch: usize, start: usize) {
        // Only register sources use this path. Its expression has no
        // guest memory accesses, external branches or PC-relative data.
        self.nan_paths.push(NanPath {
            branch,
            resume: start,
            code: self.code.split_off(start),
        });
    }
    fn specialized(&self, i: &crate::ir::Instruction) -> bool {
        matches!(i.arm, Some(crate::ir::ArmForm::StorePair { .. }))
            || self.native_flags
                && (i.sse.is_some()
                    || i.wide.is_some()
                    || i.stack.is_some()
                    || i.selection.is_some()
                    || i.comparison.is_some()
                    || i.vector.is_some()
                    || i.repeat.is_some()
                    || i.shift.is_some())
    }
    fn instruction(&mut self, i: &crate::ir::Instruction, features: crate::Features) -> bool {
        if self.specialized(i) {
            if let Some(crate::ir::ArmForm::StorePair {
                first,
                second,
                base,
                bits,
                offset,
                update,
            }) = i.arm
            {
                self.memory(true, 1, Place::State(base));
                if offset != 0 {
                    self.alu(Add, 1, 1, Place::Immediate(offset as u64));
                }
                for (r, slot) in [(2, first), (3, second)] {
                    if slot == 31 {
                        self.mov(r, 31);
                    } else {
                        self.memory(true, r, Place::State(slot));
                    }
                }
                if bits == 64 {
                    self.vector_half(false, 2, 0, 0);
                    self.vector_half(false, 3, 0, 1);
                    self.quad(false, 0, 1);
                } else {
                    self.insert_bits(2, 3, 32, 32);
                    self.store_double(2, 1);
                }
                if update != 0 {
                    if offset == 0 {
                        self.alu(Add, 1, 1, Place::Immediate(update as u64));
                    }
                    self.memory(false, 1, Place::State(base));
                }
                if i.writes.iter().any(|&(slot, _)| slot == crate::RESERVATION) {
                    self.memory(false, 31, Place::State(crate::RESERVATION));
                }
                return true;
            }
            if let Some(form) = i.sse {
                self.sse_form(form, features);
                return true;
            }
            if let Some(stack) = i.stack {
                self.stack_transfer(stack, features);
                return true;
            }
            if let Some(select) = i.selection {
                if !i.writes.is_empty() {
                    self.choose(select);
                }
                return true;
            }
            if let Some(c) = i.comparison {
                self.compare_scalar(c);
                return true;
            }
            if let Some(shift) = i.shift {
                self.shift_register(shift, i);
                return true;
            }
            if let Some(repeat) = i.repeat {
                self.repeat(repeat, features);
                return true;
            }
            if !i.writes.is_empty() {
                self.neon(i.vector.unwrap())
            }
            return true;
        }
        false
    }
    #[cfg(feature = "profile")]
    fn iterations(&self) -> super::profile::Iterations {
        self.iterations
    }

    fn address_temp(&self) -> Option<Place> {
        self.native_flags.then(|| Place::Register(self.temps()[0]))
    }
    fn temps(&self) -> &'static [u8] {
        if self.native_flags {
            &[23, 24, 25]
        } else if self.epilogue.is_some() {
            &[23, 24, 25, 27, 28]
        } else {
            &[6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]
        }
    }
    fn code(&mut self) -> &mut Vec<u8> {
        &mut self.code
    }
    fn frame(&mut self, size: usize, enter: bool) {
        self.assemble_frame(size, enter)
    }
    fn environment(&mut self, enter: bool) {
        if self.sse {
            self.sse_environment(enter);
            if enter {
                self.clear_round_key();
            }
        }
    }
    fn countdown(&mut self, address: u64, pc: u64) {
        // SUB and CBNZ preserve the guest flags inherited at a link.
        self.constant(1, address);
        self.load_double(2, 1);
        self.sub_immediate(2, 2, 1);
        self.store_double(2, 1);
        let cold = self.branch_zero(2, false);
        self.constant(1, pc);
        self.write(Place::State(crate::PC));
        self.leave(0);
        self.bind(cold);
    }
    fn enter(&mut self) {
        self.environment(true);
        for r in (19..=29).step_by(2) {
            self.push_pair(r, r + 1);
        }
        self.mov(29, 1);
        self.return_stack_limit();
        self.mov(30, 31);
        self.homes(true);
        self.transfer_flags(true);
        let start = self.jump(false);
        self.epilogue = Some(self.code.len());
        self.reset_returns();
        self.transfer_flags(false);
        self.homes(false);
        for r in (19u32..=29).rev().step_by(2) {
            self.pop_pair(r, r + 1);
        }
        self.environment(false);
        self.mov(0, 1);
        self.ret(30);
        self.patch(start, self.code.len());
    }
    fn fallbacks(&mut self, sites: &mut Vec<crate::Site>) -> Vec<(usize, [u8; 4])> {
        for path in core::mem::take(&mut self.nan_paths) {
            let site = sites[sites.partition_point(|s| s.offset <= path.branch) - 1];
            sites.push(crate::Site {
                offset: self.code.len(),
                ..site
            });
            self.append_nan_path(path);
        }
        let mut patches = Vec::new();
        for Ordered {
            offset,
            plain,
            load,
        } in core::mem::take(&mut self.ordered)
        {
            let site = sites[sites.partition_point(|s| s.offset <= offset) - 1];
            let target = self.code.len();
            sites.push(crate::Site {
                offset: target,
                ..site
            });
            if !load {
                self.barrier()
            }
            self.plain_access(plain);
            if load {
                self.barrier()
            }
            let back = self.jump(false);
            self.patch(back, offset + 4);
            patches.push((
                offset,
                branch(target as i64 - offset as i64).unwrap().to_le_bytes(),
            ));
        }
        patches
    }
    fn call(&mut self, next: u64) -> usize {
        self.record_call(next);
        self.branch_link()
    }
    fn indirect_call(&mut self, next: u64) -> usize {
        self.record_call(next);
        self.lookup(true).unwrap()
    }
    fn matched_return(&mut self) {
        if let Some(stack::Prepared::Jump(r)) = self.stack.take() {
            self.mov(1, r);
        }
        let empty = self.branch_zero(30, true);
        // A mismatch discards the entire prediction stack, so the
        // comparison and restoration can share the same pair load.
        self.mov(3, 30);
        self.pop_pair(2, 30);
        self.logical(Xor, 64, 2, 1, 2);
        let miss = self.branch_zero(2, false);
        self.ret(3);
        self.bind(miss);
        self.reset_returns();
        self.mov(30, 31);
        self.bind(empty);
        self.stack = Some(stack::Prepared::Return);
    }
    fn divide(&mut self, div: crate::Division) -> Vec<usize> {
        self.integer_division(div)
    }
    fn jump_target(&mut self, from: Place) {
        let target = self.operand(from, false);
        self.stack = Some(stack::Prepared::Jump(target));
    }
    fn indirect(&mut self) {
        self.lookup(false);
    }
    fn leave(&mut self, token: usize) {
        if let Some(epilogue) = self.epilogue {
            self.read(false, Place::Immediate(token as u64));
            let at = self.jump(false);
            self.patch(at, epilogue);
        } else {
            self.environment(false);
            self.ret(30)
        }
    }
    fn defer_shift(
        &mut self,
        i: &crate::ir::Instruction,
        rest: &[crate::ir::Instruction],
    ) -> Option<FlagSource> {
        self.lazy_shift(i, rest)
    }
    fn fault_flags(
        &self,
        op: crate::ir::Arithmetic,
        rest: &[crate::ir::Instruction],
    ) -> FlagSource {
        self.deferred_flags(op, rest)
    }
    fn arithmetic(&mut self, op: crate::ir::Arithmetic, args: [Place; 2], source: FlagSource) {
        self.integer_arithmetic(op, args, source);
    }
    fn finish_comparison(&mut self) {
        if let Some(c) = self.float_branch.take() {
            self.check_float_branch(c);
        }
    }
    fn condition(&mut self, code: Option<u8>) -> usize {
        self.finish_comparison();
        let Some(code) = code.filter(|_| self.native_flags) else {
            return self.jump(true);
        };
        let at = self.code.len();
        self.conditional_branch(flags::condition(code));
        at
    }
    fn jump(&mut self, conditional: bool) -> usize {
        self.assemble_jump(conditional)
    }
    fn patch(&mut self, at: usize, to: usize) {
        self.assemble_patch(at, to)
    }
    fn read(&mut self, second: bool, from: Place) {
        let reg = 1 + u32::from(second);
        match from {
            Place::Register(r) => self.mov(reg, r.into()),
            Place::Immediate(x) => {
                self.constant(reg, x);
            }
            _ => self.memory(true, reg, from),
        }
    }
    fn write(&mut self, to: Place) {
        match to {
            Place::Register(r) => self.mov(r.into(), 1),
            _ => self.memory(false, 1, to),
        }
    }
    fn copy(&mut self, from: Place, to: Place) {
        if from == to {
            return;
        }
        if let (Place::Immediate(value), Some(dst)) = (from, self.reg(to)) {
            self.constant(dst, value);
            return;
        }
        let r = self.operand(from, false);
        if let Some(dst) = self.reg(to) {
            self.mov(dst, r)
        } else {
            self.memory(false, r, to)
        }
    }
    fn select(&mut self, op: Op, args: [Place; 2], out: Place, features: crate::Features) -> bool {
        let dst = self.reg(out).unwrap_or(1);
        match op {
            Op::Transfer { load, slot } => {
                let addr = self.operand(args[0], false);
                self.transfer_vector(addr, slot, load, features.tso);
                return true;
            }
            Op::Compute(alu) => {
                let a = self.operand(args[0], false);
                self.alu(alu, dst, a, args[1]);
            }
            Op::IndexedLoad(bits, scaled) => {
                let base = self.operand(args[0], false);
                let index = self.operand(args[1], true);
                self.indexed_load(bits, scaled, dst, base, index);
            }
            Op::Load(bits, offset) | Op::Store(bits, offset) if self.epilogue.is_some() => {
                let a = self.operand(args[0], false);
                let load = matches!(op, Op::Load(..));
                let r = if load {
                    dst
                } else {
                    self.operand(args[1], true)
                };
                self.access(features, bits, load, a, r, offset);
                if !load {
                    return true;
                }
            }
            _ => return false,
        }
        if self.reg(out).is_none() {
            self.write(out)
        }
        true
    }
    fn apply(&mut self, op: Op, features: crate::Features) {
        match op {
            Op::Sse(op, bits) => self.sse_operation(op, bits),
            Op::ReadMxcsr => self.read_mxcsr(),
            Op::WriteMxcsr => self.write_mxcsr(),
            Op::MaskedByte => {
                self.extract(3, 2, 8, 1);
                let skip = self.branch_zero(3, true);
                self.access(features, 8, false, 1, 2, 0);
                self.bind(skip);
            }
            Op::Population => self.population(),
            Op::Crc { bits, castagnoli } => self.crc(bits, castagnoli, features.crc32),
            Op::SignedFloat(bits) => self.signed_float(bits),
            Op::Float(op, bits) => self.float_binary(op, bits),
            Op::Fence => self.barrier(),
            Op::ComparePair(bits) => self.compare_pair(bits),
            Op::StoreExclusivePair(first, second) => self.store_exclusive_pair(first, second),
            Op::Atomic(bits, kind) => self.atomic(kind, bits, features.lse),
            Op::SkipZero(_) | Op::Transfer { .. } | Op::IndexedLoad(..) => unreachable!(),
            Op::Compute(_) => unreachable!(),
            Op::Load(bits, offset) => self.access(features, bits, true, 1, 1, offset),
            Op::Store(bits, offset) => self.access(features, bits, false, 1, 2, offset),
        }
    }
}

pub(super) fn direct(from: usize, to: Option<usize>) -> Option<Vec<u8>> {
    let bytes = to.map_or(4, |addr| addr as i128 - from as i128);
    Some(branch(i64::try_from(bytes).ok()?)?.to_le_bytes().to_vec())
}

#[cfg(feature = "profile")]
pub(super) use asm::{defer_exclusive_probes, flow, probe, relocate};
