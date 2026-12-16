//! AAPCS64. X0 is the state pointer. X1 and X2 are the operands.
//! Keep X18 free on platforms where it belongs to the system.

mod asm;
mod atomic;
mod division;
mod narrow;
mod shifts;
mod strings;
mod vector;

use super::{Machine, Op, Place};
use crate::ir::{Alu::*, Atomic, Carry};
use crate::{registers, Arch, FlagSource, ARM_VECTOR_BASE, VECTOR};
use alloc::vec::Vec;
use asm::branch;

#[derive(Default)]
pub(super) struct Arm {
    code: Vec<u8>,
    epilogue: Option<usize>,
    ordered: Vec<Ordered>,
    nan_paths: Vec<NanPath>,
    stack: Option<crate::ir::Stack>,
    native_flags: bool,
    flagm: bool,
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
                && (i.stack.is_some()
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
            if let Some(stack) = i.stack {
                const SP: u32 = 10;
                match stack {
                    crate::ir::Stack::Call(pc) => {
                        // X2 supplies both the architectural stack store
                        // and the host prediction record. Commit RSP last.
                        self.constant(2, pc);
                        if features.tso || features.rcpc2 {
                            self.access(features, 64, false, SP, 2, -8);
                            self.sub_immediate(SP, SP, 8);
                        } else {
                            self.sub_immediate(3, SP, 8);
                            self.access(features, 64, false, 3, 2, 0);
                            self.mov(SP, 3);
                        }
                    }
                    crate::ir::Stack::Return(delta) => {
                        self.access(features, 64, true, SP, 1, 0);
                        self.add_immediate(SP, SP, delta);
                    }
                }
                self.stack = Some(stack);
                return true;
            }
            if let Some(c) = i.comparison {
                if !i.writes.is_empty() {
                    self.compare_scalar(c)
                }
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
    fn enter(&mut self) {
        for r in (19..=29).step_by(2) {
            self.push_pair(r, r + 1);
        }
        self.mov(29, 1);
        self.mov_sp(26, 31);
        self.mov(30, 31);
        self.homes(true);
        self.transfer_flags(true);
        let start = self.jump(false);
        self.epilogue = Some(self.code.len());
        self.mov_sp(31, 26);
        self.transfer_flags(false);
        self.homes(false);
        for r in (19u32..=29).rev().step_by(2) {
            self.pop_pair(r, r + 1);
        }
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
        // At 256 outstanding calls forget predictions. The architectural
        // return addresses are independent of these host records.
        self.mov_sp(3, 31);
        self.sub_shifted(3, 26, 3, 0); // SUB X3,X26,X3
        self.branch_bit_clear(3, 12, 3); // TBZ X3,#12,room
        self.mov_sp(31, 26);
        self.mov(30, 31);
        if !matches!(self.stack.take(), Some(crate::ir::Stack::Call(_))) {
            self.read(true, Place::Immediate(next));
        }
        self.push_pair(2, 30);
        self.branch_link()
    }
    fn matched_return(&mut self) {
        let ready = matches!(self.stack.take(), Some(crate::ir::Stack::Return(_)));
        let empty = self.branch_zero(30, true);
        if !ready {
            self.memory(true, 1, Place::State(crate::PC));
        }
        self.load_double(2, 31); // LDR X2,[SP]
        self.logical(Xor, 64, 3, 1, 2); // EOR X3,X1,X2
        let miss = self.branch_zero(3, false);
        self.mov(3, 30);
        self.pop_pair(2, 30);
        self.ret(3);
        self.bind(miss);
        self.mov_sp(31, 26);
        self.mov(30, 31);
        self.bind(empty);
        if ready {
            self.memory(false, 1, Place::State(crate::PC));
        }
    }
    fn divide(&mut self, div: crate::Division) -> Vec<usize> {
        self.integer_division(div)
    }
    fn indirect(&mut self) {
        self.memory(true, 1, Place::State(crate::PC));
        self.extract(2, 1, 2, 12); // UBFX X2,X1,#2,#12
        self.add_shifted(2, 29, 2, 4); // ADD X2,X29,X2,LSL #4
        self.load_pair(3, 4, 2); // LDP X3,X4,[X2]
        self.logical(Xor, 64, 3, 1, 3); // EOR X3,X1,X3
        let miss = self.branch_zero(3, false);
        let empty = self.branch_zero(4, true);
        self.branch_register(4); // BR X4
        self.bind(empty);
        self.bind(miss);
    }
    fn leave(&mut self, token: usize) {
        if let Some(epilogue) = self.epilogue {
            self.read(false, Place::Immediate(token as u64));
            let at = self.jump(false);
            self.patch(at, epilogue);
        } else {
            self.ret(30)
        }
    }
    fn fault_flags(
        &self,
        op: crate::ir::Arithmetic,
        rest: &[crate::ir::Instruction],
    ) -> FlagSource {
        use crate::ir::Value::Reg;
        let source = match op.op {
            Add if op.bits >= 32
                && op.carry != Carry::Preserve
                && op.live & (1 << crate::C) != 0 =>
            {
                FlagSource::Direct
            }
            Mul if op.bits == 32 && op.live & ((1 << crate::C) | (1 << crate::V)) != 0 => {
                FlagSource::Product
            }
            _ => return FlagSource::Inverted,
        };
        // The next full flag writer must be reachable without observing
        // flags, using X4 as scratch, or taking an early exit. Loads and
        // stores are safe because their signal sites retain this recipe.
        for i in rest {
            if i.condition.is_some()
                || i.steps.iter().filter(|s| s.live).any(|s| {
                    !matches!(s.op, Op::Compute(_) | Op::Load(..) | Op::Store(..))
                        || s.args.iter().any(|v| matches!(v, Reg(crate::C..=crate::A)))
                })
                || i.writes.iter().any(|(r, v)| {
                    (crate::C..=crate::A).contains(r) || matches!(v, Reg(crate::C..=crate::A))
                })
            {
                break;
            }
            if let Some(next) = i.arithmetic.filter(|a| a.live != 0) {
                if next.carry == Carry::Output
                    && !next
                        .args
                        .iter()
                        .any(|v| matches!(v, Reg(crate::C..=crate::A)))
                {
                    return source;
                }
                break;
            }
        }
        FlagSource::Inverted
    }
    fn arithmetic(&mut self, op: crate::ir::Arithmetic, args: [Place; 2], source: FlagSource) {
        if op.bits < 32 {
            return self.narrow_arithmetic(op, args);
        }
        let [lhs, rhs] = args;
        let a = self.operand(lhs, false);

        let aux = op.live & (1 << crate::A) != 0;
        let parity = op.live & (1 << crate::P) != 0;
        let preserve = op.carry == Carry::Preserve && op.live & (1 << crate::C) != 0;
        let flags = op.live & ((if preserve { 14 } else { 15 }) << crate::C) != 0;
        if preserve && !flags && !aux && !parity && op.dst.is_none() {
            return;
        }
        // TEST r,r has no destination. The input itself is both
        // deferred flag operands, including for a 32-bit test.
        if lhs == rhs && op.op == And && op.dst.is_none() {
            if flags {
                self.compare_zero(op.bits, a)
            } // CMP r,#0
            if parity {
                self.mov(27, a)
            }
            if aux {
                self.mov(28, a)
            }
            return;
        }
        if lhs == rhs && matches!(op.op, Xor | Sub) && op.carry == Carry::Output {
            if flags {
                self.compare_zeros()
            } // CMP XZR,XZR
            if let Some(r) = op.dst {
                self.mov(self.reg(Place::State(r)).unwrap(), 31)
            }
            if parity {
                self.mov(27, 31)
            }
            if aux {
                self.mov(28, 31)
            }
            return;
        }
        let dst = op
            .dst
            .map(|r| self.reg(Place::State(r)).unwrap())
            .unwrap_or(if parity {
                27
            } else if aux || !matches!(op.op, Add | Sub) {
                3
            } else {
                31
            });
        let imm = match rhs {
            Place::Immediate(k @ 0..=4095)
                if matches!(op.op, Add | Sub) && op.carry != Carry::InputOutput =>
            {
                Some(k as u32)
            }
            _ => None,
        };
        let mask = match rhs {
            Place::Immediate(k) if matches!(op.op, And | Or | Xor) => Self::mask_field(k, op.bits),
            _ => None,
        };
        let b = if imm.is_some() || mask.is_some() {
            0
        } else {
            self.operand(rhs, true)
        };
        if aux {
            if let Place::Immediate(k) = rhs {
                // Only bit four of the deferred auxiliary carry matters.
                if k & 16 == 0 {
                    self.mov(28, a)
                } else {
                    self.alu(Xor, 28, a, Place::Immediate(16))
                }
            } else {
                self.logical(Xor, 64, 28, a, b)
            }
        }
        match op.op {
            Add | Sub => {
                if op.carry == Carry::InputOutput && op.op == Add {
                    self.invert_carry()
                }
                if preserve && flags {
                    self.read_nzcv(5)
                }
                self.sum(op, dst, a, b, imm, flags);
                if preserve {
                    if flags {
                        self.restore_carry()
                    }
                } else if op.op == Add
                    && op.live & (1 << crate::C) != 0
                    && source != FlagSource::Direct
                {
                    self.invert_carry()
                }
            }
            Mul => {
                // A signed multiply overflows when the discarded half
                // differs from the sign extension of the retained half.
                if !flags {
                    self.multiply(op.bits, dst, a, b);
                    return;
                }
                if source == FlagSource::Product {
                    self.signed_long_product(4, a, b); // SMULL X4,Wa,Wb
                    if op.dst.is_some() {
                        self.mov_word(dst, 4)
                    }
                    return;
                }
                self.read_nzcv(5); // MRS X5,NZCV
                if op.bits == 32 {
                    self.signed_long_product(3, a, b); // SMULL X3,Wa,Wb
                    self.compare_sign_extended_word(3, 3); // CMP X3,W3,SXTW
                    self.mov_word(dst, 3);
                } else {
                    self.signed_high_product(4, a, b); // SMULH X4,Xa,Xb
                    self.multiply(64, 3, a, b);
                    self.compare_sign(4, 3); // CMP X4,X3,ASR #63
                    self.mov(dst, 3)
                }
                // C:V is 10 when the product fits and 01 otherwise.
                self.conditional_bit(4, 0); // CSET W4,EQ
                self.add_immediate(4, 4, 1); // ADD W4,W4,#1
                self.insert_bits(5, 4, 28, 2); // BFI X5,X4,#28,#2
                self.write_nzcv(5);
            }
            And | Or | Xor => {
                if let Some(field) = mask {
                    self.logical_mask(op.op, op.bits, dst, a, field);
                } else {
                    self.logical(op.op, op.bits, dst, a, b);
                }
                if flags {
                    self.compare_zero(op.bits, dst)
                } // CMP result,#0
            }
            _ => unreachable!(),
        }
        if parity {
            self.mov(27, dst)
        }
        if aux {
            self.logical(Xor, 64, 28, 28, dst)
        }
    }
    fn condition(&mut self, code: Option<u8>) -> usize {
        let Some(code) = code.filter(|_| self.native_flags) else {
            return self.jump(true);
        };
        let cc = match code >> 1 {
            0 => 6,
            1 => 3,
            2 => 0,
            3 => 9,
            4 => 4,
            6 => 11,
            7 => 13,
            _ => unreachable!(),
        } ^ (code & 1);
        let at = self.code.len();
        self.conditional_branch(cc);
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
            Op::Population => self.population(),
            Op::Crc { bits, castagnoli } => self.crc(bits, castagnoli, features.crc32),
            Op::SignedFloat(bits) => self.signed_float(bits),
            Op::Float(op, bits) => self.float_binary(op, bits),
            Op::Fence => self.barrier(),
            Op::ComparePair(bits) => self.compare_pair(bits),
            Op::StoreExclusivePair(first, second) => self.store_exclusive_pair(first, second),
            Op::Atomic(bits, kind) => self.atomic(kind, bits, features.lse),
            Op::SkipZero(_) | Op::Transfer { .. } => unreachable!(),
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

/// Fold displacements only after liveness has fixed the fault boundaries.
/// The incoming base remains live until the transfer itself.
pub(crate) fn addresses(i: &mut crate::ir::Instruction, features: crate::Features) {
    use crate::ir::{self, Value::*};
    let mut changed = false;
    for index in (0..i.steps.len()).rev() {
        let (before, rest) = i.steps.split_at_mut(index);
        let s = &mut rest[0];
        if !s.live {
            continue;
        }
        match (s.op, s.args) {
            (Op::Compute(Add), [_, Temp(t)]) => {
                if let (Op::Compute(Shl), [r, Imm(shift @ 1..=63)]) = (before[t].op, before[t].args)
                {
                    s.op = Op::Compute(AddShift(shift as u8));
                    s.args[1] = r;
                    changed = true;
                }
            }
            (Op::Load(bits, 0) | Op::Store(bits, 0), [Temp(t), _])
                if features.tso || features.rcpc2 || !features.rcpc =>
            {
                let (Op::Compute(Add), [base, Imm(d)]) = (before[t].op, before[t].args) else {
                    continue;
                };
                if (-256..=255).contains(&(d as i64)) {
                    s.op = if matches!(s.op, Op::Load(..)) {
                        Op::Load(bits, d as i16)
                    } else {
                        Op::Store(bits, d as i16)
                    };
                    s.args[0] = base;
                    changed = true;
                }
            }
            _ => {}
        }
    }
    if changed {
        ir::liveness(core::slice::from_mut(i), ir::ALL, true);
    }
}

#[cfg(feature = "profile")]
pub(super) use asm::{defer_exclusive_probes, flow, probe, relocate};
