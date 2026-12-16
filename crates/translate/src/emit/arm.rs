//! AAPCS64. X0 is the state pointer. X1 and X2 are the operands.
//! Keep X18 free on platforms where it belongs to the system.

mod division;
mod narrow;
mod shifts;
mod strings;
mod vector;

use super::{Machine, Op, Place};
use crate::ir::{Alu::*, Atomic, Carry};
use crate::{registers, Arch, FlagSource, ARM_VECTOR_BASE, VECTOR};
use alloc::vec::Vec;

#[derive(Default)]
pub(super) struct Arm {
    code: Vec<u8>,
    epilogue: Option<usize>,
    ordered: Vec<Ordered>,
    native_flags: bool,
    flagm: bool,
}

struct Ordered {
    offset: usize,
    plain: u32,
    load: bool,
}

const DMB_ISH: u32 = 0xd5033bbf;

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
            self.word(0xd500401f); // CFINV
            return;
        }
        self.word(0xd53b4205); // MRS X5,NZCV
        self.word(0xd26300a5); // EOR X5,X5,#1<<29
        self.word(0xd51b4205); // MSR NZCV,X5
    }

    fn restore_carry(&mut self) {
        if self.flagm {
            self.word(0xba0e04a2); // RMIF X5,#28,#2
        } else {
            self.word(0xd35d74a5); // UBFX X5,X5,#29,#1
            self.word(0xd53b4204); // MRS X4,NZCV
            self.word(0xb36300a4); // BFI X4,X5,#29,#1
            self.word(0xd51b4204); // MSR NZCV,X4
        }
    }

    fn get_flag(&mut self, slot: u8, d: u32) {
        match slot {
            crate::P => {
                self.mov(d, 27);
                for shift in [4, 2, 1] {
                    self.word(0xca400000 | d << 16 | shift << 10 | d << 5 | d);
                }
                self.word(0xd2400000 | d << 5 | d);
                self.word(0x92400000 | d << 5 | d);
            }
            crate::A => self.word(0xd3441380 | d), // UBFX Xd,X28,#4,#1
            _ => {
                let cc = match slot {
                    crate::C => 3,
                    crate::Z => 0,
                    crate::N => 4,
                    crate::V => 6,
                    _ => unreachable!(),
                };
                self.word(0x9a9f07e0 | (cc ^ 1) << 12 | d);
            }
        }
    }

    fn set_flag(&mut self, slot: u8, r: u32) {
        match slot {
            crate::P => self.word(0xd240001b | r << 5), // Parity of !P as a single bit.
            crate::A => self.word(0xd37cec1c | r << 5), // LSL X28,Xr,#4
            _ => {
                let bit = match slot {
                    crate::C => 29,
                    crate::Z => 30,
                    crate::N => 31,
                    crate::V => 28,
                    _ => unreachable!(),
                };
                self.word(0xd53b4205);
                let source = if slot == crate::C {
                    self.word(0xd2400004 | r << 5);
                    4
                } else {
                    r
                };
                self.word(0xb3400005 | (64 - bit) << 16 | source << 5); // BFI X5,Xs,#bit,#1
                self.word(0xd51b4205);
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
    fn neon(&mut self, v: crate::simd::Vector) {
        use crate::simd::Packed::*;
        let reg = |slot: u8| u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
        let size = (v.bits.ilog2() - 3) << 22;
        let unsigned = |signed: bool| u32::from(!signed) << 29;
        let opcode = match v.op {
            Copy | Or => 0x4ea01c00,
            And => 0x4e201c00,
            Xor => 0x6e201c00,
            Bic => 0x4e601c00,
            Add => 0x4e208400 | size,
            Sub => 0x6e208400 | size,
            Mul => 0x4e209c00 | size,
            Equal => 0x6e208c00 | size,
            Greater => 0x4e203400 | size,
            Min => 0x4e206c00 | size | unsigned(v.bits == 16),
            Max => 0x4e206400 | size | unsigned(v.bits == 16),
            SaturatingAdd(signed) => 0x4e200c00 | size | unsigned(signed),
            SaturatingSub(signed) => 0x4e202c00 | size | unsigned(signed),
            Average => 0x6e201400 | size,
            Zip(high) => 0x4e003800 | size | (u32::from(high) << 14),
        };
        self.word(opcode | reg(v.y) << 16 | reg(v.x) << 5 | reg(v.dst));
    }
    fn word(&mut self, w: u32) {
        self.code.extend_from_slice(&w.to_le_bytes())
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
                let lane = u32::from((slot - VECTOR) & 1) << 20;
                let v = u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
                self.word(
                    lane | if load {
                        0x4e083c00 | v << 5 | r
                    } else {
                        0x4e081c00 | r << 5 | v
                    },
                );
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
    fn alu(&mut self, alu: crate::ir::Alu, d: u32, a: u32, rhs: Place) {
        if let Place::Immediate(k) = rhs {
            let shift = k as u32 & 63;
            let immediate = match alu {
                Add | Sub if k == 0 => {
                    self.mov(d, a);
                    return;
                }
                Add | Sub if k < 4096 || k.wrapping_neg() < 4096 => {
                    let neg = k >= 4096;
                    let sub = (alu == Sub) ^ neg;
                    let imm = if neg { k.wrapping_neg() } else { k };
                    Some(0x91000000 | (u32::from(sub) << 30) | (imm as u32) << 10)
                }
                And if k == u32::MAX as u64 => {
                    self.word(0x2a0003e0 | a << 16 | d); // MOV Wd,Wa
                    return;
                }
                And if k != 0 && k.wrapping_add(1).is_power_of_two() => {
                    Some(0xd3400000 | ((k.trailing_ones() - 1) << 10))
                }
                Xor if k == u64::MAX => {
                    self.word(0xaa2003e0 | a << 16 | d); // MVN
                    return;
                }
                Xor if k == 1 => Some(0xd2400000),
                Shl => Some(0xd3400000 | ((64 - shift) & 63) << 16 | (63 - shift) << 10),
                Shr => Some(0xd340fc00 | shift << 16),
                Sar => Some(0x9340fc00 | shift << 16),
                _ => None,
            };
            if let Some(base) = immediate {
                self.word(base | a << 5 | d);
                return;
            }
        }
        let base = match alu {
            Clz => 0xdac01000,
            ReverseBytes => 0xdac00c00,
            Eq | Less => {
                if self.native_flags {
                    self.word(0xd53b4205)
                }
                if let Place::Immediate(k @ 0..=4095) = rhs {
                    self.word(0xf100001f | ((k as u32) << 10) | a << 5)
                } else {
                    let b = self.operand(rhs, true);
                    self.word(0xeb00001f | b << 16 | a << 5)
                }
                self.word((if alu == Eq { 0x9a9f17e0 } else { 0x9a9f27e0 }) | d);
                if self.native_flags {
                    self.word(0xd51b4205)
                }
                return;
            }
            _ => {
                let b = self.operand(rhs, true);
                let op = match alu {
                    AddShift(shift) => 0x8b000000 | u32::from(shift) << 10,
                    Add => 0x8b000000,
                    Sub => 0xcb000000,
                    And => 0x8a000000,
                    Or => 0xaa000000,
                    Xor => 0xca000000,
                    Mul => 0x9b007c00,
                    High => 0x9bc07c00,
                    SignedHigh => 0x9b407c00,
                    Div => 0x9ac00800,
                    Shl => 0x9ac02000,
                    Shr => 0x9ac02400,
                    Sar => 0x9ac02800,
                    _ => unreachable!(),
                };
                op | b << 16
            }
        };
        self.word(base | a << 5 | d);
    }

    fn access(
        &mut self,
        features: crate::Features,
        bits: u8,
        load: bool,
        addr: u32,
        data: u32,
        offset: i16,
    ) {
        let size = bits.trailing_zeros() - 3;
        let operands = size << 30 | addr << 5 | data;
        let unscaled = operands | (u32::from(load) << 22) | ((offset as u32 & 511) << 12);
        let plain = if offset == 0 {
            operands | if load { 0x39400000 } else { 0x39000000 }
        } else {
            unscaled | 0x38000000
        };
        if (features.rcpc || features.rcpc2) && !features.tso {
            let ordered = if offset != 0 {
                debug_assert!(features.rcpc2);
                unscaled | 0x19000000
            } else {
                operands | if load { 0x38bfc000 } else { 0x089ffc00 }
            };
            if self.epilogue.is_some() && size != 0 {
                self.ordered.push(Ordered {
                    offset: self.code.len(),
                    load,
                    plain,
                });
                self.word(ordered);
                return;
            }
            // A standalone C function has no signal handler.
            if size != 0 {
                self.word(0xf240001f | (size - 1) << 10 | addr << 5);
                self.word(0x54000061);
            }
            self.word(ordered);
            if size == 0 {
                return;
            }
            self.word(0x14000003);
        }
        if !features.tso && !load {
            self.word(DMB_ISH)
        }
        self.word(plain);
        if !features.tso && load {
            self.word(DMB_ISH)
        }
    }
    fn push_pair(&mut self, a: u32, b: u32) {
        self.word(0xa9bf03e0 | b << 10 | a)
    }
    fn pop_pair(&mut self, a: u32, b: u32) {
        self.word(0xa8c103e0 | b << 10 | a)
    }
    fn mov_sp(&mut self, dst: u32, src: u32) {
        self.word(0x91000000 | src << 5 | dst)
    }
    fn branch_zero(&mut self, r: u32, zero: bool) -> usize {
        let at = self.code.len();
        self.word((if zero { 0xb4000000 } else { 0xb5000000 }) | r);
        at
    }
    fn bind(&mut self, at: usize) {
        self.patch(at, self.code.len())
    }
    fn ret(&mut self, r: u32) {
        self.word(0xd65f0000 | r << 5)
    }
    fn branch_link(&mut self) -> usize {
        let at = self.code.len();
        self.word(0x94000000);
        at
    }
    fn mov(&mut self, dst: u32, src: u32) {
        if dst != src {
            self.word(0xaa0003e0 | (src << 16) | dst)
        }
    }
    fn homes(&mut self, load: bool) {
        for &(slot, r) in registers(Arch::Arm) {
            self.raw_memory(load, r.into(), Place::State(slot))
        }
        // X1 carries the exit token through the shared epilogue.
        self.word(0x91000002 | ((u32::from(VECTOR) * 8) << 10)); // ADD X2,X0,#v
        for n in 0..16 {
            self.word(
                0x3d800040 | (u32::from(load) << 22) | (n << 10) | (u32::from(ARM_VECTOR_BASE) + n),
            );
        }
    }
    fn raw_memory(&mut self, load: bool, r: u32, place: Place) {
        let (base, index) = match place {
            Place::State(slot) => (0, u32::from(slot)),
            Place::Stack(n) => (31, (n / 8) as u32),
            _ => unreachable!(),
        };
        self.word(0xf9000000 | (u32::from(load) << 22) | (index << 10) | (base << 5) | r)
    }
}

impl Machine for Arm {
    fn numeric(&mut self, scalar: crate::simd::Scalar) -> Option<usize> {
        self.scalar_number(scalar)
    }
    fn specialized(&self, i: &crate::ir::Instruction) -> bool {
        self.native_flags && (i.vector.is_some() || i.repeat.is_some() || i.shift.is_some())
    }
    fn instruction(&mut self, i: &crate::ir::Instruction, features: crate::Features) -> bool {
        if self.specialized(i) {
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
        if size != 0 {
            assert!(size < 4096);
            let base = if enter { 0xd10003ff } else { 0x910003ff };
            self.word(base | ((size as u32) << 10));
        }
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
                self.word(DMB_ISH)
            }
            self.word(plain);
            if load {
                self.word(DMB_ISH)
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
        self.word(0xcb030343); // SUB X3,X26,X3
        self.word(0x36600063); // TBZ X3,#12,room
        self.mov_sp(31, 26);
        self.mov(30, 31);
        self.read(true, Place::Immediate(next));
        self.push_pair(2, 30);
        self.branch_link()
    }
    fn matched_return(&mut self) {
        let empty = self.branch_zero(30, true);
        self.memory(true, 1, Place::State(crate::PC));
        self.word(0xf94003e2); // LDR X2,[SP]
        self.word(0xca020023); // EOR X3,X1,X2
        let miss = self.branch_zero(3, false);
        self.mov(3, 30);
        self.pop_pair(2, 30);
        self.ret(3);
        self.bind(miss);
        self.mov_sp(31, 26);
        self.mov(30, 31);
        self.bind(empty);
    }
    fn divide(&mut self, div: crate::Division) -> Vec<usize> {
        self.integer_division(div)
    }
    fn indirect(&mut self) {
        self.memory(true, 1, Place::State(crate::PC));
        self.word(0xd3423422); // UBFX X2,X1,#2,#12
        self.word(0x8b0213a2); // ADD X2,X29,X2,LSL #4
        self.word(0xa9401043); // LDP X3,X4,[X2]
        self.word(0xca030023); // EOR X3,X1,X3
        let miss = self.branch_zero(3, false);
        let empty = self.branch_zero(4, true);
        self.word(0xd61f0080); // BR X4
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
            Add if op.carry != Carry::Preserve && op.live & (1 << crate::C) != 0 => {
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
            return self.narrow_compare(op, args);
        }
        let [lhs, rhs] = args;
        let a = self.operand(lhs, false);
        let wide = if op.bits == 64 { 1 << 31 } else { 0 };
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
                self.word(wide | 0x7100001f | a << 5)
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
                self.word(0xeb1f03ff)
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
                if matches!(op.op, Add | Sub) && !aux && op.carry != Carry::InputOutput =>
            {
                Some(k as u32)
            }
            _ => None,
        };
        let b = if imm.is_some() {
            0
        } else {
            self.operand(rhs, true)
        };
        if aux {
            self.word(0xca00001c | b << 16 | a << 5)
        }
        match op.op {
            Add | Sub => {
                let form = if op.carry == Carry::InputOutput {
                    // SBC subtracts the complement of C. ADC needs the
                    // positive polarity of the x86 carry on entry.
                    if op.op == Add {
                        self.invert_carry()
                    }
                    0x1a000000 | b << 16
                } else {
                    match imm {
                        Some(k) => 0x11000000 | k << 10,
                        None => 0x0b000000 | b << 16,
                    }
                };
                if preserve && flags {
                    self.word(0xd53b4205)
                } // MRS X5,NZCV
                let status = u32::from(flags || dst == 31) << 29;
                self.word(wide | form | status | u32::from(op.op == Sub) << 30 | a << 5 | dst);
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
                    self.word(wide | 0x1b007c00 | b << 16 | a << 5 | dst);
                    return;
                }
                if source == FlagSource::Product {
                    self.word(0x9b207c04 | b << 16 | a << 5); // SMULL X4,Wa,Wb
                    if op.dst.is_some() {
                        self.word(0x2a0403e0 | dst)
                    }
                    return;
                }
                self.word(0xd53b4205); // MRS X5,NZCV
                if op.bits == 32 {
                    self.word(0x9b207c03 | b << 16 | a << 5); // SMULL X3,Wa,Wb
                    self.word(0xeb23c07f); // CMP X3,W3,SXTW
                    self.word(0x2a0303e0 | dst);
                } else {
                    self.word(0x9b407c04 | b << 16 | a << 5); // SMULH X4,Xa,Xb
                    self.word(0x9b007c03 | b << 16 | a << 5);
                    self.word(0xeb83fc9f); // CMP X4,X3,ASR #63
                    self.mov(dst, 3)
                }
                // C:V is 10 when the product fits and 01 otherwise.
                self.word(0x1a9f17e4); // CSET W4,EQ
                self.word(0x11000484); // ADD W4,W4,#1
                self.word(0xb3640485); // BFI X5,X4,#28,#2
                self.word(0xd51b4205);
            }
            And | Or | Xor => {
                let base = match op.op {
                    And => 0x0a000000,
                    Or => 0x2a000000,
                    _ => 0x4a000000,
                };
                self.word(wide | base | b << 16 | a << 5 | dst);
                if flags {
                    self.word(wide | 0x7100001f | dst << 5)
                } // CMP result,#0
            }
            _ => unreachable!(),
        }
        if parity {
            self.mov(27, dst)
        }
        if aux {
            self.word(0xca00039c | dst << 16)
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
        self.word(0x54000000 | u32::from(cc));
        at
    }
    fn jump(&mut self, conditional: bool) -> usize {
        let at = self.code.len();
        self.word(if conditional { 0xb5000021 } else { 0x14000001 });
        at
    }
    fn patch(&mut self, at: usize, to: usize) {
        let offset = (to as i64 - at as i64) / 4;
        let insn = if matches!(self.code[at + 3], 0xb4 | 0xb5 | 0x54) {
            assert!((-262144..262144).contains(&offset));
            (u32::from(self.code[at + 3]) << 24)
                | u32::from(self.code[at] & 31)
                | ((offset as u32 & 0x7ffff) << 5)
        } else {
            assert!((-33554432..33554432).contains(&offset));
            (u32::from(self.code[at + 3] & 0xfc) << 24) | (offset as u32 & 0x3ffffff)
        };
        self.code[at..at + 4].copy_from_slice(&insn.to_le_bytes())
    }
    fn read(&mut self, second: bool, from: Place) {
        let reg = 1 + u32::from(second);
        match from {
            Place::Register(r) => self.word(0xaa0003e0 | (u32::from(r) << 16) | reg),
            Place::Immediate(x) => {
                for half in 0..4 {
                    let val = ((x >> (16 * half)) & 0xffff) as u32;
                    if half == 0 || val != 0 {
                        let base = if half == 0 { 0xd2800000 } else { 0xf2800000 };
                        self.word(base | (half << 21) | (val << 5) | reg);
                    }
                }
            }
            _ => self.memory(true, reg, from),
        }
    }
    fn write(&mut self, to: Place) {
        match to {
            Place::Register(r) => self.word(0xaa0103e0 | u32::from(r)),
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
            Op::SignedFloat(bits) => {
                self.word(0x9e220020 | (u32::from(bits == 64) << 22)); // SCVTF from X1
                self.word(if bits == 64 { 0x9e660001 } else { 0x1e260001 });
            }
            Op::Float(op, bits) => {
                use crate::simd::Float::*;
                let (to, from, precision) = if bits == 64 {
                    (0x9e670000, 0x9e660001, 1 << 22)
                } else {
                    (0x1e270000, 0x1e260001, 0)
                };
                self.word(to | 0x20);
                self.word(to | 0x41);
                let kind = match op {
                    Mul => 0,
                    Div => 1,
                    Add => 2,
                    Sub => 3,
                };
                self.word(0x1e210800 | precision | (kind << 12));
                self.word(from)
            }
            Op::Fence => self.word(DMB_ISH),
            Op::ComparePair(bits) => self.compare_pair(bits),
            Op::Atomic(bits, kind) => self.atomic(kind, bits, features.lse),
            Op::SkipZero(_) | Op::Transfer { .. } => unreachable!(),
            Op::Compute(_) => unreachable!(),
            Op::Load(bits, offset) => self.access(features, bits, true, 1, 1, offset),
            Op::Store(bits, offset) => self.access(features, bits, false, 1, 2, offset),
        }
    }
}

impl Arm {
    fn compare_pair(&mut self, bits: u8) {
        self.mov(3, 1);
        for r in 0..4 {
            self.memory(true, 6 + r, Place::State(r as u8));
        }
        self.word(DMB_ISH);
        let retry = self.code.len();
        let wide = u32::from(bits == 64);
        let pair = wide << 30;
        let word = wide << 31;
        self.word(pair | 0x887f8861); // LDAXP
        self.word(word | 0x4a060024); // EOR R4,R1,R6
        self.word(word | 0x4a080045); // EOR R5,R2,R8
        self.word(0xaa050084); // ORR X4,X4,X5
        let mismatch = self.branch_zero(4, false);
        self.word(pair | 0x88249c69); // STLXP W4,R9,R7,[X3]
        self.retry_pair(retry);
        if bits == 32 {
            // A successful CMPXCHG8B preserves the upper halves of
            // RAX and RDX. Only a mismatch writes EAX and EDX.
            self.mov(1, 6);
            self.mov(2, 8);
        }
        self.word(0xd2800025); // MOV X5,#1
        self.word(0x14000004);
        self.bind(mismatch);
        // A failed comparison still has a write cycle. A successful
        // store-exclusive also validates the pair read on Armv8.0.
        self.word(pair | 0x88248861); // STLXP W4,R1,R2,[X3]
        self.retry_pair(retry);
        self.mov(5, 31);
        self.word(DMB_ISH);
        self.memory(false, 1, Place::State(0));
        self.memory(false, 2, Place::State(2));
        self.mov(3, 5);
        self.memory(false, 3, Place::State(crate::Z));
    }
    fn retry_pair(&mut self, retry: usize) {
        let back = (self.code.len() - retry) / 4;
        self.word(0x35000004 | ((0x80000 - back as u32) << 5))
    }
    /// The address is X1 and the new value X2. X3 receives the old
    /// value. Both paths include the full ordering of a locked operation.
    fn atomic(&mut self, kind: Atomic, bits: u8, lse: bool) {
        let size = (bits.trailing_zeros() - 3) << 30;
        self.word(DMB_ISH);
        if lse {
            match kind {
                Atomic::Add => self.word(size | 0x38e20023),
                Atomic::And => {
                    self.word(0xaa2203e2); // LDCLR takes the inverse mask
                    self.word(size | 0x38e21023)
                }
                Atomic::Xor => self.word(size | 0x38e22023),
                Atomic::Or => self.word(size | 0x38e23023),
                Atomic::Swap => self.word(size | 0x38e28023),
                Atomic::Compare(r) => {
                    self.memory(true, 3, Place::State(r));
                    self.word(size | 0x08e3fc22)
                }
            }
        } else {
            if let Atomic::Compare(r) = kind {
                self.memory(true, 5, Place::State(r));
                if bits != 64 {
                    self.word(0xd34000a5 | (u32::from(bits - 1) << 10))
                }
            }
            self.word(size | 0x085ffc23); // LDAXR
            let (source, back) = match kind {
                Atomic::Add | Atomic::And | Atomic::Xor | Atomic::Or => {
                    self.word(match kind {
                        Atomic::Add => 0x8b020065,
                        Atomic::And => 0x8a020065,
                        Atomic::Or => 0xaa020065,
                        Atomic::Xor => 0xca020065,
                        _ => unreachable!(),
                    });
                    (5, 3)
                }
                Atomic::Swap => (2, 2),
                Atomic::Compare(_) => {
                    self.word(0xca050064); // EOR X4,X3,X5
                    self.word(0xb5000064); // CBNZ X4,CLREX
                    (2, 4)
                }
            };
            self.word(size | 0x0804fc20 | source); // STLXR W4,Xs,[X1]
            self.word(0x35000004 | ((0x80000 - back) << 5)); // CBNZ W4,LDAXR
            if matches!(kind, Atomic::Compare(_)) {
                self.word(0xd5033f5f)
            }
        }
        self.word(0xaa0303e1); // MOV X1,X3
        self.word(DMB_ISH);
    }
}

fn branch(bytes: i64) -> Option<u32> {
    if bytes % 4 != 0 || !(-(1 << 27)..(1 << 27)).contains(&bytes) {
        return None;
    }
    Some(0x14000000 | ((bytes / 4) as u32 & 0x3ffffff))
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
mod probes;
#[cfg(feature = "profile")]
pub(super) use probes::*;
