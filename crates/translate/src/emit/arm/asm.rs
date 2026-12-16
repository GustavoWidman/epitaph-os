//! A64 instruction constructors. Register 31 denotes SP for the
//! addressing forms and the zero register for logical operations.

mod aes;
mod integer;
mod interval;
mod memory;
mod mxcsr;
mod sha;
mod shuffle;
use super::*;
use crate::ir::Carry;
use crate::ir::ShiftKind::{self, *};

const DMB_ISH: u32 = 0xd5033bbf;

/// N, immr and imms for a rotated run of ones replicated to fill a
/// register. Every element has exactly two bit transitions.
fn bitmask(value: u64, bits: u8) -> Option<u32> {
    let x = if bits == 32 {
        let low = value & u64::from(u32::MAX);
        low | (low << 32)
    } else {
        value
    };
    let starts = x & !x.rotate_left(1);
    let copies = starts.count_ones();
    if !copies.is_power_of_two() {
        return None;
    }
    let width = 64 / copies;
    if x.rotate_right(width) != x {
        return None;
    }
    let start = starts.trailing_zeros();
    let ones = x.rotate_right(start).trailing_ones();
    let immr = start.wrapping_neg() & (width - 1);
    let imms = (0u32.wrapping_sub(2 * width) | (ones - 1)) & 63;
    Some((u32::from(width == 64) << 22) | immr << 16 | imms << 10)
}

impl Arm {
    fn word(&mut self, w: u32) {
        self.code.extend_from_slice(&w.to_le_bytes())
    }
    pub(super) fn append_nan_path(&mut self, path: NanPath) {
        self.bind(path.branch);
        self.code.extend_from_slice(&path.code);
        let back = self.jump(false);
        self.patch(back, path.resume);
    }
    pub(super) fn neon(&mut self, v: crate::simd::Vector) {
        let reg = |slot: u8| u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
        self.neon_registers(v, reg(v.dst), reg(v.x), reg(v.y));
    }
    pub(super) fn neon_registers(&mut self, v: crate::simd::Vector, dst: u32, x: u32, y: u32) {
        use crate::simd::Packed::*;
        let size = (v.bits.ilog2() - 3) << 22;
        let unsigned = |signed: bool| u32::from(!signed) << 29;
        let opcode = match v.op {
            Sha(op) => return self.sha(dst, y, op),
            Aes(op) => return self.aes(dst, y, op),
            Carryless(control) => {
                const PMULL: u32 = 0x0ee0e000;
                const PMULL2: u32 = PMULL | 1 << 30;
                const EXT_EIGHT: u32 = 0x6e004000;
                let (mut x, mut y) = (x, y);
                let opcode = match control {
                    0 => PMULL,
                    0x11 => PMULL2,
                    _ => {
                        // Move just the high input into V0.D[0]. The
                        // pinned inputs remain intact even for aliases.
                        let high = if control == 1 { &mut x } else { &mut y };
                        self.word(EXT_EIGHT | *high << 16 | *high << 5);
                        *high = 0;
                        PMULL
                    }
                };
                return self.word(opcode | y << 16 | x << 5 | dst);
            }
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
        self.word(opcode | y << 16 | x << 5 | dst);
    }
    pub(super) fn push_pair(&mut self, a: u32, b: u32) {
        self.word(0xa9bf03e0 | b << 10 | a)
    }
    pub(super) fn pop_pair(&mut self, a: u32, b: u32) {
        self.word(0xa8c103e0 | b << 10 | a)
    }
    pub(super) fn branch_zero(&mut self, r: u32, zero: bool) -> usize {
        let at = self.code.len();
        self.word((if zero { 0xb4000000 } else { 0xb5000000 }) | r);
        at
    }
    pub(super) fn bind(&mut self, at: usize) {
        self.patch(at, self.code.len())
    }
    pub(super) fn ret(&mut self, r: u32) {
        self.word(0xd65f0000 | r << 5)
    }
    pub(super) fn branch_link(&mut self) -> usize {
        let at = self.code.len();
        self.word(0x94000000);
        at
    }
    pub(super) fn mov(&mut self, dst: u32, src: u32) {
        if dst != src {
            self.word(0xaa0003e0 | (src << 16) | dst)
        }
    }
    pub(super) fn raw_memory(&mut self, load: bool, r: u32, place: Place) {
        let (base, index) = match place {
            Place::State(slot) => (0, u32::from(slot)),
            Place::Stack(n) => (31, (n / 8) as u32),
            _ => unreachable!(),
        };
        self.word(0xf9000000 | (u32::from(load) << 22) | (index << 10) | (base << 5) | r)
    }
    pub(super) fn assemble_patch(&mut self, at: usize, to: usize) {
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
    pub(super) fn assemble_frame(&mut self, size: usize, enter: bool) {
        if size != 0 {
            assert!(size < 4096);
            let base = if enter { 0xd10003ff } else { 0x910003ff };
            self.word(base | ((size as u32) << 10));
        }
    }
    pub(super) fn assemble_jump(&mut self, conditional: bool) -> usize {
        let at = self.code.len();
        self.word(if conditional { 0xb5000021 } else { 0x14000001 });
        at
    }
    pub(super) fn extend_low(&mut self, dst: u32, src: u32, bits: u8, signed: bool) {
        let base = if signed { 0x93400000 } else { 0xd3400000 };
        self.word(base | (u32::from(bits - 1) << 10) | src << 5 | dst);
    }
    pub(super) fn insert_bits(&mut self, dst: u32, src: u32, at: u8, bits: u8) {
        let rotate = u32::from((64 - at) & 63);
        self.word(0xb3400000 | rotate << 16 | u32::from(bits - 1) << 10 | src << 5 | dst);
    }
    pub(super) fn quotient(&mut self, signed: bool, numerator: u32) {
        let op = if signed { 0x9ac10c03 } else { 0x9ac10803 };
        self.word(op | numerator << 5);
    }
    pub(super) fn remainder(&mut self, dst: u32, numerator: u32, wide: bool) {
        // MSUB Rd,R3,R1,Ra
        self.word((u32::from(wide) << 31) | 0x1b018060 | numerator << 10 | dst);
    }
    pub(super) fn left_justify(&mut self, dst: u32, src: u32, bits: u32) {
        // LSL Wd,Wn,#(32-bits)
        self.word(0x53000000 | bits << 16 | (bits - 1) << 10 | src << 5 | dst);
    }
    pub(super) fn narrow_sum(&mut self, subtract: bool, rhs: u32, shift: u32) {
        // ADDS or SUBS W3,W3,Wm,LSL #shift
        self.word(0x2b000063 | u32::from(subtract) << 30 | rhs << 16 | shift << 10);
    }
    pub(super) fn quad(&mut self, load: bool, reg: u32, base: u32) {
        self.word(0x3d800000 | (u32::from(load) << 22) | base << 5 | reg);
    }
    pub(super) fn scalar_fp(&mut self, op: crate::simd::Float, bits: u8, x: u32, y: u32) {
        self.scalar_result(0, op, bits, x, y)
    }
    fn scalar_result(&mut self, dst: u32, op: crate::simd::Float, bits: u8, x: u32, y: u32) {
        use crate::simd::Float::*;
        let operation = match op {
            Mul => 0,
            Div => 1,
            Add => 2,
            Sub => 3,
            Sqrt => {
                self.word(0x1e21c000 | u32::from(bits == 64) << 22 | y << 5 | dst);
                return;
            }
        };
        let precision = u32::from(bits == 64) << 22;
        self.word(0x1e200800 | precision | y << 16 | operation << 12 | x << 5 | dst);
    }
    pub(super) fn insert_low_lane(&mut self, dst: u32, src: u32, bits: u8) {
        self.word(0x6e000400 | u32::from(bits / 8) << 16 | src << 5 | dst);
    }
    pub(super) fn compare_fp(&mut self, bits: u8, x: u32, y: u32) {
        self.word(0x1e202000 | (u32::from(bits == 64) << 22) | y << 16 | x << 5);
    }
    pub(super) fn conditional_bit(&mut self, dst: u32, cond: u32) {
        self.word(0x1a9f07e0 | (cond ^ 1) << 12 | dst);
    }
    pub(super) fn shift_immediate(&mut self, kind: ShiftKind, bits: u8, dst: u32, src: u32, n: u8) {
        let top = u32::from(bits - 1);
        let amount = u32::from(n);
        let inverse = amount.wrapping_neg() & top;
        let wide = if bits == 64 { 0x80400000 } else { 0 };
        let op = match kind {
            Left => 0x53000000 | inverse << 16 | (top - amount) << 10,
            Right | SignedRight => {
                let base = if kind == Right {
                    0x53000000
                } else {
                    0x13000000
                };
                base | amount << 16 | top << 10
            }
            RotateLeft | RotateRight => {
                let rotate = if kind == RotateLeft { inverse } else { amount };
                0x13800000 | src << 16 | rotate << 10
            }
        };
        self.word(wide | op | src << 5 | dst);
    }
    pub(super) fn shift_variable(
        &mut self,
        kind: ShiftKind,
        bits: u8,
        dst: u32,
        src: u32,
        amount: u32,
    ) {
        let mut count = amount;
        if kind == RotateLeft {
            self.neg_word(2, amount);
            count = 2;
        }
        let op = match kind {
            Left => 0x1ac02000,
            Right => 0x1ac02400,
            SignedRight => 0x1ac02800,
            RotateLeft | RotateRight => 0x1ac02c00,
        };
        self.word((u32::from(bits == 64) << 31) | op | count << 16 | src << 5 | dst);
    }
}

pub(super) fn branch(bytes: i64) -> Option<u32> {
    if bytes % 4 != 0 || !(-(1 << 27)..(1 << 27)).contains(&bytes) {
        return None;
    }
    Some(0x14000000 | ((bytes / 4) as u32 & 0x3ffffff))
}

impl Arm {
    pub(super) fn constant(&mut self, reg: u32, x: u64) {
        if x > 0xffff {
            if let Some(field) = bitmask(x, 64) {
                self.logical_mask(Or, 64, reg, 31, field);
                return;
            }
        }
        let inverted = x.leading_ones() >= 32;
        let mut rest = if inverted { !x } else { x };
        let mut base = if inverted { 0x92800000 } else { 0xd2800000 };
        loop {
            let half = (rest.trailing_zeros() / 16).min(3);
            let val = ((rest >> (16 * half)) & 0xffff) as u32;
            let literal = if inverted && base == 0xf2800000 {
                !val & 0xffff
            } else {
                val
            };
            self.word(base | (half << 21) | (literal << 5) | reg);
            rest &= !(0xffff << (16 * half));
            if rest == 0 {
                break;
            }
            base = 0xf2800000;
        }
    }

    pub(super) fn plain_access(&mut self, encoding: u32) {
        self.word(encoding);
    }
    pub(super) fn barrier(&mut self) {
        self.word(DMB_ISH);
    }
    pub(super) fn conditional_branch(&mut self, cc: u8) {
        self.word(0x54000000 | u32::from(cc));
    }
    pub(super) fn signed_float(&mut self, bits: u8) {
        self.word(0x9e220020 | (u32::from(bits == 64) << 22));
        self.float_to_integer_reg(bits, 1, 0);
    }
    pub(super) fn float_to_integer_reg(&mut self, bits: u8, d: u32, s: u32) {
        let op = if bits == 64 { 0x9e660000 } else { 0x1e260000 };
        self.word(op | s << 5 | d);
    }
    pub(super) fn float_binary(&mut self, op: crate::simd::Float, bits: u8) {
        let to = if bits == 64 { 0x9e670000 } else { 0x1e270000 };
        self.word(to | 0x20);
        self.word(to | 0x41);
        if self.sse {
            self.sse_scalar(op, bits, 0, 1);
        } else {
            self.scalar_fp(op, bits, 0, 1);
        }
        self.float_to_integer_reg(bits, 1, 0);
    }
    pub(super) fn vector_half(&mut self, load: bool, r: u32, v: u32, lane: u32) {
        self.word(
            lane << 20
                | if load {
                    0x4e083c00 | v << 5 | r
                } else {
                    0x4e081c00 | r << 5 | v
                },
        );
    }
    pub(super) fn quad_offset(&mut self, load: bool, r: u32, base: u32, offset: u32) {
        self.word(0x3d800000 | (u32::from(load) << 22) | offset << 10 | base << 5 | r);
    }
    pub(super) fn sum(
        &mut self,
        op: crate::ir::Arithmetic,
        dst: u32,
        a: u32,
        b: u32,
        imm: Option<u32>,
        flags: bool,
    ) {
        let form = if op.carry == Carry::InputOutput {
            0x1a000000 | b << 16
        } else if let Some(k) = imm {
            const SHIFT_12: u32 = 1 << 22;
            let field = if k > 4095 {
                SHIFT_12 | (k >> 12) << 10
            } else {
                k << 10
            };
            0x11000000 | field
        } else {
            0x0b000000 | b << 16
        };
        let status = u32::from(flags || dst == 31) << 29;
        self.word(
            u32::from(op.bits == 64) << 31
                | form
                | status
                | u32::from(op.op == Sub) << 30
                | a << 5
                | dst,
        );
    }
    pub(super) fn mask_field(value: u64, bits: u8) -> Option<u32> {
        bitmask(value, bits)
    }
    pub(super) fn logical_mask(
        &mut self,
        op: crate::ir::Alu,
        bits: u8,
        d: u32,
        a: u32,
        field: u32,
    ) {
        let base = match op {
            And => 0x12000000,
            Or => 0x32000000,
            Xor => 0x52000000,
            _ => unreachable!(),
        };
        self.word(u32::from(bits == 64) << 31 | base | field | a << 5 | d);
    }
    pub(super) fn logical(&mut self, op: crate::ir::Alu, bits: u8, dst: u32, a: u32, b: u32) {
        let base = match op {
            And => 0x0a000000,
            Or => 0x2a000000,
            Xor => 0x4a000000,
            _ => unreachable!(),
        };
        self.word(u32::from(bits == 64) << 31 | base | b << 16 | a << 5 | dst);
    }
    pub(super) fn extract(&mut self, dst: u32, a: u32, at: u32, bits: u32) {
        self.word(0xd3400000 | at << 16 | (at + bits - 1) << 10 | a << 5 | dst)
    }
    pub(super) fn ubfm(&mut self, dst: u32, a: u32, rotate: u32, top: u32) {
        self.word(0xd3400000 | rotate << 16 | top << 10 | a << 5 | dst)
    }
    pub(super) fn or_shifted(&mut self, d: u32, a: u32, b: u32, n: u32) {
        self.word(0x2a000000 | b << 16 | n << 10 | a << 5 | d)
    }
    pub(super) fn compare_pair_load(&mut self, bits: u8) {
        self.word(u32::from(bits == 64) << 30 | 0x887f8861)
    }
    pub(super) fn compare_pair_store(&mut self, bits: u8, x: u32, y: u32) {
        self.word(u32::from(bits == 64) << 30 | 0x88248060 | y << 10 | x);
    }
    pub(super) fn retry_exclusive(&mut self, retry: usize) {
        let back = (self.code.len() - retry) / 4;
        self.word(0x35000004 | ((0x80000 - back as u32) << 5));
    }
    pub(super) fn lse(&mut self, kind: Atomic, bits: u8) {
        let op = match kind {
            Atomic::Add => 0x38e20023,
            Atomic::And => 0x38e21023,
            Atomic::Or => 0x38e23023,
            Atomic::Xor => 0x38e22023,
            Atomic::Swap => 0x38e28023,
            Atomic::Compare(_) => 0x08e3fc22,
        };
        self.word((bits.trailing_zeros() - 3) << 30 | op);
    }
    pub(super) fn exclusive_load(&mut self, bits: u8) {
        self.word((bits.trailing_zeros() - 3) << 30 | 0x085ffc23);
    }
    pub(super) fn exclusive_store(&mut self, bits: u8, source: u32) {
        self.word((bits.trailing_zeros() - 3) << 30 | 0x0804fc20 | source);
    }
    pub(super) fn read_nzcv(&mut self, r: u32) {
        self.word(0xd53b4200 | r);
    }
    pub(super) fn write_nzcv(&mut self, r: u32) {
        self.word(0xd51b4200 | r);
    }
    pub(super) fn cfinv(&mut self) {
        self.word(0xd500401f);
    }
    pub(super) fn invert_low_bit(&mut self, dst: u32, a: u32) {
        self.word(0xd2400000 | a << 5 | dst);
    }
    pub(super) fn and_low(&mut self, dst: u32, a: u32, top: u32) {
        self.word(0x92400000 | top << 10 | a << 5 | dst);
    }
    pub(super) fn eor_lsr(&mut self, dst: u32, a: u32, b: u32, shift: u32) {
        self.word(0xca400000 | b << 16 | shift << 10 | a << 5 | dst);
    }
    pub(super) fn eor_asr(&mut self, dst: u32, a: u32, b: u32, shift: u32) {
        self.word(0xca800000 | b << 16 | shift << 10 | a << 5 | dst);
    }
    pub(super) fn add_immediate(&mut self, dst: u32, a: u32, imm: u32) {
        self.word(0x91000000 | imm << 10 | a << 5 | dst);
    }
    pub(super) fn sub_immediate(&mut self, dst: u32, a: u32, imm: u32) {
        self.word(0xd1000000 | imm << 10 | a << 5 | dst);
    }
    pub(super) fn neg_word(&mut self, dst: u32, a: u32) {
        self.word(0x4b0003e0 | a << 16 | dst);
    }
    pub(super) fn decrement_word(&mut self, dst: u32, a: u32) {
        self.word(0x51000400 | a << 5 | dst);
    }
    pub(super) fn mov_word(&mut self, dst: u32, a: u32) {
        self.word(0x2a0003e0 | a << 16 | dst);
    }
    pub(super) fn mov_zero(&mut self, dst: u32, imm: u32) {
        self.word(0xd2800000 | imm << 5 | dst);
    }
    pub(super) fn add_shifted(&mut self, dst: u32, a: u32, b: u32, shift: u32) {
        self.word(0x8b000000 | b << 16 | shift << 10 | a << 5 | dst);
    }
    pub(super) fn sub_shifted(&mut self, dst: u32, a: u32, b: u32, shift: u32) {
        self.word(0xcb000000 | b << 16 | shift << 10 | a << 5 | dst);
    }
    pub(super) fn branch_register(&mut self, r: u32, link: bool) {
        const BR: u32 = 0xd61f0000;
        const BLR: u32 = 0xd63f0000;
        self.word(if link { BLR } else { BR } | r << 5);
    }
    pub(super) fn load_double(&mut self, d: u32, base: u32) {
        self.word(0xf9400000 | base << 5 | d);
    }
    pub(super) fn store_double(&mut self, d: u32, base: u32) {
        self.word(0xf9000000 | base << 5 | d);
    }
    pub(super) fn signed_long_product(&mut self, d: u32, a: u32, b: u32) {
        self.word(0x9b207c00 | b << 16 | a << 5 | d);
    }
    pub(super) fn signed_high_product(&mut self, d: u32, a: u32, b: u32) {
        self.word(0x9b407c00 | b << 16 | a << 5 | d);
    }
    pub(super) fn compare_sign_extended_word(&mut self, a: u32, b: u32) {
        self.word(0xeb20c01f | b << 16 | a << 5);
    }
    pub(super) fn compare_sign(&mut self, a: u32, b: u32) {
        self.word(0xeb80fc1f | b << 16 | a << 5);
    }
    pub(super) fn zero_with_flags(&mut self, dst: u32) {
        const SUBS_ZR_ZR: u32 = 0xeb1f03e0;
        self.word(SUBS_ZR_ZR | dst);
    }
    pub(super) fn product_overflow(&mut self, low: u32) {
        const EOR_X4_X4_ASR63: u32 = 0xca80fc84;
        self.word(EOR_X4_X4_ASR63 | low << 16);
    }
    pub(super) fn flip_carry_bit(&mut self, d: u32, a: u32) {
        self.word(0xd2630000 | a << 5 | d);
    }
    pub(super) fn flip_sign_bit(&mut self, d: u32, a: u32) {
        self.word(0xd2410000 | a << 5 | d);
    }
    pub(super) fn rotate_carry_in(&mut self, a: u32) {
        self.word(0xba0e0402 | a << 5);
    }
    pub(super) fn conditional_increment_zero(&mut self, d: u32, a: u32, cc: u32) {
        self.word(0x1a9f0400 | cc << 12 | a << 5 | d);
    }
    pub(super) fn clear_exclusive(&mut self) {
        self.word(0xd5033f5f);
    }
    pub(super) fn not_register(&mut self, d: u32, a: u32) {
        self.word(0xaa2003e0 | a << 16 | d);
    }
    pub(super) fn ordered_mask(&mut self, bits: u8) {
        self.word(0x5e20e401 | (u32::from(bits == 64) << 22));
    }
    pub(super) fn compare_zero(&mut self, bits: u8, a: u32) {
        self.word(u32::from(bits == 64) << 31 | 0x7100001f | a << 5);
    }
    pub(super) fn multiply(&mut self, bits: u8, d: u32, a: u32, b: u32) {
        self.word(u32::from(bits == 64) << 31 | 0x1b007c00 | b << 16 | a << 5 | d);
    }
}

impl Arm {
    pub(super) fn population(&mut self) {
        self.word(0x9e670020); // FMOV D0,X1
        self.word(0x0e205800); // CNT V0.8B,V0.8B
        self.word(0x0e31b800); // ADDV B0,V0.8B
        self.word(0x0e013c01); // UMOV W1,V0.B[0]
    }

    pub(super) fn crc(&mut self, bits: u8, castagnoli: bool, hardware: bool) {
        if hardware {
            let size = bits.trailing_zeros() - 3;
            self.word(
                0x1ac24021 | u32::from(bits == 64) << 31 | u32::from(castagnoli) << 12 | size << 10,
            );
            return;
        }
        // Shift a byte at a time, without disturbing guest NZCV.
        self.constant(4, u64::from(crate::ir::polynomial(castagnoli)));
        for n in 0..bits / 8 {
            self.extract(3, 2, u32::from(n) * 8, 8);
            self.logical(Xor, 32, 1, 1, 3);
            for _ in 0..8 {
                self.word(0x13000023); // SBFX W3,W1,#0,#1
                self.logical(And, 32, 3, 3, 4);
                self.word(0x4a410461); // EOR W1,W3,W1,LSR #1
            }
        }
    }
}

impl Arm {
    /// Load the current pair for a store-exclusive, retaining the monitor.
    pub(super) fn acquire_pair(&mut self) {
        self.word(0xc87f8c22); // LDAXP X2,X3,[X1]
    }

    pub(super) fn release_pair(&mut self) {
        self.word(0xc8229424); // STLXP W2,X4,X5,[X1]
    }
}

#[cfg(feature = "profile")]
pub(crate) use probes::{defer_exclusive_probes, flow, probe, relocate};
#[cfg(feature = "profile")]
mod probes;

#[cfg(test)]
mod tests {
    use super::bitmask;

    #[test]
    fn all_logical_immediates() {
        for width in [2u32, 4, 8, 16, 32, 64] {
            for ones in 1..width {
                let mut v = (1u64 << ones) - 1;
                for _ in 1..64 / width {
                    v = v.rotate_left(width) | ((1u64 << ones) - 1);
                }
                for r in 0..width {
                    let x = v.rotate_right(r);
                    let n = u32::from(width == 64);
                    let s = (128 - 2 * width + ones - 1) & 63;
                    let expected = Some(n << 22 | r << 16 | s << 10);
                    assert_eq!(bitmask(x, 64), expected);
                    if width <= 32 {
                        assert_eq!(bitmask(x & 0xffff_ffff, 32), expected);
                    }
                }
            }
        }
        for x in [0, u64::MAX, 5, 0x1234_1234_1234_1234] {
            assert_eq!(bitmask(x, 64), None);
        }
    }
}
