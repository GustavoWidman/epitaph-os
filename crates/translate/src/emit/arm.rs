//! AAPCS64. X0 is the state pointer. X1 and X2 are the operands.
//! Keep X18 free on platforms where it belongs to the system.

use super::{Machine, Op, Place};
use crate::ir::{Alu::*, Atomic};
use crate::{registers, Arch, ARM_VECTOR_BASE, VECTOR};
use alloc::vec::Vec;

#[derive(Default)]
pub(super) struct Arm(Vec<u8>, Option<usize>, Vec<Ordered>);

struct Ordered {
    offset: usize,
    plain: u32,
    load: bool,
}

const RET: u32 = 0xd65f03c0;
const DMB_ISH: u32 = 0xd5033bbf;

impl Arm {
    fn word(&mut self, w: u32) {
        self.0.extend_from_slice(&w.to_le_bytes())
    }
    fn memory(&mut self, load: bool, r: u32, place: Place) {
        if let (Some(_), Place::State(slot)) = (self.1, place) {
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
            Place::State(slot) if self.1.is_some() => registers(Arch::Arm)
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
                if let Place::Immediate(k @ 0..=4095) = rhs {
                    self.word(0xf100001f | ((k as u32) << 10) | a << 5)
                } else {
                    let b = self.operand(rhs, true);
                    self.word(0xeb00001f | b << 16 | a << 5)
                }
                self.word((if alu == Eq { 0x9a9f17e0 } else { 0x9a9f27e0 }) | d);
                return;
            }
            _ => {
                let b = self.operand(rhs, true);
                let op = match alu {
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

    fn access(&mut self, features: crate::Features, bits: u8, load: bool, addr: u32, data: u32) {
        let size = bits.trailing_zeros() - 3;
        let operands = size << 30 | addr << 5 | data;
        let plain = operands | if load { 0x39400000 } else { 0x39000000 };
        if features.rcpc && !features.tso {
            let ordered = operands | if load { 0x38bfc000 } else { 0x089ffc00 };
            if self.1.is_some() && size != 0 {
                self.2.push(Ordered {
                    offset: self.0.len(),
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
        self.word(0x91000002 | (u32::from(VECTOR) * 8 << 10)); // ADD X2,X0,#v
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
    fn temps(&self) -> &'static [u8] {
        if self.1.is_some() {
            &[23, 24, 25, 26, 27, 28]
        } else {
            &[6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]
        }
    }
    fn code(&mut self) -> &mut Vec<u8> {
        &mut self.0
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
            self.word(0xa9bf03e0 | (r + 1) << 10 | r); // STP pre-index
        }
        self.mov(29, 1);
        self.homes(true);
        let start = self.jump(false);
        self.1 = Some(self.0.len());
        self.homes(false);
        for r in (19u32..=29).rev().step_by(2) {
            self.word(0xa8c103e0 | (r + 1) << 10 | r); // LDP post-index
        }
        self.mov(0, 1);
        self.word(RET);
        self.patch(start, self.0.len());
    }
    fn fallbacks(&mut self, sites: &mut Vec<crate::Site>) -> Vec<(usize, [u8; 4])> {
        let mut patches = Vec::new();
        for Ordered {
            offset,
            plain,
            load,
        } in core::mem::take(&mut self.2)
        {
            let pc = sites[sites.partition_point(|s| s.offset <= offset) - 1].pc;
            let target = self.0.len();
            sites.push(crate::Site { offset: target, pc });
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
    fn indirect(&mut self) {
        self.memory(true, 1, Place::State(crate::PC));
        self.word(0xd3423422); // UBFX X2,X1,#2,#12
        self.word(0x8b0213a2); // ADD X2,X29,X2,LSL #4
        self.word(0xa9401043); // LDP X3,X4,[X2]
        self.word(0xeb03003f); // CMP X1,X3
        self.word(0x54000061); // B.NE miss
        self.word(0xb4000044); // CBZ X4,miss
        self.word(0xd61f0080); // BR X4
    }
    fn leave(&mut self, token: usize) {
        if let Some(epilogue) = self.1 {
            self.read(false, Place::Immediate(token as u64));
            let at = self.jump(false);
            self.patch(at, epilogue);
        } else {
            self.word(RET)
        }
    }
    fn jump(&mut self, conditional: bool) -> usize {
        let at = self.0.len();
        self.word(if conditional { 0xb5000021 } else { 0x14000001 });
        at
    }
    fn patch(&mut self, at: usize, to: usize) {
        let offset = (to as i64 - at as i64) / 4;
        let insn = if self.0[at + 3] == 0xb5 {
            assert!((-262144..262144).contains(&offset));
            0xb5000001 | ((offset as u32 & 0x7ffff) << 5)
        } else {
            assert!((-33554432..33554432).contains(&offset));
            0x14000000 | (offset as u32 & 0x3ffffff)
        };
        self.0[at..at + 4].copy_from_slice(&insn.to_le_bytes())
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
            Op::Compute(alu) => {
                let a = self.operand(args[0], false);
                self.alu(alu, dst, a, args[1]);
            }
            Op::Load(bits) | Op::Store(bits) if self.1.is_some() => {
                let a = self.operand(args[0], false);
                let load = matches!(op, Op::Load(_));
                let r = if load {
                    dst
                } else {
                    self.operand(args[1], true)
                };
                self.access(features, bits, load, a, r);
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
            Op::Atomic(bits, kind) => self.atomic(kind, bits, features.lse),
            Op::SkipZero(_) => unreachable!(),
            Op::Compute(_) => unreachable!(),
            Op::Load(bits) => self.access(features, bits, true, 1, 1),
            Op::Store(bits) => self.access(features, bits, false, 1, 2),
        }
    }
}

impl Arm {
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
                    self.word(0xeb05007f); // CMP X3,X5
                    self.word(0x54000061); // B.NE to CLREX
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
