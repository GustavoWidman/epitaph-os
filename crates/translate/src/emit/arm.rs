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
            Op::Compute(alu) => {
                let word = match alu {
                    Add => 0x8b020021,
                    Sub => 0xcb020021,
                    And => 0x8a020021,
                    Or => 0xaa020021,
                    Xor => 0xca020021,
                    Mul => 0x9b027c21,
                    High => 0x9bc27c21,
                    SignedHigh => 0x9b427c21,
                    Div => 0x9ac20821,
                    Clz => 0xdac01021,
                    ReverseBytes => 0xdac00c21,
                    Shl => 0x9ac22021,
                    Shr => 0x9ac22421,
                    Sar => 0x9ac22821,
                    Eq | Less => {
                        self.word(0xeb02003f);
                        if alu == Eq {
                            0x9a9f17e1
                        } else {
                            0x9a9f27e1
                        }
                    }
                };
                self.word(word)
            }
            Op::Load(bits) | Op::Store(bits) => {
                let size = bits.trailing_zeros() - 3;
                let load = matches!(op, Op::Load(_));
                if features.rcpc && !features.tso {
                    let ordered = if load { 0x38bfc021 } else { 0x089ffc22 };
                    // Only the runtime installs a signal handler. A standalone
                    // C function must handle an odd address by itself.
                    if self.1.is_some() && size != 0 {
                        self.2.push(Ordered {
                            offset: self.0.len(),
                            load,
                            plain: (size << 30) | if load { 0x39400021 } else { 0x39000022 },
                        });
                        self.word((size << 30) | ordered);
                        return;
                    }
                    if size != 0 {
                        self.word(0xf240003f | ((size - 1) << 10)); // TST X1, #(bytes-1)
                        self.word(0x54000061); // B.NE to the fallback
                    }
                    self.word((size << 30) | ordered); // LDAPR or STLR
                    if size == 0 {
                        return;
                    }
                    self.word(0x14000003); // skip the access and barrier
                }
                if !features.tso && !load {
                    self.word(DMB_ISH)
                }
                self.word((size << 30) | if load { 0x39400021 } else { 0x39000022 });
                if !features.tso && load {
                    self.word(DMB_ISH)
                }
            }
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
