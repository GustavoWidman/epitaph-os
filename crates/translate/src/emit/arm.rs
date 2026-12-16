//! AAPCS64. X0 is the state pointer. X1 and X2 are the operands.
//! Keep X18 free on platforms where it belongs to the system.

use super::{Machine, Op, Place};
use crate::ir::{Alu::*, Atomic};
use alloc::vec::Vec;

#[derive(Default)]
pub(super) struct Arm(Vec<u8>);

const RET: u32 = 0xd65f03c0;
const DMB_ISH: u32 = 0xd5033bbf;

impl Arm {
    fn word(&mut self, w: u32) {
        self.0.extend_from_slice(&w.to_le_bytes())
    }
    fn memory(&mut self, load: bool, r: u32, place: Place) {
        let (base, index) = match place {
            Place::State(slot) => (0, u32::from(slot)),
            Place::Stack(n) => (31, (n / 8) as u32),
            _ => unreachable!(),
        };
        self.word(0xf9000000 | (u32::from(load) << 22) | (index << 10) | (base << 5) | r)
    }
    fn address(&mut self) {
        // LSR X3,X1,#31; CMP X3,#0; CSEL X1,X1,XZR,EQ
        self.word(0xd35ffc23);
        self.word(0xf100007f);
        self.word(0x9a9f0021);
    }
}

impl Machine for Arm {
    const REGS: &'static [u8] = &[6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
    fn code(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
    fn frame(&mut self, size: usize, enter: bool) {
        if size != 0 {
            assert!(size < 4096);
            let base = if enter { 0xd10003ff } else { 0x910003ff };
            self.word(base | ((size as u32) << 10));
        }
        if !enter {
            self.word(RET)
        }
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
    fn apply(&mut self, op: Op, features: crate::Features, frame: usize) {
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
            Op::SkipZero(status) => {
                // CBNZ X1 skips the PC write and the short epilogue.
                let words = 3 + u32::from(frame != 0) + 3 * u32::from(status.is_some());
                self.word(0xb5000001 | (words << 5));
                self.memory(false, 2, Place::State(crate::PC));
                if let Some(r) = status {
                    self.memory(false, 31, Place::State(crate::RESERVATION));
                    self.read(false, Place::Immediate(1));
                    self.write(Place::State(r))
                }
                self.frame(frame, false);
            }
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
                self.address();
                let size = bits.trailing_zeros() - 3;
                let load = matches!(op, Op::Load(_));
                if features.rcpc && !features.tso {
                    // Ordered accesses may require natural alignment.
                    // Keep the ordinary unaligned path behind a branch.
                    if size != 0 {
                        self.word(0xf240003f | ((size - 1) << 10)); // TST X1, #(bytes-1)
                        self.word(0x54000061); // B.NE to the fallback
                    }
                    let ordered = if load { 0x38bfc021 } else { 0x089ffc22 };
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
        self.address();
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
