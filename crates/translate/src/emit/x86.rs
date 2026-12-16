//! System V AMD64. RDI points to state. RAX and RCX are the operands,
//! RDX checks addresses and holds the upper half of wide products.

use super::{Machine, Op, Place};
use crate::ir::{Alu::*, Atomic};
use alloc::vec::Vec;

#[derive(Default)]
pub(super) struct X86(Vec<u8>);

impl X86 {
    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes)
    }
    fn memory(&mut self, opcode: u8, reg: u8, place: Place) {
        self.bytes(&[0x48, opcode]);
        let offset = match place {
            Place::State(r) => {
                self.0.push(0x87 | (reg << 3));
                usize::from(r) * 8
            }
            Place::Stack(n) => {
                self.bytes(&[0x84 | (reg << 3), 0x24]);
                n
            }
            _ => unreachable!(),
        };
        self.bytes(&(offset as u32).to_le_bytes());
    }
    fn address(&mut self) {
        // A valid address fits in 31 bits. Redirect an invalid one to the
        // guard page so the fault is at the guest access itself.
        self.bytes(&[0x31, 0xd2, 0x48, 0x3d]);
        self.bytes(&((crate::LIMIT - 1) as u32).to_le_bytes());
        self.bytes(&[0x48, 0x0f, 0x47, 0xc2]);
    }
}
impl Machine for X86 {
    const REGS: &'static [u8] = &[8, 9, 10, 11];
    fn code(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
    fn frame(&mut self, size: usize, enter: bool) {
        if size != 0 {
            self.bytes(&[0x48, 0x81, if enter { 0xec } else { 0xc4 }]);
            self.bytes(&(size as u32).to_le_bytes());
        }
        if !enter {
            self.0.push(0xc3)
        }
    }
    fn read(&mut self, second: bool, from: Place) {
        let reg = u8::from(second);
        match from {
            Place::Register(r) => self.bytes(&[0x48 | (r >> 3), 0x8b, 0xc0 | (reg << 3) | (r & 7)]),
            Place::Immediate(x) if u32::try_from(x).is_ok() => {
                self.0.push(0xb8 + reg);
                self.bytes(&(x as u32).to_le_bytes())
            }
            Place::Immediate(x) => {
                self.bytes(&[0x48, 0xb8 + reg]);
                self.bytes(&x.to_le_bytes())
            }
            _ => self.memory(0x8b, reg, from),
        }
    }
    fn write(&mut self, to: Place) {
        match to {
            Place::Register(r) => self.bytes(&[0x48 | (r >> 3), 0x89, 0xc0 | (r & 7)]),
            _ => self.memory(0x89, 0, to),
        }
    }
    fn apply(&mut self, op: Op, _: crate::Features, frame: usize) {
        match op {
            Op::Float(op, bits) => {
                use crate::simd::Float::*;
                let rex = if bits == 64 { 0x48 } else { 0x40 };
                self.bytes(&[0x66, rex, 0x0f, 0x6e, 0xc0]);
                self.bytes(&[0x66, rex, 0x0f, 0x6e, 0xc9]);
                let opcode = match op {
                    Add => 0x58,
                    Sub => 0x5c,
                    Mul => 0x59,
                    Div => 0x5e,
                };
                self.bytes(&[if bits == 64 { 0xf2 } else { 0xf3 }, 0x0f, opcode, 0xc1]);
                self.bytes(&[0x66, rex, 0x0f, 0x7e, 0xc0])
            }
            Op::Fence => self.bytes(&[0x0f, 0xae, 0xf0]),
            Op::Atomic(bits, kind) => self.atomic(kind, bits),
            Op::SkipZero(status) => {
                // TEST RAX,RAX; JNZ past the PC write and epilogue.
                let skip =
                    8 + if frame == 0 { 0 } else { 7 } + if status.is_some() { 19 } else { 0 };
                self.bytes(&[0x48, 0x85, 0xc0, 0x75, skip]);
                self.memory(0x89, 1, Place::State(crate::PC));
                if let Some(r) = status {
                    self.write(Place::State(crate::RESERVATION));
                    self.read(false, Place::Immediate(1));
                    self.write(Place::State(r))
                }
                self.frame(frame, false);
            }
            Op::Compute(alu) => self.bytes(match alu {
                Add => &[0x48, 0x01, 0xc8],
                Sub => &[0x48, 0x29, 0xc8],
                And => &[0x48, 0x21, 0xc8],
                Or => &[0x48, 0x09, 0xc8],
                Xor => &[0x48, 0x31, 0xc8],
                Mul => &[0x48, 0x0f, 0xaf, 0xc1],
                High => &[0x48, 0xf7, 0xe1, 0x48, 0x89, 0xd0],
                SignedHigh => &[0x48, 0xf7, 0xe9, 0x48, 0x89, 0xd0],
                // A64 division by zero returns zero.
                Div => &[
                    0x48, 0x85, 0xc9, 0x75, 4, 0x31, 0xc0, 0xeb, 5, 0x31, 0xd2, 0x48, 0xf7, 0xf1,
                ],
                // BSR leaves the result undefined for zero. Branch on
                // ZF before complementing the bit index.
                Clz => &[
                    0x48, 0x0f, 0xbd, 0xc0, 0x75, 7, 0xb8, 64, 0, 0, 0, 0xeb, 4, 0x48, 0x83, 0xf0,
                    63,
                ],
                ReverseBytes => &[0x48, 0x0f, 0xc8],
                Shl => &[0x48, 0xd3, 0xe0],
                Shr => &[0x48, 0xd3, 0xe8],
                Sar => &[0x48, 0xd3, 0xf8],
                Eq => &[0x48, 0x39, 0xc8, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0],
                Less => &[0x48, 0x39, 0xc8, 0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0],
            }),
            Op::Load(bits) => {
                self.address();
                self.bytes(match bits {
                    8 => &[0x0f, 0xb6, 0],
                    16 => &[0x0f, 0xb7, 0],
                    32 => &[0x8b, 0],
                    64 => &[0x48, 0x8b, 0],
                    _ => unreachable!(),
                })
            }
            Op::Store(bits) => {
                self.address();
                self.bytes(match bits {
                    8 => &[0x88, 8],
                    16 => &[0x66, 0x89, 8],
                    32 => &[0x89, 8],
                    64 => &[0x48, 0x89, 8],
                    _ => unreachable!(),
                })
            }
        }
    }
}

impl X86 {
    /// A locked logical instruction alone would lose the old value.
    /// CMPXCHG gives the next candidate in the accumulator on failure.
    fn logic(&mut self, kind: Atomic, bits: u8) {
        self.bytes(&[0x48, 0x89, 0xc2]); // MOV RDX,RAX
        self.bytes(match bits {
            8 => &[0x0f, 0xb6, 2],
            16 => &[0x0f, 0xb7, 2],
            32 => &[0x8b, 2],
            64 => &[0x48, 0x8b, 2],
            _ => unreachable!(),
        });
        let retry = self.0.len();
        self.bytes(&[0x48, 0x89, 0xc6]); // MOV RSI,RAX
        let opcode = match kind {
            Atomic::And => 0x21,
            Atomic::Or => 0x09,
            Atomic::Xor => 0x31,
            _ => unreachable!(),
        };
        self.bytes(&[0x48, opcode, 0xce, 0xf0]);
        match bits {
            8 => self.0.push(0x40),
            16 => self.0.push(0x66),
            64 => self.0.push(0x48),
            _ => {}
        }
        self.bytes(&[0x0f, 0xb0 | u8::from(bits != 8), 0x32]);
        let back = (self.0.len() + 2 - retry) as u8;
        self.bytes(&[0x75, back.wrapping_neg()])
    }
    fn atomic(&mut self, kind: Atomic, bits: u8) {
        self.address();
        if matches!(kind, Atomic::And | Atomic::Or | Atomic::Xor) {
            self.logic(kind, bits);
            return;
        }
        if let Atomic::Compare(r) = kind {
            self.bytes(&[0x48, 0x89, 0xc2]); // MOV RDX,RAX
            self.memory(0x8b, 0, Place::State(r));
        }
        if !matches!(kind, Atomic::Swap) {
            self.0.push(0xf0)
        }
        match bits {
            16 => self.0.push(0x66),
            64 => self.0.push(0x48),
            _ => {}
        }
        let wide = u8::from(bits != 8);
        match kind {
            Atomic::Add => self.bytes(&[0x0f, 0xc0 | wide, 0x08]),
            Atomic::Swap => self.bytes(&[0x86 | wide, 0x08]),
            Atomic::Compare(_) => self.bytes(&[0x0f, 0xb0 | wide, 0x0a]),
            _ => unreachable!(),
        }
        if !matches!(kind, Atomic::Compare(_)) {
            self.bytes(&[0x48, 0x89, 0xc8])
        }
        match bits {
            8 => self.bytes(&[0x0f, 0xb6, 0xc0]),
            16 => self.bytes(&[0x0f, 0xb7, 0xc0]),
            32 => self.bytes(&[0x89, 0xc0]),
            _ => {}
        }
    }
}
