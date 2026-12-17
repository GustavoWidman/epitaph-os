//! Integer operations with register and immediate operands.
use super::*;

impl Arm {
    pub(in crate::emit::arm) fn auxiliary_difference(&mut self, a: u32, shift: u32, invert: bool) {
        const EOR_W28_LSR_W3: u32 = 0x4a43001c;
        const INVERT: u32 = 1 << 21;
        self.word(EOR_W28_LSR_W3 | (u32::from(invert) * INVERT) | shift << 10 | a << 5);
    }
    pub(in crate::emit::arm) fn conditional_select(
        &mut self,
        bits: u8,
        dst: u32,
        yes: u32,
        no: u32,
        cc: u8,
    ) {
        const CSEL: u32 = 0x1a800000;
        self.word(
            CSEL | u32::from(bits == 64) << 31 | no << 16 | u32::from(cc) << 12 | yes << 5 | dst,
        );
    }

    pub(in crate::emit::arm) fn alu(&mut self, alu: crate::ir::Alu, d: u32, a: u32, rhs: Place) {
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
                And | Xor | Or => {
                    if let Some(field) = bitmask(k, 64) {
                        self.logical_mask(alu, 64, d, a, field);
                        return;
                    }
                    None
                }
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
            SignExtend(bits) => {
                self.extend_low(d, a, bits, true);
                return;
            }
            Insert { at, bits } => {
                let b = self.operand(rhs, true);
                // A dying right input can share the result register.
                let target = if d == b && d != a { 3 } else { d };
                self.mov(target, a);
                self.insert_bits(target, b, at, bits);
                self.mov(d, target);
                return;
            }
            Ctz => {
                self.word(0xdac00000 | a << 5 | d); // RBIT
                self.word(0xdac01000 | d << 5 | d); // CLZ
                return;
            }
            Clz => 0xdac01000,
            ReverseBytes(bits) => {
                const REV_W: u32 = 0x5ac00800;
                const REV_X: u32 = 0xdac00c00;
                match bits {
                    64 => REV_X,
                    32 => REV_W,
                    16 => {
                        self.word(REV_W | a << 5 | d);
                        self.extract(d, d, 16, 16);
                        return;
                    }
                    _ => unreachable!(),
                }
            }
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
}
