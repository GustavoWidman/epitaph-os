//! x86-64 encodings, with RDI as the state pointer. RAX and RCX
//! carry the operands for the general two-input forms.

use super::*;
use crate::ir::{ShiftKind::*, Shifted};

pub(super) const LOAD: u8 = 0x8b;
pub(super) const STORE: u8 = 0x89;

impl X86 {
    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes)
    }
    pub(super) fn movdqu(&mut self, load: bool, xmm: u8, slot: u8) {
        self.bytes(&[
            0xf3,
            0x0f,
            if load { 0x6f } else { 0x7f },
            0x87 | (xmm << 3),
        ]);
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
    }
    pub(super) fn sse2(&mut self, v: crate::simd::Vector) {
        use crate::simd::Packed::*;
        let size = v.bits.ilog2() as u8 - 3;
        let (left, right) = if matches!(v.op, Bic) {
            (v.y, v.x)
        } else {
            (v.x, v.y)
        };
        self.movdqu(true, 0, left);
        let opcode = match v.op {
            Copy => return self.movdqu(false, 0, v.dst),
            Or => 0xeb,
            And => 0xdb,
            Xor => 0xef,
            Bic => 0xdf,
            Add if size == 3 => 0xd4,
            Add => 0xfc + size,
            Sub => 0xf8 + size,
            Mul => 0xd5,
            Equal => 0x74 + size,
            Greater => 0x64 + size,
            Min => 0xda + 16 * size,
            Max => 0xde + 16 * size,
            SaturatingAdd(signed) => 0xdc + 16 * u8::from(signed) + size,
            SaturatingSub(signed) => 0xd8 + 16 * u8::from(signed) + size,
            Average => 0xe0 + 3 * size,
            Zip(high) if size == 3 => 0x6c + u8::from(high),
            Zip(high) => 0x60 + 8 * u8::from(high) + size,
        };
        self.movdqu(true, 1, right);
        self.bytes(&[0x66, 0x0f, opcode, 0xc1]);
        self.movdqu(false, 0, v.dst);
    }
    pub(super) fn load(
        &mut self,
        bits: u8,
        dst: u8,
        base: u8,
        index: Option<(u8, u8)>,
        offset: i32,
    ) {
        let (scale, idx) = index.unwrap_or((0, 4));
        let rex =
            0x40 | (u8::from(bits == 64) << 3) | (dst >> 3) << 2 | (idx >> 3) << 1 | base >> 3;
        if rex != 0x40 {
            self.0.push(rex)
        }
        match bits {
            8 => self.bytes(&[0x0f, 0xb6]),
            16 => self.bytes(&[0x0f, 0xb7]),
            32 | 64 => self.0.push(0x8b),
            _ => unreachable!(),
        }
        let mode = if offset == 0 && base & 7 != 5 {
            0
        } else if i8::try_from(offset).is_ok() {
            1
        } else {
            2
        };
        let sib = index.is_some() || base & 7 == 4;
        self.0
            .push(mode << 6 | (dst & 7) << 3 | if sib { 4 } else { base & 7 });
        if sib {
            self.0.push(scale << 6 | (idx & 7) << 3 | base & 7)
        }
        match mode {
            1 => self.0.push(offset as u8),
            2 => self.bytes(&offset.to_le_bytes()),
            _ => {}
        }
    }
    /// Group one with a sign-extended immediate, on a register or its
    /// state home. A 32-bit memory destination cannot zero the high half.
    pub(super) fn immediate(&mut self, group: u8, dst: Place, k: u64, bits: u8) -> bool {
        let k = if bits == 32 {
            k as i32
        } else {
            let Ok(v) = i32::try_from(k as i64) else {
                return false;
            };
            v
        };
        let short = i8::try_from(k).is_ok();
        let opcode = if short { 0x83 } else { 0x81 };
        if let Some(r) = self.reg(dst) {
            if bits == 64 || r >= 8 {
                self.0.push(0x40 | u8::from(bits == 64) << 3 | r >> 3)
            }
            self.bytes(&[opcode, 0xc0 | group << 3 | (r & 7)]);
        } else if let Place::State(r) = dst {
            if bits == 64 {
                self.0.push(0x48)
            } else if group != 7 {
                return false;
            }
            let offset = u32::from(r) * 8;
            if offset < 128 {
                self.bytes(&[opcode, 0x47 | group << 3, offset as u8])
            } else {
                self.bytes(&[opcode, 0x87 | group << 3]);
                self.bytes(&offset.to_le_bytes());
            }
        } else {
            return false;
        }
        if short {
            self.0.push(k as u8)
        } else {
            self.bytes(&k.to_le_bytes())
        }
        true
    }
    pub(super) fn push(&mut self, r: u8) {
        if r >= 8 {
            self.0.push(0x41)
        }
        self.0.push(0x50 | (r & 7))
    }
    pub(super) fn pop(&mut self, r: u8) {
        if r >= 8 {
            self.0.push(0x41)
        }
        self.0.push(0x58 | (r & 7))
    }
    pub(super) fn jump_equal(&mut self, equal: bool) -> usize {
        self.0.push(if equal { 0x74 } else { 0x75 });
        let field = self.0.len();
        self.0.push(0);
        field
    }
    pub(super) fn bind_short(&mut self, field: usize) {
        let displacement = i8::try_from(self.0.len() - field - 1).unwrap();
        self.0[field] = displacement as u8;
    }
    pub(super) fn return_pop(&mut self, n: u16) {
        if n == 0 {
            self.0.push(0xc3)
        } else {
            self.0.push(0xc2);
            self.bytes(&n.to_le_bytes());
        }
    }
    pub(super) fn call_relative(&mut self) -> usize {
        let at = self.0.len();
        self.bytes(&[0xe8, 0, 0, 0, 0]);
        at
    }
    pub(super) fn binary(&mut self, opcode: u8, dst: u8, src: u8) {
        self.bytes(&[
            0x48 | dst >> 3 | (src >> 3) << 2,
            opcode,
            0xc0 | (src & 7) << 3 | (dst & 7),
        ]);
    }
    pub(super) fn mov(&mut self, dst: u8, src: u8) {
        if dst != src {
            self.binary(0x89, dst, src)
        }
    }
    pub(super) fn materialize(&mut self, dst: u8, from: Place) {
        if let Some(src) = self.reg(from) {
            self.mov(dst, src);
            return;
        }
        match from {
            Place::Immediate(x) if u32::try_from(x).is_ok() => {
                if dst >= 8 {
                    self.0.push(0x41)
                }
                self.0.push(0xb8 + (dst & 7));
                self.bytes(&(x as u32).to_le_bytes());
            }
            Place::Immediate(x) => {
                self.bytes(&[0x48 | dst >> 3, 0xb8 + (dst & 7)]);
                self.bytes(&x.to_le_bytes())
            }
            _ => self.raw_memory(0x8b, dst, from),
        }
    }
    pub(super) fn memory(&mut self, opcode: u8, reg: u8, place: Place) {
        if let (Some(_), Place::State(slot)) = (self.1, place) {
            if let Some(&(_, host)) = registers(Arch::X86).iter().find(|&&(g, _)| g == slot) {
                self.bytes(&[0x48 | (host >> 3), opcode, 0xc0 | (reg << 3) | (host & 7)]);
                return;
            }
        }
        self.raw_memory(opcode, reg, place)
    }
    pub(super) fn raw_memory(&mut self, opcode: u8, reg: u8, place: Place) {
        self.bytes(&[0x48 | ((reg >> 3) << 2), opcode]);
        let reg = reg & 7;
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
    pub(super) fn assemble_frame(&mut self, size: usize, enter: bool) {
        if size != 0 {
            // LEA preserves flags from the last operation for Jcc.
            self.bytes(&[0x48, 0x8d, 0xa4, 0x24]);
            let disp = if enter { -(size as i32) } else { size as i32 };
            self.bytes(&disp.to_le_bytes());
        }
    }
    pub(super) fn assemble_condition(&mut self, code: Option<u8>) -> usize {
        let Some(cc) = code else {
            return self.jump(true);
        };
        let at = self.0.len();
        self.bytes(&[0x0f, 0x80 | cc, 0, 0, 0, 0]);
        at
    }
    pub(super) fn assemble_jump(&mut self, conditional: bool) -> usize {
        if conditional {
            self.bytes(&[0x48, 0x85, 0xc0]);
        }
        let at = self.0.len();
        if conditional {
            self.bytes(&[0x0f, 0x85]);
        } else {
            self.0.push(0xe9)
        }
        self.bytes(&[0; 4]);
        at
    }
    pub(super) fn assemble_patch(&mut self, at: usize, to: usize) {
        let end = at + if self.0[at] == 0x0f { 6 } else { 5 };
        let distance = i32::try_from(to as i64 - end as i64).unwrap();
        self.0[end - 4..end].copy_from_slice(&distance.to_le_bytes());
    }
    pub(super) fn multiply_add(&mut self, wide: bool, b: u8, acc: u8) {
        for (src, opcode) in [(b, &[0x0f, 0xaf][..]), (acc, &[0x03][..])] {
            let r = self.reg(Place::State(src));
            let rex = 0x40 | u8::from(wide) << 3 | r.unwrap_or(0) >> 3;
            if rex != 0x40 {
                self.0.push(rex)
            }
            self.bytes(opcode);
            if let Some(r) = r {
                self.0.push(0xc0 | (r & 7));
            } else {
                self.0.push(0x87);
                self.bytes(&(u32::from(src) * 8).to_le_bytes());
            }
        }
    }
    pub(super) fn arithmetic_pair(&mut self, op: Arithmetic) {
        if op.bits == 64 {
            self.0.push(0x48)
        }
        let opcode = match op.op {
            Add => 0x01,
            Sub if op.dst.is_none() => 0x39,
            Sub => 0x29,
            And => 0x21,
            _ => unreachable!(),
        };
        self.bytes(&[opcode, 0xc8]);
    }
    pub(super) fn register_alu(&mut self, alu: Alu, a: Place, b: Place, dst: u8) -> bool {
        let rex = 0x48 | dst >> 3;
        let rm = 0xc0 | (dst & 7);
        if let Place::Immediate(k) = b {
            if matches!(alu, Shl | Shr | Sar) {
                let group = match alu {
                    Shl => 4,
                    Shr => 5,
                    _ => 7,
                };
                self.materialize(dst, a);
                self.bytes(&[rex, 0xc1, rm | group << 3, k as u8]);
                return true;
            }
            if alu == And && k == u32::MAX as u64 {
                self.materialize(dst, a);
                if dst >= 8 {
                    self.0.push(0x45)
                }
                self.bytes(&[0x89, rm | (dst & 7) << 3]);
                return true;
            }
            let group = match alu {
                Add => 0,
                Or => 1,
                And => 4,
                Sub => 5,
                Xor => 6,
                _ => return false,
            };
            if i32::try_from(k as i64).is_err() {
                return false;
            }
            self.materialize(dst, a);
            if k == 0 && alu != And {
                return true;
            }
            if let Ok(imm) = i8::try_from(k as i64) {
                self.bytes(&[rex, 0x83, rm | group << 3, imm as u8])
            } else {
                self.bytes(&[rex, 0x81, rm | group << 3]);
                self.bytes(&(k as u32).to_le_bytes())
            }
            return true;
        }
        let Some(src) = self.reg(b) else { return false };
        let opcode = match alu {
            Add => 0x01,
            Sub => 0x29,
            And => 0x21,
            Or => 0x09,
            Xor => 0x31,
            _ => return false,
        };
        self.materialize(dst, a);
        self.binary(opcode, dst, src);
        true
    }
    pub(super) fn signed_to_float(&mut self, bits: u8) {
        self.bytes(&[if bits == 64 { 0xf2 } else { 0xf3 }, 0x48, 0x0f, 0x2a, 0xc0]);
        self.bytes(&[0x66, if bits == 64 { 0x48 } else { 0x40 }, 0x0f, 0x7e, 0xc0])
    }
    pub(super) fn float_binary(&mut self, op: crate::simd::Float, bits: u8) {
        use crate::simd::Float::*;
        let rex = if bits == 64 { 0x48 } else { 0x40 };
        self.bytes(&[0x66, rex, 0x0f, 0x6e, 0xc0]);
        self.bytes(&[0x66, rex, 0x0f, 0x6e, 0xc9]);
        let opcode = match op {
            Add => 0x58,
            Sub => 0x5c,
            Mul => 0x59,
            Div => 0x5e,
            Sqrt => 0x51,
        };
        self.bytes(&[if bits == 64 { 0xf2 } else { 0xf3 }, 0x0f, opcode, 0xc1]);
        self.bytes(&[0x66, rex, 0x0f, 0x7e, 0xc0])
    }
    pub(super) fn accumulator_alu(&mut self, alu: Alu) {
        self.bytes(match alu {
            AddShift(_) | SignExtend(_) => unreachable!(),
            Insert { at: 0, bits: 8 } => &[0x88, 0xc8], // MOV AL,CL
            Insert { at: 8, bits: 8 } => &[0x88, 0xcc], // MOV AH,CL
            Insert { at: 0, bits: 16 } => &[0x66, 0x89, 0xc8], // MOV AX,CX
            Insert { .. } => unreachable!(),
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
                0x48, 0x0f, 0xbd, 0xc0, 0x75, 7, 0xb8, 64, 0, 0, 0, 0xeb, 4, 0x48, 0x83, 0xf0, 63,
            ],
            // BSF followed by a zero-input fixup.
            Ctz => &[0x48, 0x0f, 0xbc, 0xc0, 0x75, 5, 0xb8, 64, 0, 0, 0],
            ReverseBytes => &[0x48, 0x0f, 0xc8],
            Shl => &[0x48, 0xd3, 0xe0],
            Shr => &[0x48, 0xd3, 0xe8],
            Sar => &[0x48, 0xd3, 0xf8],
            Eq => &[0x48, 0x39, 0xc8, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0],
            Less => &[0x48, 0x39, 0xc8, 0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0],
        })
    }
    pub(super) fn indirect_access(&mut self, load: bool, bits: u8) {
        match load {
            true => self.bytes(match bits {
                8 => &[0x0f, 0xb6, 0],
                16 => &[0x0f, 0xb7, 0],
                32 => &[0x8b, 0],
                64 => &[0x48, 0x8b, 0],
                _ => unreachable!(),
            }),
            false => self.bytes(match bits {
                8 => &[0x88, 8],
                16 => &[0x66, 0x89, 8],
                32 => &[0x89, 8],
                64 => &[0x48, 0x89, 8],
                _ => unreachable!(),
            }),
        }
    }
}

pub(crate) fn direct(from: usize, to: Option<usize>) -> Option<Vec<u8>> {
    let disp = i32::try_from(to.map_or(0, |addr| addr as i128 - from as i128 - 5)).ok()?;
    let mut code = Vec::from([0xe9]);
    code.extend(disp.to_le_bytes());
    Some(code)
}

impl X86 {
    pub(super) fn subtract_stack_pointer(&mut self) {
        self.binary(0x29, 0, 4)
    }
    pub(super) fn compare_stack_base(&mut self) {
        self.binary(0x39, 4, 15)
    }
    pub(super) fn set_condition(&mut self, slot: u8, cc: u8) {
        self.bytes(&[0x0f, 0x90 | cc, 0x87]);
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
    }
    pub(super) fn test_stack_depth(&mut self) {
        self.bytes(&[0xa9, 0, 0x10, 0, 0])
    }
    pub(super) fn compare_return_address(&mut self) {
        self.bytes(&[0x48, 0x39, 0x44, 0x24, 8])
    }
    pub(super) fn shift_table_index(&mut self) {
        self.bytes(&[0x48, 0xc1, 0xe1, 2])
    }
    pub(super) fn mask_table_index(&mut self) {
        self.bytes(&[0x81, 0xe1, 0xf0, 0xff, 0, 0])
    }
    pub(super) fn load_table(&mut self) {
        self.bytes(&[0x49, 0x8b, 0x17])
    }
    pub(super) fn compare_table_tag(&mut self) {
        self.bytes(&[0x48, 0x39, 0x04, 0x0a])
    }
    pub(super) fn test_table_target(&mut self) {
        self.bytes(&[0x48, 0x83, 0x7c, 0x0a, 8, 0])
    }
    pub(super) fn jump_table_target(&mut self) {
        self.bytes(&[0xff, 0x64, 0x0a, 8])
    }
    pub(super) fn mfence(&mut self) {
        self.bytes(&[0x0f, 0xae, 0xf0])
    }
    pub(super) fn test_accumulator(&mut self) {
        self.bytes(&[0x48, 0x85, 0xc0])
    }
    pub(super) fn divide_by_cx(&mut self, bits: u8, signed: bool) {
        match bits {
            16 => self.0.push(0x66),
            64 => self.0.push(0x48),
            _ => {}
        }
        let group = if signed { 0xf9 } else { 0xf1 };
        self.bytes(&[if bits == 8 { 0xf6 } else { 0xf7 }, group]);
    }
    pub(super) fn width_prefix(&mut self, bits: u8, reg: u8, rm: u8) {
        let rex = 0x40 | u8::from(bits == 64) << 3 | (reg >> 3) << 2 | rm >> 3;
        if rex != 0x40 {
            self.0.push(rex);
        }
    }
    pub(super) fn rotate_or_shift(&mut self, op: Shifted, dst: u8) {
        if op.count != 0 {
            let group = match op.kind {
                RotateRight => 1,
                Left => 4,
                Right => 5,
                SignedRight => 7,
                RotateLeft => unreachable!(),
            };
            self.width_prefix(op.bits, 0, dst);
            self.bytes(&[0xc1, 0xc0 | group << 3 | (dst & 7), op.count]);
        }
        if op.invert {
            self.width_prefix(op.bits, 0, dst);
            self.bytes(&[0xf7, 0xd0 | (dst & 7)]);
        }
    }
    pub(super) fn binary_source(&mut self, opcode: u8, bits: u8, dst: u8, src: Place) {
        if let Some(reg) = self.reg(src) {
            self.width_prefix(bits, dst, reg);
            self.bytes(&[opcode, 0xc0 | (dst & 7) << 3 | (reg & 7)]);
        } else if let Place::State(slot) = src {
            self.width_prefix(bits, dst, 7);
            let offset = u32::from(slot) * 8;
            if offset < 128 {
                self.bytes(&[opcode, 0x47 | (dst & 7) << 3, offset as u8]);
            } else {
                self.bytes(&[opcode, 0x87 | (dst & 7) << 3]);
                self.bytes(&offset.to_le_bytes());
            }
        } else {
            unreachable!()
        }
    }
    pub(super) fn source_opcode(op: Alu) -> u8 {
        match op {
            Add => 0x03,
            Or => 0x0b,
            And => 0x23,
            Sub => 0x2b,
            Xor => 0x33,
            _ => unreachable!(),
        }
    }
}

impl X86 {
    pub(super) fn movdqu_indirect(&mut self, load: bool) {
        self.bytes(&[0xf3, 0x0f, if load { 0x6f } else { 0x7f }, 0]);
    }
    pub(super) fn zero_xmm(&mut self) {
        self.bytes(&[0x66, 0x0f, 0xef, 0xc0]);
    }
    pub(super) fn scalar_home(&mut self, bits: u8, op: Option<crate::simd::Float>, slot: u8) {
        use crate::simd::Float::*;
        let opcode = match op {
            None => 0x10,
            Some(Add) => 0x58,
            Some(Mul) => 0x59,
            Some(Sub) => 0x5c,
            Some(Div) => 0x5e,
            Some(Sqrt) => 0x51,
        };
        self.bytes(&[if bits == 64 { 0xf2 } else { 0xf3 }, 0x0f, opcode, 0x87]);
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
    }
    pub(super) fn unordered_compare(&mut self, bits: u8, slot: Option<u8>) {
        if bits == 64 {
            self.0.push(0x66);
        }
        if let Some(slot) = slot {
            self.bytes(&[0x0f, 0x2e, 0x87]);
            self.bytes(&(u32::from(slot) * 8).to_le_bytes());
        } else {
            self.bytes(&[0x0f, 0x2e, 0xc0]);
        }
    }
    pub(super) fn save_ordered_equal(&mut self, slot: u8) {
        self.bytes(&[0x0f, 0x94, 0xc0, 0x0f, 0x9b, 0xc1]); // SETE AL, SETNP CL
        self.bytes(&[0x20, 0xc8, 0x88, 0x87]); // AND AL,CL, MOV [RDI+slot],AL
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
    }
    pub(super) fn locked_pair(&mut self, bits: u8) {
        self.0.push(0xf0);
        if bits == 64 {
            self.0.push(0x48)
        }
        self.bytes(&[0x0f, 0xc7, 0x0e]);
    }
    pub(super) fn atomic_source(&mut self, kind: Atomic, bits: u8) {
        if !matches!(kind, Atomic::Swap) {
            self.0.push(0xf0)
        }
        self.operand_size(bits);
        let wide = u8::from(bits != 8);
        match kind {
            Atomic::Add => self.bytes(&[0x0f, 0xc0 | wide, 0x08]),
            Atomic::Swap => self.bytes(&[0x86 | wide, 0x08]),
            Atomic::Compare(_) => self.bytes(&[0x0f, 0xb0 | wide, 0x0a]),
            _ => unreachable!(),
        }
    }
    fn operand_size(&mut self, bits: u8) {
        match bits {
            16 => self.0.push(0x66),
            64 => self.0.push(0x48),
            _ => {}
        }
    }
    pub(super) fn zero_extend_accumulator(&mut self, bits: u8) {
        match bits {
            8 => self.bytes(&[0x0f, 0xb6, 0xc0]),
            16 => self.bytes(&[0x0f, 0xb7, 0xc0]),
            32 => self.bytes(&[0x89, 0xc0]),
            _ => {}
        }
    }
    pub(super) fn logic_candidate(&mut self, kind: Atomic) {
        let opcode = match kind {
            Atomic::And => 0x21,
            Atomic::Or => 0x09,
            Atomic::Xor => 0x31,
            _ => unreachable!(),
        };
        self.binary(opcode, 6, 1);
    }
    pub(super) fn locked_candidate(&mut self, bits: u8) {
        self.0.push(0xf0);
        if bits == 8 {
            self.0.push(0x40);
        }
        self.operand_size(bits);
        self.bytes(&[0x0f, 0xb0 | u8::from(bits != 8), 0x32]);
    }
    pub(super) fn retry_mismatch(&mut self, retry: usize) {
        let back = (self.0.len() + 2 - retry) as u8;
        self.bytes(&[0x75, back.wrapping_neg()])
    }
}

#[cfg(feature = "profile")]
mod instrumentation {
    use super::*;
    pub(crate) fn widen(code: &mut Vec<u8>, bytes: &[u8]) {
        match bytes {
            [cc @ 0x70..=0x7f, _] => code.extend([0x0f, cc + 16, 0, 0, 0, 0]),
            [0xeb, _] => code.extend([0xe9, 0, 0, 0, 0]),
            _ => code.extend_from_slice(bytes),
        }
    }

    pub(crate) fn relocate(code: &mut [u8], at: usize, target: usize) {
        let end = at + if code[at] == 0x0f { 6 } else { 5 };
        let disp = i32::try_from(target as i64 - end as i64).unwrap();
        code[end - 4..end].copy_from_slice(&disp.to_le_bytes());
    }

    pub(crate) fn probe(code: &mut Vec<u8>, address: usize) {
        code.extend([0x9c, 0x50, 0x48, 0xb8]); // PUSHFQ; PUSH RAX; MOVABS RAX,imm64
        code.extend(address.to_le_bytes());
        code.extend([0x48, 0xff, 0x00, 0x58, 0x9d]); // INC [RAX]; POP RAX; POPFQ
    }
}
#[cfg(feature = "profile")]
pub(crate) use instrumentation::*;

impl X86 {
    pub(super) fn population(&mut self, hardware: bool) {
        if hardware {
            self.bytes(&[0xf3, 0x48, 0x0f, 0xb8, 0xc0]);
            return;
        }
        self.bytes(&[0x31, 0xc9]); // XOR ECX,ECX
        let top = self.0.len();
        self.bytes(&[0x48, 0xd1, 0xe8, 0x83, 0xd1, 0]); // SHR RAX,1 and ADC ECX,0
        self.test_accumulator();
        self.retry_mismatch(top);
        self.mov(0, 1);
    }

    pub(super) fn crc(&mut self, bits: u8, castagnoli: bool, hardware: bool) {
        if hardware && castagnoli {
            if bits == 16 {
                self.0.push(0x66);
            }
            self.0.push(0xf2);
            if bits == 64 {
                self.0.push(0x48);
            }
            self.bytes(&[0x0f, 0x38, 0xf0 | u8::from(bits != 8), 0xc1]);
            return;
        }
        let polynomial = crate::ir::polynomial(castagnoli);
        for n in 0..bits / 8 {
            if n != 0 {
                self.bytes(&[0x48, 0xc1, 0xe9, 8]); // SHR RCX,8
            }
            self.bytes(&[0x30, 0xc8]); // XOR AL,CL
            for _ in 0..8 {
                self.bytes(&[0xd1, 0xe8, 0x73, 5, 0x35]); // SHR EAX,1 and skip XOR if CF is clear
                self.bytes(&polynomial.to_le_bytes());
            }
        }
    }
}

impl X86 {
    pub(super) fn not_equal_accumulator(&mut self) {
        self.bytes(&[0x0f, 0x95, 0xc0, 0x0f, 0xb6, 0xc0]); // SETNE AL, MOVZX EAX,AL
    }
}

impl X86 {
    /// BT r/m64,imm8 leaves the selected bit in carry.
    pub(super) fn test_bit(&mut self, slot: u8, bit: u8) {
        if let Some(r) = self.reg(Place::State(slot)) {
            self.bytes(&[0x48 | r >> 3, 0x0f, 0xba, 0xe0 | (r & 7)]);
        } else {
            self.bytes(&[0x48, 0x0f, 0xba, 0xa7]);
            self.bytes(&(u32::from(slot) * 8).to_le_bytes());
        }
        self.0.push(bit);
    }

    pub(super) fn flag_literal(&mut self, slot: u8, bit: u8) {
        self.bytes(&[0xc6, 0x87]);
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
        self.0.push(bit);
    }

    /// MOVK updates one 16-bit field. Rotate a pinned register to put
    /// the selected halfword in the low position for MOV r16,imm16.
    pub(super) fn insert_word(&mut self, slot: u8, bits: u8, shift: u8, value: u16) {
        if let Some(r) = self.reg(Place::State(slot)) {
            if shift != 0 {
                self.width_prefix(bits, 0, r);
                self.bytes(&[0xc1, 0xc8 | (r & 7), shift]);
            }
            self.0.push(0x66);
            if r >= 8 {
                self.0.push(0x41);
            }
            self.0.push(0xb8 | (r & 7));
            self.bytes(&value.to_le_bytes());
            if shift != 0 {
                self.width_prefix(bits, 0, r);
                self.bytes(&[0xc1, 0xc0 | (r & 7), shift]);
            } else if bits == 32 {
                self.width_prefix(32, r, r);
                self.bytes(&[0x89, 0xc0 | (r & 7) << 3 | (r & 7)]);
            }
        } else {
            let base = u32::from(slot) * 8;
            self.bytes(&[0x66, 0xc7, 0x87]);
            self.bytes(&(base + u32::from(shift / 8)).to_le_bytes());
            self.bytes(&value.to_le_bytes());
            if bits == 32 {
                self.bytes(&[0xc7, 0x87]);
                self.bytes(&(base + 4).to_le_bytes());
                self.bytes(&[0; 4]);
            }
        }
    }
}

impl X86 {
    /// Branch to the fallback NZCV literal when a CCMP or CCMN
    /// predicate is false. The four flag homes contain zero or one.
    pub(super) fn skip_unless_arm_condition(&mut self, condition: u8) -> Option<usize> {
        const JE: u8 = 4;
        const JNE: u8 = 5;
        const JBE: u8 = 6;
        let skip = match condition >> 1 {
            group @ 0..=3 => {
                let slot = [crate::Z, crate::C, crate::N, crate::V][usize::from(group)];
                assert!(self.immediate(7, Place::State(slot), 0, 32));
                JE
            }
            4 => {
                // C > Z is equivalent to C && !Z.
                self.materialize(0, Place::State(crate::C));
                self.binary_source(0x3b, 32, 0, Place::State(crate::Z));
                JBE
            }
            group @ (5 | 6) => {
                self.materialize(0, Place::State(crate::N));
                self.binary_source(0x33, 32, 0, Place::State(crate::V));
                if group == 6 {
                    self.binary_source(0x0b, 32, 0, Place::State(crate::Z));
                }
                JNE
            }
            _ => return None,
        };
        Some(self.assemble_condition(Some(skip ^ (condition & 1))))
    }
}

impl X86 {
    /// MOVD/MOVQ followed by PUNPCKLDQ/PUNPCKLQDQ assembles both
    /// values before the one potentially faulting guest store.
    pub(super) fn pack_pair(&mut self, bits: u8, first: u8, second: u8) {
        for (xmm, slot) in [(0, first), (1, second)] {
            self.0.push(0x66);
            if slot == 31 {
                self.bytes(&[0x0f, 0xef, 0xc0 | (xmm << 3) | xmm]);
            } else if let Some(r) = self.reg(Place::State(slot)) {
                self.width_prefix(bits, xmm, r);
                self.bytes(&[0x0f, 0x6e, 0xc0 | (xmm << 3) | (r & 7)]);
            } else {
                self.width_prefix(bits, xmm, 7);
                self.bytes(&[0x0f, 0x6e, 0x87 | (xmm << 3)]);
                self.bytes(&(u32::from(slot) * 8).to_le_bytes());
            }
        }
        self.bytes(&[0x66, 0x0f, if bits == 32 { 0x62 } else { 0x6c }, 0xc1]);
    }

    pub(super) fn store_pair(&mut self, bits: u8, base: u8, offset: i32) {
        self.0.push(if bits == 32 { 0x66 } else { 0xf3 });
        self.width_prefix(32, 0, base);
        self.bytes(&[
            0x0f,
            if bits == 32 { 0xd6 } else { 0x7f },
            0x80 | (base & 7),
        ]);
        if base & 7 == 4 {
            self.0.push(0x24);
        }
        self.bytes(&offset.to_le_bytes());
    }

    pub(super) fn clear_monitor(&mut self) {
        self.bytes(&[0x48, 0xc7, 0x87]);
        self.bytes(&(u32::from(crate::RESERVATION) * 8).to_le_bytes());
        self.bytes(&0u32.to_le_bytes());
    }
}
