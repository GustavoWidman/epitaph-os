//! System V AMD64. RDI points to state. RAX and RCX are the operands,
//! RDX holds the upper half of wide products.

mod division;
mod shifted;
mod vector;

use super::{Machine, Op, Place};
use crate::ir::{Alu, Alu::*, Arithmetic, Atomic, Instruction, Value};
use crate::{registers, Arch};
use alloc::vec::Vec;

#[derive(Default)]
pub(super) struct X86(Vec<u8>, Option<usize>, [Option<u8>; 2]);

impl X86 {
    pub(super) fn new(nodes: &[super::Node]) -> Self {
        let mut counts = [0usize; 32];
        for node in nodes {
            // Call continuations can re-enter after another unit has
            // reused the locals. Wide arithmetic needs RDX and atomics
            // also need RSI, which normally hold the temporaries.
            if matches!(node.exit, crate::Exit::Call(_)) {
                return Self::default();
            }
            for i in &node.instructions {
                let mut read = |v| {
                    if let Value::Reg(r @ 0..=31) = v {
                        counts[r as usize] += 1
                    }
                };
                for s in i.steps.iter().filter(|s| s.live) {
                    if matches!(
                        s.op,
                        Op::Atomic(..) | Op::ComparePair(_) | Op::Compute(High | SignedHigh | Div)
                    ) {
                        return Self::default();
                    }
                    for v in s.args {
                        read(v)
                    }
                }
                for &(r, v) in &i.writes {
                    read(Value::Reg(r));
                    read(v)
                }
                if let Some(op) = i.arithmetic.filter(|a| a.live != 0) {
                    for v in op.args {
                        read(v)
                    }
                    if let Some(r) = op.dst {
                        read(Value::Reg(r))
                    }
                }
            }
        }
        for &(slot, _) in registers(Arch::X86) {
            counts[slot as usize] = 0;
        }
        let mut x = Self::default();
        for slot in &mut x.2 {
            let (r, &score) = counts.iter().enumerate().max_by_key(|&(_, n)| n).unwrap();
            if score < 4 {
                break;
            }
            *slot = Some(r as u8);
            counts[r] = 0;
        }
        x
    }
    fn movdqu(&mut self, load: bool, xmm: u8, slot: u8) {
        self.bytes(&[
            0xf3,
            0x0f,
            if load { 0x6f } else { 0x7f },
            0x87 | (xmm << 3),
        ]);
        self.bytes(&(u32::from(slot) * 8).to_le_bytes());
    }
    fn sse2(&mut self, v: crate::simd::Vector) {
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
    fn save_flags(&mut self, op: Arithmetic) {
        // Each flag home holds a canonical zero or one, so SETcc only
        // needs to update the low byte. The stores preserve RFLAGS.
        for (slot, cc) in [
            (crate::C, if op.op == Sub { 3 } else { 2 }),
            (crate::Z, 4),
            (crate::N, 8),
            (crate::V, 0),
        ] {
            if op.live & (1 << slot) != 0 {
                self.bytes(&[0x0f, 0x90 | cc, 0x87]);
                self.bytes(&(u32::from(slot) * 8).to_le_bytes())
            }
        }
    }

    // A load on a loop back edge must leave RFLAGS intact even while
    // forming its address. Restrict this path to MOV and indexed MOV.
    fn loop_load(&mut self, i: &Instruction) -> bool {
        let &[(dst, Value::Temp(t))] = i.writes.as_slice() else {
            return false;
        };
        if dst >= 32
            || i.steps
                .iter()
                .enumerate()
                .any(|(n, s)| n != t && s.live && !matches!(s.op, Op::Compute(_)))
        {
            return false;
        }
        let Op::Load(bits, 0) = i.steps[t].op else {
            return false;
        };
        let addr = i.steps[t].args[0];
        if let Value::Reg(base @ 0..=31) = addr {
            let b = self.input(base, 0);
            let target = Place::State(dst);
            self.load(bits, self.reg(target).unwrap_or(0), b, None, 0);
            if self.reg(target).is_none() {
                self.write(target)
            }
            true
        } else {
            self.indexed_load(i, dst, bits, addr)
        }
    }
    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes)
    }
    fn reg(&self, from: Place) -> Option<u8> {
        match from {
            Place::Register(r) => Some(r),
            Place::State(g) if self.1.is_some() => registers(Arch::X86)
                .iter()
                .find(|p| p.0 == g)
                .map(|p| p.1)
                .or_else(|| {
                    self.2
                        .iter()
                        .position(|r| *r == Some(g))
                        .map(|i| 10 + i as u8)
                }),
            _ => None,
        }
    }
    // A scalar load can use a pinned base and index even when the
    // destination still lives in State. RAX and RCX are scratch.
    fn load(&mut self, bits: u8, dst: u8, base: u8, index: Option<(u8, u8)>, offset: i32) {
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
    fn input(&mut self, slot: u8, scratch: u8) -> u8 {
        let place = Place::State(slot);
        self.reg(place).unwrap_or_else(|| {
            self.materialize(scratch, place);
            scratch
        })
    }
    fn indexed_load(&mut self, i: &Instruction, dst: u8, bits: u8, address: Value) -> bool {
        use Value::*;
        let Temp(t) = address else { return false };
        let address = &i.steps[t];
        let (Op::Compute(Add), [Reg(base), offset]) = (address.op, address.args) else {
            return false;
        };
        let (index, disp) = match offset {
            Imm(k) => {
                let Ok(d) = i32::try_from(k as i64) else {
                    return false;
                };
                (None, d)
            }
            Reg(r) => (Some((0, r)), 0),
            Temp(t) => {
                let step = &i.steps[t];
                let (Op::Compute(Shl), [Reg(r), Imm(s @ 1..=3)]) = (step.op, step.args) else {
                    return false;
                };
                (Some((s as u8, r)), 0)
            }
        };
        let b = self.input(base, 0);
        let x = index.map(|(s, r)| (s, self.input(r, 1)));
        let target = Place::State(dst);
        self.load(bits, self.reg(target).unwrap_or(0), b, x, disp);
        if self.reg(target).is_none() {
            self.write(target)
        }
        true
    }
    // IMUL and ADD can both consume a state slot as a memory operand.
    // Truncation to a W register is implicit in their 32-bit form.
    fn accumulate(&mut self, i: &Instruction, dst: u8, mut result: usize) -> bool {
        use Value::*;
        let mut wide = true;
        let s = &i.steps[result];
        if let (Op::Compute(And), [Temp(t), Imm(0xffff_ffff)]) = (s.op, s.args) {
            result = t;
            wide = false;
        }
        let add = &i.steps[result];
        let (Op::Compute(Add), [Reg(acc), Temp(t)]) = (add.op, add.args) else {
            return false;
        };
        let mul = &i.steps[t];
        let (Op::Compute(Mul), [Reg(a), Reg(b)]) = (mul.op, mul.args) else {
            return false;
        };
        self.materialize(0, Place::State(a));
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
        self.write(Place::State(dst));
        true
    }
    /// Group one with a sign-extended immediate, on a register or its
    /// state home. A 32-bit memory destination cannot zero the high half.
    fn immediate(&mut self, group: u8, dst: Place, k: u64, bits: u8) -> bool {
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
    fn push(&mut self, r: u8) {
        if r >= 8 {
            self.0.push(0x41)
        }
        self.0.push(0x50 | (r & 7))
    }
    fn pop(&mut self, r: u8) {
        if r >= 8 {
            self.0.push(0x41)
        }
        self.0.push(0x58 | (r & 7))
    }
    fn jump_equal(&mut self, equal: bool) -> usize {
        self.0.push(if equal { 0x74 } else { 0x75 });
        let field = self.0.len();
        self.0.push(0);
        field
    }
    fn bind_short(&mut self, field: usize) {
        let displacement = i8::try_from(self.0.len() - field - 1).unwrap();
        self.0[field] = displacement as u8;
    }
    fn return_pop(&mut self, n: u16) {
        if n == 0 {
            self.0.push(0xc3)
        } else {
            self.0.push(0xc2);
            self.bytes(&n.to_le_bytes());
        }
    }
    fn call_relative(&mut self) -> usize {
        let at = self.0.len();
        self.bytes(&[0xe8, 0, 0, 0, 0]);
        at
    }
    fn binary(&mut self, opcode: u8, dst: u8, src: u8) {
        self.bytes(&[
            0x48 | dst >> 3 | (src >> 3) << 2,
            opcode,
            0xc0 | (src & 7) << 3 | (dst & 7),
        ]);
    }
    fn mov(&mut self, dst: u8, src: u8) {
        if dst != src {
            self.binary(0x89, dst, src)
        }
    }
    fn materialize(&mut self, dst: u8, from: Place) {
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
    fn memory(&mut self, opcode: u8, reg: u8, place: Place) {
        if let (Some(_), Place::State(slot)) = (self.1, place) {
            if let Some(&(_, host)) = registers(Arch::X86).iter().find(|&&(g, _)| g == slot) {
                self.bytes(&[0x48 | (host >> 3), opcode, 0xc0 | (reg << 3) | (host & 7)]);
                return;
            }
        }
        self.raw_memory(opcode, reg, place)
    }
    fn raw_memory(&mut self, opcode: u8, reg: u8, place: Place) {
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
}
impl Machine for X86 {
    fn loop_body(
        &mut self,
        node: &super::Node,
        features: crate::Features,
        sites: &mut Vec<crate::Site>,
    ) -> bool {
        use crate::{FlagSource, Site};
        let [body @ .., cmp, branch] = node.instructions.as_slice() else {
            return false;
        };
        let (Some(cc), Some(op)) = (branch.condition, cmp.arithmetic) else {
            return false;
        };
        let [Value::Reg(r @ 0..=31), Value::Imm(k)] = op.args else {
            return false;
        };
        if op.op != Sub
            || op.dst.is_some()
            || op.live == 0
            || (op.bits == 64 && i32::try_from(k as i64).is_err())
        {
            return false;
        }
        // Only faults may observe the previous comparison before the
        // loop computes a new one. Reject partial writes and early exits.
        if body.iter().any(|i| {
            i.arithmetic.is_some()
                || i.condition.is_some()
                || i.writes
                    .iter()
                    .any(|&(s, _)| (crate::C..=crate::A).contains(&s))
                || i.steps.iter().filter(|s| s.live).any(|s| {
                    !matches!(s.op, Op::Compute(_) | Op::Load(..))
                        || s.args
                            .iter()
                            .any(|v| matches!(v, Value::Reg(crate::C..=crate::A)))
                })
        }) {
            return false;
        }
        let end = body
            .iter()
            .rposition(|i| {
                i.steps
                    .iter()
                    .any(|s| s.live && matches!(s.op, Op::Load(..)))
            })
            .map_or(0, |n| n + 1);
        let (loads, rest) = body.split_at(end);
        let start = self.0.len();
        let first = sites.len();
        for i in loads {
            sites.push(Site {
                pc: i.pc,
                offset: self.0.len(),
                flags: FlagSource::Inverted,
            });
            if !self.loop_load(i) {
                self.0.truncate(start);
                sites.truncate(first);
                return false;
            }
        }
        // The first iteration has incoming flags in State. Give its loads
        // distinct fault PCs from the same loads after the back edge.
        let mut back = start;
        if !loads.is_empty() {
            let len = self.0.len() - start;
            let skip = self.jump(false);
            back = self.0.len();
            self.0.extend_from_within(start..start + len);
            for n in first..first + loads.len() {
                let site = sites[n];
                sites.push(Site {
                    offset: back + (site.offset - start),
                    flags: FlagSource::ArmCompare,
                    ..site
                });
            }
            self.patch(skip, self.0.len());
        }
        super::body(self, features, rest, sites, false);
        sites.push(Site {
            pc: cmp.pc,
            offset: self.0.len(),
            flags: FlagSource::Inverted,
        });
        assert!(self.immediate(7, Place::State(r), k, op.bits));
        sites.push(Site {
            pc: branch.pc,
            offset: self.0.len(),
            flags: FlagSource::ArmCompare,
        });
        let jump = self.condition(Some(cc));
        self.patch(jump, back);
        self.save_flags(op);
        true
    }
    fn cache(&mut self, load: bool) {
        for (n, r) in self.2.into_iter().enumerate() {
            if let Some(r) = r {
                self.raw_memory(
                    if load { 0x8b } else { 0x89 },
                    10 + n as u8,
                    Place::State(r),
                );
            }
        }
    }
    fn locals(&self) -> [Option<u8>; 2] {
        self.2
    }
    fn temps(&self) -> &'static [u8] {
        if self.2[0].is_some() {
            &[2, 6]
        } else if self.1.is_some() {
            &[10, 11]
        } else {
            &[8, 9, 10, 11]
        }
    }
    fn code(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
    fn frame(&mut self, size: usize, enter: bool) {
        if size != 0 {
            // LEA preserves flags from the last operation for Jcc.
            self.bytes(&[0x48, 0x8d, 0xa4, 0x24]);
            let disp = if enter { -(size as i32) } else { size as i32 };
            self.bytes(&disp.to_le_bytes());
        }
    }
    fn enter(&mut self) {
        const SAVED: [u8; 6] = [3, 5, 12, 13, 14, 15];
        for r in SAVED {
            self.push(r)
        }
        self.push(6);
        self.mov(15, 4);
        for &(slot, r) in registers(Arch::X86) {
            self.raw_memory(0x8b, r, Place::State(slot))
        }
        let start = self.jump(false);
        self.1 = Some(self.0.len());
        self.mov(4, 15);
        self.pop(6);
        for &(slot, r) in registers(Arch::X86) {
            self.raw_memory(0x89, r, Place::State(slot))
        }
        for r in SAVED.into_iter().rev() {
            self.pop(r)
        }
        self.return_pop(0);
        self.patch(start, self.0.len());
    }
    fn call(&mut self, next: u64) -> usize {
        self.mov(0, 15);
        self.binary(0x29, 0, 4); // SUB RAX,RSP
        self.bytes(&[0xa9, 0, 0x10, 0, 0]); // TEST EAX,4096
        let room = self.jump_equal(true);
        self.mov(4, 15);
        self.bind_short(room);
        self.materialize(0, Place::Immediate(next));
        self.push(0);
        self.call_relative()
    }
    fn matched_return(&mut self) {
        self.memory(0x8b, 0, Place::State(crate::PC));
        self.binary(0x39, 4, 15); // CMP RSP,R15
        let empty = self.jump_equal(true);
        self.bytes(&[0x48, 0x39, 0x44, 0x24, 8]); // CMP [RSP+8],RAX
        let miss = self.jump_equal(false);
        self.return_pop(8);
        self.bind_short(miss);
        self.mov(4, 15);
        self.bind_short(empty);
    }
    fn divide(&mut self, div: crate::Division) -> Vec<usize> {
        self.integer_division(div)
    }
    fn indirect(&mut self) {
        self.memory(0x8b, 0, Place::State(crate::PC));
        self.mov(1, 0);
        self.bytes(&[0x48, 0xc1, 0xe1, 2]); // SHL RCX,2
        self.bytes(&[0x81, 0xe1, 0xf0, 0xff, 0, 0]); // AND ECX,0xfff0
        self.bytes(&[0x49, 0x8b, 0x17]); // MOV RDX,[R15]
        self.bytes(&[0x48, 0x39, 0x04, 0x0a]); // CMP [RDX+RCX],RAX
        let miss = self.jump_equal(false);
        self.bytes(&[0x48, 0x83, 0x7c, 0x0a, 8, 0]); // CMP [RDX+RCX+8],0
        let empty = self.jump_equal(true);
        self.bytes(&[0xff, 0x64, 0x0a, 8]); // JMP [RDX+RCX+8]
        self.bind_short(empty);
        self.bind_short(miss)
    }
    fn leave(&mut self, token: usize) {
        if let Some(epilogue) = self.1 {
            self.read(false, Place::Immediate(token as u64));
            let at = self.jump(false);
            self.patch(at, epilogue);
        } else {
            self.return_pop(0)
        }
    }
    fn arithmetic(&mut self, op: Arithmetic, [a, b]: [Place; 2], _: crate::FlagSource) {
        let compare = matches!((op.op,op.dst,b),(Sub,None,Place::Immediate(k)) if self.immediate(7,a,k,op.bits));
        if !compare {
            self.materialize(0, a);
            self.materialize(1, b);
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
            if let Some(dst) = op.dst {
                self.write(Place::State(dst));
            }
        }
        self.save_flags(op)
    }
    fn condition(&mut self, code: Option<u8>) -> usize {
        let Some(cc) = code else {
            return self.jump(true);
        };
        let at = self.0.len();
        self.bytes(&[0x0f, 0x80 | cc, 0, 0, 0, 0]);
        at
    }
    fn jump(&mut self, conditional: bool) -> usize {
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
    fn patch(&mut self, at: usize, to: usize) {
        let end = at + if self.0[at] == 0x0f { 6 } else { 5 };
        let distance = i32::try_from(to as i64 - end as i64).unwrap();
        self.0[end - 4..end].copy_from_slice(&distance.to_le_bytes());
    }
    fn read(&mut self, second: bool, from: Place) {
        self.materialize(u8::from(second), from)
    }
    fn write(&mut self, to: Place) {
        if let Some(r) = self.reg(to) {
            self.mov(r, 0)
        } else {
            self.raw_memory(0x89, 0, to)
        }
    }
    fn copy(&mut self, from: Place, to: Place) {
        if from == to {
            return;
        }
        if let Some(dst) = self.reg(to) {
            self.materialize(dst, from)
        } else if let Some(src) = self.reg(from) {
            self.raw_memory(0x89, src, to)
        } else {
            self.read(false, from);
            self.write(to)
        }
    }
    fn numeric(&mut self, scalar: crate::simd::Scalar) -> Option<usize> {
        self.scalar_number(scalar)
    }
    fn specialized(&self, i: &crate::ir::Instruction) -> bool {
        self.1.is_some()
            && (i.vector.is_some()
                || (i.shifted.is_some() && i.arithmetic.is_none_or(|a| a.live != 0)))
    }
    fn instruction(&mut self, i: &Instruction, _: crate::Features) -> bool {
        if self.specialized(i) {
            if let Some(op) = i.shifted {
                self.shifted(op, i);
                return true;
            }
            if !i.writes.is_empty() {
                self.sse2(i.vector.unwrap())
            }
            return true;
        }
        let &[(dst, Value::Temp(t))] = i.writes.as_slice() else {
            return false;
        };
        if dst >= 32
            || self.1.is_none()
            || i.steps
                .iter()
                .enumerate()
                .any(|(id, s)| s.live && id != t && !matches!(s.op, Op::Compute(_)))
        {
            return false;
        }
        if let (Op::Compute(how @ (Add | Sub)), [Value::Reg(r), Value::Imm(k)]) =
            (i.steps[t].op, i.steps[t].args)
        {
            if r == dst && self.immediate(if how == Add { 0 } else { 5 }, Place::State(dst), k, 64)
            {
                return true;
            }
        }
        match i.steps[t].op {
            Op::Load(bits, 0) => self.indexed_load(i, dst, bits, i.steps[t].args[0]),
            Op::Compute(And | Add) => self.accumulate(i, dst, t),
            _ => false,
        }
    }
    fn select(&mut self, op: Op, args: [Place; 2], out: Place, _: crate::Features) -> bool {
        if let Op::Load(bits, 0) = op {
            if let Some(a) = self.reg(args[0]) {
                self.load(bits, self.reg(out).unwrap_or(0), a, None, 0);
                if self.reg(out).is_none() {
                    self.write(out)
                }
                return true;
            }
        }
        let Op::Compute(alu) = op else { return false };
        let [a, b] = args;
        let Some(dst) = self.reg(out) else {
            return false;
        };
        let move_lhs = self.reg(a) != Some(dst);
        // A last-use temporary can occupy either operand. Copying the
        // left input over the right one would lose its original value.
        if move_lhs && self.reg(b) == Some(dst) {
            return false;
        }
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
    fn apply(&mut self, op: Op, _: crate::Features) {
        match op {
            Op::SignedFloat(bits) => {
                self.bytes(&[if bits == 64 { 0xf2 } else { 0xf3 }, 0x48, 0x0f, 0x2a, 0xc0]);
                self.bytes(&[0x66, if bits == 64 { 0x48 } else { 0x40 }, 0x0f, 0x7e, 0xc0])
            }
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
            Op::Transfer { load, slot } => self.transfer_vector(slot, load),
            Op::Fence => self.bytes(&[0x0f, 0xae, 0xf0]),
            Op::ComparePair(bits) => self.compare_pair(bits),
            Op::Atomic(bits, kind) => self.atomic(kind, bits),
            Op::SkipZero(_) => unreachable!(),
            Op::Compute(alu) => self.bytes(match alu {
                AddShift(_) => unreachable!(),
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
            Op::Load(_, 1.. | ..=-1) | Op::Store(_, 1.. | ..=-1) => unreachable!(),
            Op::Load(bits, 0) => self.bytes(match bits {
                8 => &[0x0f, 0xb6, 0],
                16 => &[0x0f, 0xb7, 0],
                32 => &[0x8b, 0],
                64 => &[0x48, 0x8b, 0],
                _ => unreachable!(),
            }),
            Op::Store(bits, 0) => self.bytes(match bits {
                8 => &[0x88, 8],
                16 => &[0x66, 0x89, 8],
                32 => &[0x89, 8],
                64 => &[0x48, 0x89, 8],
                _ => unreachable!(),
            }),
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
    fn compare_pair(&mut self, bits: u8) {
        self.mov(6, 0); // Keep the effective address in RSI.
        self.push(3);
        for r in [0, 1, 2, 3] {
            self.materialize(r, Place::State(r));
        }
        self.0.push(0xf0);
        if bits == 64 {
            self.0.push(0x48)
        }
        self.bytes(&[0x0f, 0xc7, 0x0e]);
        self.pop(3);
        self.memory(0x89, 0, Place::State(0));
        self.memory(0x89, 2, Place::State(2));
        self.bytes(&[0x0f, 0x94, 0x87]);
        self.bytes(&(u32::from(crate::Z) * 8).to_le_bytes())
    }
    fn atomic(&mut self, kind: Atomic, bits: u8) {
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

pub(super) fn direct(from: usize, to: Option<usize>) -> Option<Vec<u8>> {
    let disp = i32::try_from(to.map_or(0, |addr| addr as i128 - from as i128 - 5)).ok()?;
    let mut code = Vec::from([0xe9]);
    code.extend(disp.to_le_bytes());
    Some(code)
}

pub(crate) fn arm_condition(op: Alu, code: u8) -> Option<u8> {
    let base = match code >> 1 {
        0 => 4,
        1 if op == Sub => 3,
        1 => 2,
        2 => 8,
        3 => 0,
        4 if op == Sub => 7,
        5 => 13,
        6 => 15,
        _ => return None,
    };
    Some(base ^ (code & 1))
}

#[cfg(feature = "profile")]
mod probes;
#[cfg(feature = "profile")]
pub(super) use probes::*;
