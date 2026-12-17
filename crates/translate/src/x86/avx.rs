//! Decode VEX separately from the operations it selects. A lane-local
//! operation reuses the SSE expression twice, with independent inputs
//! and a single commit. No temporary register assignment is visible
//! to a fault on the upper half of a memory operand.

mod fma;
mod gather;
mod half;
mod lanes;
mod moves;
mod permute;
use super::*;
use crate::simd::{Packed, Vector};
use crate::{
    ir::{Instruction, Op},
    VECTOR,
};
use alloc::vec::Vec;

const UPPER: u8 = VECTOR + 32;
type Pair = [Value; 2];

fn pair(r: u8, high: bool) -> Pair {
    let base = if high { UPPER } else { VECTOR } + 2 * r;
    [Reg(base), Reg(base + 1)]
}

struct Vex {
    map: u8,
    prefix: u8,
    op: u8,
    input: u8,
    long: bool,
}

impl Reader<'_> {
    pub(super) fn vex(&mut self, lead: u8) -> Option<()> {
        if self.rex != 0 || self.word || self.repeat != 0 {
            return None;
        }
        let first = self.byte()?;
        let (map, control) = if lead == 0xc4 {
            let second = self.byte()?;
            self.rex = 0x40 | (!first >> 5) | ((second >> 4) & 8);
            (first & 31, second)
        } else {
            self.rex = 0x40 | ((!first >> 5) & 4);
            (1, first)
        };
        let mut v = Vex {
            map,
            prefix: control & 3,
            op: self.byte()?,
            input: (!control >> 3) & 15,
            long: control & 4 != 0,
        };
        // VEX.LIG scalar forms always use one 128-bit register.
        if matches!((map,v.prefix,v.op),(1,2|3,0x10|0x11|0x2a|0x2c|0x2d|0x51..=0x53|0x58..=0x5a|0x5c..=0x5f|0xc2)|(1,0|1,0x2e|0x2f)|(3,1,0xa|0xb))
        {
            v.long = false;
        }
        match (map, v.prefix, v.op) {
            (2, _, 0xf2..=0xf3 | 0xf5..=0xf7) | (3, 3, 0xf0) if !v.long => {
                self.bmi((map, v.prefix, v.op), v.input)
            }
            (1, 0, 0x77) if v.input == 0 => {
                let start = if v.long { VECTOR } else { UPPER };
                for slot in start..UPPER + 32 {
                    self.b.write(slot, Imm(0));
                }
                Some(())
            }
            (1, 0 | 1, 0x10 | 0x11 | 0x28 | 0x29 | 0x2b)
            | (1, 1 | 2, 0x6f | 0x7f)
            | (1, 1, 0xe7)
            | (2, 1, 0x2a)
                if v.input == 0 =>
            {
                self.vex_move(&v)
            }
            (1, 2 | 3, 0x10 | 0x11 | 0x2a) if !v.long => self.scalar_move(&v),
            (1, 0 | 1, 0x12 | 0x13 | 0x16 | 0x17) if !v.long => self.half_move(&v),
            (1, 3, 0x12) if v.input == 0 => self.duplicate(&v),
            (1, 1, 0x6e | 0x7e | 0xd6) | (1, 2, 0x7e) if v.input == 0 && !v.long => {
                self.integer_move(&v)
            }
            (1, 2 | 3, 0x2c | 0x2d) | (1, 0 | 1, 0x2e | 0x2f) if v.input == 0 && !v.long => {
                self.word = v.prefix == 1;
                self.repeat = [0, 0, 0xf3, 0xf2][v.prefix as usize];
                self.scalar(v.op)
            }
            (1, 1, 0xc4) | (3, 1, 0x20..=0x22) if !v.long => {
                let (dst, rm) = self.modrm(64)?;
                let control = self.byte()?;
                self.element(v.op, VECTOR + 2 * dst, rm, control, pair(v.input, false))?;
                self.b.write_vector(dst, true, [Imm(0); 2]);
                Some(())
            }
            (1, 1, 0xc5) if !v.long && v.input == 0 => self.word_lane(v.op),
            (3, 1, 0x14..=0x17 | 0x60..=0x63) if !v.long && v.input == 0 => {
                self.sse4(0x3a, v.op)?;
                if matches!(v.op, 0x60 | 0x62) {
                    self.b.write_vector(0, true, [Imm(0); 2]);
                }
                Some(())
            }
            (1, 3, 0xf0) if v.input == 0 => self.vex_move(&v),
            (1, 0, 0xae) if v.input == 0 && !v.long => {
                let (group, rm) = self.modrm(64)?;
                self.mxcsr_transfer(group & 7, rm)
            }
            (1, 1, 0xf7) if v.input == 0 && !v.long => {
                self.word = true;
                self.mask_move()
            }
            (3, 1, 0x06 | 0x18 | 0x19 | 0x38 | 0x39 | 0x46) => self.exchange_halves(&v),
            (3, 1, 0x00 | 0x01 | 0x04 | 0x05) | (2, 1, 0xc | 0xd | 0x16 | 0x36) => self.permute(&v),
            (3, 1, 0x02 | 0x4a..=0x4c) => self.blend(&v),
            (2, 1, 0x45..=0x47) => self.per_element_shift(&v),
            (2, 1, 0xe | 0xf | 0x17) if v.input == 0 => self.vex_test(&v),
            (1, 1, 0x71..=0x73) => self.immediate_shift(&v),
            (1, 1, 0xd1..=0xd3 | 0xe1 | 0xe2 | 0xf1..=0xf3) => self.shared_shift(&v),
            (1, 0..=2, 0x5b) | (1, 1..=3, 0xe6) | (1, 0 | 1, 0x5a) if v.input == 0 => {
                self.packed_convert(&v)
            }
            (2, 1, 0x20..=0x25 | 0x30..=0x35) if v.input == 0 => self.widen(&v),
            (1, 0 | 1, 0x50) | (1, 1, 0xd7) if v.input == 0 => self.vex_mask(&v),
            (2, 1, 0x18 | 0x19 | 0x1a | 0x5a | 0x58 | 0x59 | 0x78 | 0x79) if v.input == 0 => {
                self.broadcast(&v)
            }
            (2, 1, 0x13) | (3, 1, 0x1d) if v.input == 0 && self.rex & 8 == 0 => {
                self.half_precision(&v)
            }
            (2, 1, 0x2c..=0x2f) if self.rex & 8 == 0 => {
                self.masked_move(&v, if v.op & 1 == 0 { 32 } else { 64 })
            }
            (2, 1, 0x8c | 0x8e) => self.masked_move(&v, if self.rex & 8 == 0 { 32 } else { 64 }),
            (2, 1, 0x90..=0x93) => self.gather(&v),
            (2, 1, 0x96..=0x9f | 0xa6..=0xaf | 0xb6..=0xbf) => self.fused(&v),
            _ => self.lane_operation(&v),
        }
    }

    fn vex_move(&mut self, v: &Vex) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let stream = matches!(v.op, 0x2a | 0x2b | 0xe7);
        if (stream || v.op == 0xf0) && matches!(rm, Operand::Register(_)) {
            return None;
        }
        let load = matches!(v.op, 0x10 | 0x28 | 0x2a | 0x6f | 0xf0);
        let aligned = stream || matches!(v.op, 0x28 | 0x29) || v.prefix == 1 && v.op >= 0x6f;
        match rm {
            Operand::Register(n) => {
                let (to, from) = if load { (r, n) } else { (n, r) };
                let source = VECTOR + 2 * from;
                self.b.forms.borrow_mut().wide = Some((
                    Vector {
                        dst: VECTOR + 2 * to,
                        x: source,
                        y: source,
                        bits: 8,
                        op: Packed::Copy,
                    },
                    v.long,
                ));
                self.b.write_vector(to, false, pair(from, false));
                self.b.write_vector(
                    to,
                    true,
                    if v.long {
                        pair(from, true)
                    } else {
                        [Imm(0); 2]
                    },
                );
            }
            _ => {
                let mut addr = self.addr(rm, true)?;
                if aligned {
                    addr = self.aligned_to(addr, if v.long { 5 } else { 4 });
                }
                if !v.long {
                    self.b.transfer(addr, VECTOR + 2 * r, load);
                    if load {
                        self.b.write_vector(r, true, [Imm(0); 2]);
                    }
                } else if load {
                    for high in [false, true] {
                        let value = self.b.load_lane(addr, high);
                        self.b.write_vector(r, high, value);
                    }
                } else {
                    if !aligned {
                        self.b.probe_split(addr, self.b.alu(Add, addr, Imm(31)));
                    }
                    self.b.transfer(addr, VECTOR + 2 * r, false);
                    self.b
                        .transfer(self.b.alu(Add, addr, Imm(16)), UPPER + 2 * r, false);
                }
            }
        }
        Some(())
    }

    fn lane_operation(&mut self, v: &Vex) -> Option<()> {
        let (map, p, op) = (v.map, v.prefix, v.op);
        let scalar = match (map, p, op) {
            (1, 0 | 1, 0xc2) => 0,
            (1, 2 | 3, 0xc2) => {
                if p == 2 {
                    32
                } else {
                    64
                }
            }
            (1, 2 | 3, 0x51 | 0x58 | 0x59 | 0x5a | 0x5c..=0x5f) => {
                if p == 2 {
                    32
                } else {
                    64
                }
            }
            (1, 2, 0x52 | 0x53) => 32,
            (3, 1, 0x0a | 0x0b) => {
                if op == 0x0a {
                    32
                } else {
                    64
                }
            }
            (1, 0 | 1, 0x14 | 0x15 | 0x51 | 0x54..=0x59 | 0x5c..=0x5f | 0xc6)
            | (1, 0, 0x52 | 0x53)
            | (1, 2, 0x12 | 0x16)
            | (1, 1 | 3, 0x7c | 0x7d | 0xd0)
            | (1, 1..=3, 0x70)
            | (
                1,
                1,
                0x60..=0x6d
                | 0x74..=0x76
                | 0xd4
                | 0xd5
                | 0xd8..=0xdf
                | 0xe0
                | 0xe3..=0xe5
                | 0xe8..=0xef
                | 0xf4..=0xf6
                | 0xf8..=0xfe,
            )
            | (2, 1, 0..=0x0b | 0x1c..=0x1e | 0x28 | 0x29 | 0x2b | 0x37..=0x40)
            | (3, 1, 8 | 9 | 0x0c..=0x0f | 0x40 | 0x42) => 0,
            (2, 1, 0x41 | 0xdb..=0xdf) | (3, 1, 0x41 | 0x44 | 0xdf) if !v.long => 0,
            _ => return None,
        };
        let unary = scalar == 0
            && matches!(
                (map, op),
                (1, 0x12 | 0x16 | 0x51..=0x53 | 0x70)
                    | (2, 0x1c..=0x1e | 0x41 | 0xdb)
                    | (3, 8 | 9 | 0xdf)
            );
        if scalar != 0 && v.long || unary && v.input != 0 {
            return None;
        }
        let (dst, rm) = self.modrm(64)?;
        let immediate = if map == 3 || map == 1 && matches!(op, 0xc2 | 0xc6 | 0x70) {
            self.byte()?
        } else {
            0
        };
        let addr = self.addr(rm, true);
        // Fetch the entire source before any arithmetic can affect
        // sticky status. Scalar sources use their exact operand width.
        let mut source = [[Imm(0); 2]; 2];
        for high in [false, true].into_iter().take(1 + usize::from(v.long)) {
            source[usize::from(high)] = match rm {
                Operand::Register(n) => pair(n, high),
                _ if scalar != 0 => [self.b.load(addr?, scalar), Imm(0)],
                _ => self.b.load_lane(addr?, high),
            };
        }
        let lane = v.expression(self.b, immediate)?;
        if let (Some(mut vector), Operand::Register(y)) = (lane.forms.vector, rm) {
            // The AES, SHA and polynomial emitters have implicit
            // operands or scratch requirements of their own.
            if !matches!(
                vector.op,
                Packed::Aes(_) | Packed::Sha(_) | Packed::Carryless(_)
            ) {
                let input = |slot| VECTOR + 2 * if slot == VECTOR { v.input } else { y };
                vector.dst = VECTOR + 2 * dst;
                vector.x = input(vector.x);
                vector.y = input(vector.y);
                self.b.forms.borrow_mut().wide = Some((vector, v.long));
            }
        }
        for high in [false, true] {
            let value = if high && !v.long {
                [Imm(0); 2]
            } else {
                let control = match (map, p, op) {
                    (1, 1, 0xc6) | (3, 1, 0x0d) => immediate >> 2,
                    (3, 1, 0x0c) => immediate >> 4,
                    (3, 1, 0x42) => immediate >> 3,
                    _ => immediate,
                };
                let upper;
                let expression = if high && control != immediate {
                    upper = v.expression(self.b, control)?;
                    &upper
                } else {
                    &lane
                };
                self.b
                    .apply_lane(expression, pair(v.input, high), source[usize::from(high)])?
            };
            self.b.write_vector(dst, high, value);
        }
        Some(())
    }
}

impl Vex {
    fn expression(&self, parent: &Builder, control: u8) -> Option<Instruction> {
        // XMM0 and XMM1 are formal parameters, independent even if the
        // actual operands alias. This is the register spelling of the
        // equivalent legacy instruction, including its immediate.
        self.register_form(parent, 0xc1, control)
    }
    fn register_form(&self, parent: &Builder, modrm: u8, control: u8) -> Option<Instruction> {
        let bytes = [
            if self.map == 2 { 0x38 } else { 0x3a },
            self.op,
            modrm,
            control,
        ];
        let mut lane = Builder::new(crate::Arch::X86);
        lane.native_sse = parent.native_sse;
        let mut reader = Reader {
            b: &lane,
            pc: 0,
            pos: usize::from(self.map == 1),
            bytes: &bytes,
            rex: 0,
            word: self.prefix == 1,
            repeat: [0, 0, 0xf3, 0xf2][self.prefix as usize],
            segment: None,
            short_addr: false,
            lock: false,
        };
        if self.map == 1 && self.op == 0xc2 {
            reader.pos += 1;
            reader.float_selection(self.op, true)?;
        } else {
            reader.escape()?;
        }
        Some(lane.finish(0))
    }
}

impl Builder {
    fn write_vector(&self, r: u8, high: bool, value: Pair) {
        let base = if high { UPPER } else { VECTOR } + 2 * r;
        self.write(base, value[0]);
        self.write(base + 1, value[1]);
    }
    fn load_lane(&self, addr: Value, high: bool) -> Pair {
        [0, 8].map(|d| self.load(self.alu(Add, addr, Imm(d + 16 * u64::from(high))), 64))
    }
    fn apply_lane(&self, i: &Instruction, x: Pair, y: Pair) -> Option<Pair> {
        let mut temps = Vec::with_capacity(i.steps.len());
        let map = |value, temps: &[Value]| match value {
            Imm(_) | Address(_) => Some(value),
            Temp(t) => temps.get(t).copied(),
            Reg(crate::MXCSR) => Some(value),
            Reg(r) => [x[0], x[1], y[0], y[1]]
                .get(usize::from(r.checked_sub(VECTOR)?))
                .copied(),
        };
        for step in &i.steps {
            if !matches!(
                step.op,
                Op::Compute(_)
                    | Op::Sse(..)
                    | Op::Float(..)
                    | Op::SignedFloat(_)
                    | Op::ReadMxcsr
                    | Op::WriteMxcsr
            ) {
                return None;
            }
            let [a, b] = step.args;
            temps.push(self.step(step.op, map(a, &temps)?, map(b, &temps)?));
        }
        let mut result = x;
        for &(slot, value) in &i.writes {
            *result.get_mut(usize::from(slot.checked_sub(VECTOR)?))? = map(value, &temps)?;
        }
        Some(result)
    }
}
