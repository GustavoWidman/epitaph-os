//! MMX accesses physical x87 registers, independently of the stack top.
//! Use the same integer lane operations as SSE2. Changes to tags and
//! the destination happen only after any guest memory access succeeded.

use super::{Action, Reader, CONTROL, X87};
use crate::ir::{Alu::*, Value, Value::*};
use crate::x86::Operand;

impl Reader<'_> {
    pub(in crate::x86) fn physical(&self, n: u8) -> Value {
        let b = self.b;
        let top = b.low(b.alu(Shr, Reg(CONTROL), Imm(27)), 3);
        let mut value = Reg(crate::X87 + n);
        for index in 1..8 {
            let source = Reg(crate::X87 + ((n + 8 - index) & 7));
            value = b.select(b.alu(Eq, top, Imm(index.into())), source, value);
        }
        value
    }

    pub(in crate::x86) fn mmx_lanes(&mut self, op: u8) -> Option<()> {
        use crate::VECTOR;
        let (r, rm) = self.modrm(64)?;
        let b = self.b;
        let dst = r & 7;
        let mut result = None;
        match op {
            0x70 => {
                let control = self.byte()?;
                let source = match rm {
                    Operand::Register(n) => self.physical(n & 7),
                    _ => self.get(rm, 64),
                };
                let mut out = Imm(0);
                for i in 0..4 {
                    let index = (control >> (2 * i)) & 3;
                    let lane = b.element_at([source, Imm(0)], index, 16);
                    out = b.alu(Or, out, b.alu(Shl, lane, Imm(16 * i)));
                }
                result = Some(out);
            }
            0xc4 => {
                let at = (self.byte()? & 3) * 16;
                let mask = Imm(!(0xffff << at));
                result = Some(b.alu(
                    Or,
                    b.alu(And, self.physical(dst), mask),
                    b.alu(Shl, self.get(rm, 16), Imm(at.into())),
                ));
            }
            _ => {
                let Operand::Register(n) = rm else {
                    return None;
                };
                let src = self.physical(n & 7);
                match op {
                    0xc5 => b.write(r, b.element_at([src, Imm(0)], self.byte()? & 3, 16)),
                    0xd7 => {
                        let mut mask = Imm(0);
                        for i in 0..8 {
                            mask =
                                b.alu(Or, mask, b.alu(Shl, b.bit(src, 8 * i + 7), Imm(i.into())));
                        }
                        b.write(r, mask);
                    }
                    0xd6 if self.repeat == 0xf3 => {
                        b.write(VECTOR + 2 * r, src);
                        b.write(VECTOR + 2 * r + 1, Imm(0));
                    }
                    0xd6 if self.repeat == 0xf2 => result = Some(Reg(VECTOR + 2 * n)),
                    _ => return None,
                }
            }
        }
        self.finish_mmx(dst, result);
        Some(())
    }

    pub(in crate::x86) fn mmx(&mut self, op: u8) -> Option<()> {
        let b = self.b;
        if op == 0x77 {
            b.jump(Imm(self.next()), crate::Exit::X87(X87(Action::Empty)));
            return Some(());
        }
        let (group, rm) = self.modrm(64)?;
        let mut dest = group & 7;
        let bits = if self.rex & 8 != 0 { 64 } else { 32 };
        let value = match op {
            0x6e => Some(self.get(rm, bits)),
            0x7e => {
                self.put(rm, bits, self.physical(dest));
                None
            }
            0x7f => {
                let src = self.physical(dest);
                if let Operand::Register(r) = rm {
                    dest = r & 7;
                    Some(src)
                } else {
                    self.put(rm, 64, src);
                    None
                }
            }
            0x71..=0x73 => {
                let Operand::Register(r) = rm else {
                    return None;
                };
                let kind = match dest {
                    2 => Shr,
                    4 if op != 0x73 => Sar,
                    6 => Shl,
                    _ => return None,
                };
                dest = r & 7;
                let count = self.byte()?;
                Some(b.shift_lanes(kind, 16 << (op - 0x71), self.physical(dest), count))
            }
            _ => {
                let y = match rm {
                    Operand::Register(r) => self.physical(r & 7),
                    _ => self.get(rm, if matches!(op, 0x60..=0x62) { 32 } else { 64 }),
                };
                let x = self.physical(dest);
                Some(match op {
                    0x6f => y,
                    0x60..=0x62 | 0x68..=0x6a => {
                        let shift = Imm(if op & 8 == 0 { 0 } else { 32 });
                        b.interleave(8 << (op & 3), b.alu(Shr, x, shift), b.alu(Shr, y, shift))[0]
                    }
                    0x63 | 0x67 | 0x6b => {
                        let width = if op == 0x6b { 16 } else { 8 };
                        let bias = if op == 0x67 { 0 } else { 1u64 << (width - 1) };
                        let max = Imm((1 << width) - 1);
                        let mut out = Imm(0);
                        for i in 0..64 / width {
                            let n = 32 / width;
                            let src = if i < n { x } else { y };
                            let v = b.alu(Shr, src, Imm(u64::from(i % n * width * 2)));
                            let v = b.alu(Add, b.signed(v, width * 2), Imm(bias));
                            let v = b.select(
                                b.bit(v, 63),
                                Imm(0),
                                b.select(b.alu(Less, max, v), max, v),
                            );
                            out = b.alu(
                                Or,
                                out,
                                b.alu(Shl, b.alu(Xor, v, Imm(bias)), Imm(u64::from(i * width))),
                            );
                        }
                        out
                    }
                    0xd1..=0xd3 | 0xe1 | 0xe2 | 0xf1..=0xf3 => {
                        let kind = match op >> 4 {
                            0xd => Shr,
                            0xe => Sar,
                            _ => Shl,
                        };
                        b.shift_lanes_by(kind, 8 << (op & 3), x, y)
                    }
                    0xf4 => b.alu(Mul, b.low(x, 32), b.low(y, 32)),
                    0xf5 => {
                        let product = |shift| {
                            let word = |a| b.signed(b.alu(Shr, a, Imm(shift)), 16);
                            b.alu(Mul, word(x), word(y))
                        };
                        let sum =
                            |shift| b.low(b.alu(Add, product(shift), product(shift + 16)), 32);
                        b.alu(Or, sum(0), b.alu(Shl, sum(32), Imm(32)))
                    }
                    0xf6 => {
                        let mut sum = Imm(0);
                        for i in 0..8 {
                            let get = |a| b.low(b.alu(Shr, a, Imm(i * 8)), 8);
                            let (a, c) = (get(x), get(y));
                            let diff =
                                b.select(b.alu(Less, a, c), b.alu(Sub, c, a), b.alu(Sub, a, c));
                            sum = b.alu(Add, sum, diff);
                        }
                        sum
                    }
                    _ => self.integer_half(op, x, y)?,
                })
            }
        };
        self.finish_mmx(dest, value);
        Some(())
    }

    pub(in crate::x86) fn finish_mmx(&self, dest: u8, value: Option<Value>) {
        let b = self.b;
        if let Some(v) = value {
            b.write(crate::DIVISOR, v);
        }
        let action = Action::Mmx(value.map(|_| dest));
        b.jump(Imm(self.next()), crate::Exit::X87(X87(action)));
    }
}
