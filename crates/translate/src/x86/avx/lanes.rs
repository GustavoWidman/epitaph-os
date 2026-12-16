//! VEX operations with different input and output widths, or controls
//! that apply to the entire vector instead of each 128-bit lane.

use super::*;

impl Reader<'_> {
    // Read the exact source size, including all lanes that can fault.
    pub(super) fn vector_input(&self, rm: Operand, bits: u16) -> Option<[Value; 4]> {
        let mut result = [Imm(0); 4];
        let addr = self.addr(rm, true);
        for i in 0..bits.div_ceil(64) {
            let width = bits.min(64) as u8;
            result[usize::from(i)] = match rm {
                Operand::Register(n) => self.b.low(pair(n, i >= 2)[usize::from(i % 2)], width),
                _ => self
                    .b
                    .load(self.b.alu(Add, addr?, Imm(u64::from(i) * 8)), width),
            };
        }
        Some(result)
    }

    pub(super) fn masked_move(&mut self, v: &Vex, width: u8) -> Option<()> {
        let (dst, rm) = self.modrm(64)?;
        let addr = self.addr(rm, true)?;
        let b = self.b;
        if v.op & 2 != 0 {
            b.masked_store(addr, width, if v.long { 4 } else { 2 }, |i| {
                let word = |r| pair(r, i >= 2)[usize::from(i % 2)];
                (word(dst), word(v.input))
            });
            return Some(());
        }
        b.lanes_to(dst, v.long, |high| {
            Some(core::array::from_fn(|j| {
                let mask = pair(v.input, high)[j];
                let offset = 8 * (2 * usize::from(high) + j);
                let mut value = Imm(0);
                for i in 0..64 / width {
                    let at = width * i;
                    let selected = b.bit(mask, at + width - 1);
                    let ptr = b.alu(Add, addr, Imm(offset as u64 + u64::from(at / 8)));
                    let lane = b.step(Op::MaskedLoad(width), ptr, selected);
                    value = b.alu(Or, value, b.alu(Shl, lane, Imm(at.into())));
                }
                value
            }))
        })
    }

    pub(super) fn immediate_shift(&mut self, v: &Vex) -> Option<()> {
        let (group, Operand::Register(src)) = self.modrm(64)? else {
            return None;
        };
        let lane = v.register_form(self.b, 0xc0 | ((group & 7) << 3), self.byte()?)?;
        self.b.lanes_to(v.input, v.long, |high| {
            self.b.apply_lane(&lane, pair(src, high), [Imm(0); 2])
        })
    }

    pub(super) fn shared_shift(&mut self, v: &Vex) -> Option<()> {
        let (dst, rm) = self.modrm(64)?;
        // Both 128-bit lanes take the count from the same low word.
        let count = self.xmm_source(rm, false)?;
        let lane = v.expression(self.b, 0)?;
        self.b.lanes_to(dst, v.long, |high| {
            self.b.apply_lane(&lane, pair(v.input, high), count)
        })
    }

    pub(super) fn packed_convert(&mut self, v: &Vex) -> Option<()> {
        let (dst, rm) = self.modrm(64)?;
        let lane = v.expression(self.b, 0)?;
        let widening = matches!((v.op, v.prefix), (0x5a, 0) | (0xe6, 2));
        let narrowing = !widening && v.op != 0x5b;
        let bits = if widening { 64 } else { 128 };
        let source = self.vector_input(rm, bits << u16::from(v.long))?;
        let convert = |n: usize| {
            let start = n * usize::from(bits / 64);
            self.b
                .apply_lane(&lane, [Imm(0); 2], [source[start], source[start + 1]])
        };
        if narrowing {
            let low = convert(0)?[0];
            let high = if v.long { convert(1)?[0] } else { Imm(0) };
            self.b.lanes_to(dst, false, |_| Some([low, high]))
        } else {
            self.b
                .lanes_to(dst, v.long, |high| convert(usize::from(high)))
        }
    }

    pub(super) fn widen(&mut self, v: &Vex) -> Option<()> {
        let (dst, rm) = self.modrm(64)?;
        let bits = [64, 32, 16, 64, 32, 64][usize::from(v.op & 7)];
        let source = self.vector_input(rm, bits << u16::from(v.long))?;
        let lane = v.expression(self.b, 0)?;
        self.b.lanes_to(dst, v.long, |high| {
            let word = if !high {
                source[0]
            } else if bits == 64 {
                source[1]
            } else {
                self.b.alu(Shr, source[0], Imm(bits.into()))
            };
            self.b.apply_lane(&lane, [Imm(0); 2], [word, Imm(0)])
        })
    }

    pub(super) fn vex_mask(&mut self, v: &Vex) -> Option<()> {
        let (dst, Operand::Register(r)) = self.modrm(64)? else {
            return None;
        };
        let width = if v.op == 0xd7 {
            8
        } else if v.prefix == 0 {
            32
        } else {
            64
        };
        let mut mask = Imm(0);
        let b = self.b;
        for word in 0..if v.long { 4 } else { 2 } {
            let value = pair(r, word >= 2)[word % 2];
            for i in 0..64 / width {
                let sign = b.bit(value, (i + 1) * width - 1);
                let at = word as u8 * (64 / width) + i;
                mask = b.alu(Or, mask, b.alu(Shl, sign, Imm(at.into())));
            }
        }
        b.write(dst, mask);
        Some(())
    }

    pub(super) fn broadcast(&mut self, v: &Vex) -> Option<()> {
        if self.rex & 8 != 0 || v.op == 0x19 && !v.long {
            return None;
        }
        let (dst, rm) = self.modrm(64)?;
        if matches!(v.op, 0x1a | 0x5a) {
            if !v.long || matches!(rm, Operand::Register(_)) {
                return None;
            }
            let lane = self.xmm_source(rm, false)?;
            return self.b.lanes_to(dst, true, |_| Some(lane));
        }
        let width = match v.op {
            0x78 => 8,
            0x79 => 16,
            0x18 | 0x58 => 32,
            _ => 64,
        };
        let scalar = self.vector_input(rm, width)?[0];
        let repeated = if width == 64 {
            scalar
        } else {
            self.b.alu(Mul, scalar, Imm(u64::MAX / mask(width as u8)))
        };
        self.b.lanes_to(dst, v.long, |_| Some([repeated; 2]))
    }
}

impl Builder {
    pub(super) fn lanes_to(
        &self,
        dst: u8,
        long: bool,
        mut f: impl FnMut(bool) -> Option<Pair>,
    ) -> Option<()> {
        let low = f(false)?;
        let high = if long { f(true)? } else { [Imm(0); 2] };
        self.write_vector(dst, false, low);
        self.write_vector(dst, true, high);
        Some(())
    }
}
