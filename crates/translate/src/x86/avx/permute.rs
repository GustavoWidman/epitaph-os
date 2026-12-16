//! AVX routing within and between 128-bit lanes.
use super::*;

impl Reader<'_> {
    pub(super) fn exchange_halves(&mut self, v: &Vex) -> Option<()> {
        if !v.long || self.rex & 8 != 0 {
            return None;
        }
        let (r, rm) = self.modrm(64)?;
        let control = self.byte()?;
        let b = self.b;
        match v.op {
            0x06 | 0x46 => {
                let input = self.vector_input(rm, 256)?;
                let lanes = [
                    pair(v.input, false),
                    pair(v.input, true),
                    [input[0], input[1]],
                    [input[2], input[3]],
                ];
                b.lanes_to(r, true, |hi| {
                    let select = control >> (4 * u8::from(hi));
                    Some(if select & 8 != 0 {
                        [Imm(0); 2]
                    } else {
                        lanes[usize::from(select & 3)]
                    })
                })
            }
            0x18 | 0x38 => {
                let value = self.xmm_source(rm, false)?;
                b.lanes_to(r, true, |hi| {
                    Some(if hi == (control & 1 != 0) {
                        value
                    } else {
                        pair(v.input, hi)
                    })
                })
            }
            _ if v.input == 0 => {
                let hi = control & 1 != 0;
                if let Operand::Register(dst) = rm {
                    b.write_xmm(dst, pair(r, hi));
                } else {
                    b.transfer(
                        self.addr(rm, true)?,
                        (if hi { UPPER } else { VECTOR }) + 2 * r,
                        false,
                    );
                }
                Some(())
            }
            _ => None,
        }
    }

    pub(super) fn permute(&mut self, v: &Vex) -> Option<()> {
        let full = !matches!(v.op, 4 | 5 | 0xc | 0xd);
        let immediate = v.map == 3;
        let wide = self.rex & 8 != 0;
        if full && !v.long || wide != (immediate && full) || immediate && v.input != 0 {
            return None;
        }
        let (dst, rm) = self.modrm(64)?;
        let control = if immediate { self.byte()? } else { 0 };
        let src = self.vector_input(rm, if v.long { 256 } else { 128 })?;
        let b = self.b;
        let bits = if matches!(v.op, 5 | 0xd) || wide {
            64
        } else {
            32
        };
        let group = if full { 256usize } else { 128 } / bits;
        let element = |n: usize| {
            let base = n / group * group;
            let from = |index: usize| {
                let value = if !full && !immediate {
                    pair(v.input, index >= 128 / bits)[index * bits / 64 % 2]
                } else {
                    src[index * bits / 64]
                };
                b.low(
                    b.alu(Shr, value, Imm((index * bits % 64) as u64)),
                    bits as u8,
                )
            };
            if immediate {
                let shift = if full || bits == 32 { 2 * (n % 4) } else { n };
                return from(base + (usize::from(control) >> shift & (group - 1)));
            }
            let index = if full {
                b.element_at(pair(v.input, n >= 4), (n % 4) as u8, 32)
            } else {
                b.alu(
                    Shr,
                    src[n * bits / 64],
                    Imm((n * bits % 64 + usize::from(bits == 64)) as u64),
                )
            };
            let index = b.alu(And, index, Imm((group - 1) as u64));
            (1..group).fold(from(base), |res, i| {
                b.select(b.alu(Eq, index, Imm(i as u64)), from(base + i), res)
            })
        };
        b.lanes_to(dst, v.long, |hi| {
            Some(core::array::from_fn(|j| {
                let n = usize::from(hi) * 2 + j;
                if bits == 64 {
                    element(n)
                } else {
                    b.alu(Or, element(n * 2), b.alu(Shl, element(n * 2 + 1), Imm(32)))
                }
            }))
        })
    }

    pub(super) fn blend(&mut self, v: &Vex) -> Option<()> {
        if self.rex & 8 != 0 {
            return None;
        }
        let (dst, rm) = self.modrm(64)?;
        let control = self.byte()?;
        let src = self.vector_input(rm, if v.long { 256 } else { 128 })?;
        let width = match v.op {
            0x4b => 64,
            0x4c => 8,
            _ => 32,
        };
        let b = self.b;
        b.lanes_to(dst, v.long, |hi| {
            Some(core::array::from_fn(|j| {
                let k = 2 * usize::from(hi) + j;
                let lane_mask = pair(control >> 4, hi)[j];
                let mut select = Imm(0);
                for i in 0..64 / width {
                    let bit = if v.op == 2 {
                        Imm(u64::from(control >> (k * 2 + usize::from(i)) & 1))
                    } else {
                        b.bit(lane_mask, (i + 1) * width - 1)
                    };
                    select = b.alu(Or, select, b.alu(Mul, bit, Imm(mask(width) << (i * width))));
                }
                let x = pair(v.input, hi)[j];
                b.alu(Xor, x, b.alu(And, select, b.alu(Xor, x, src[k])))
            }))
        })
    }

    pub(super) fn per_element_shift(&mut self, v: &Vex) -> Option<()> {
        let width = if self.rex & 8 == 0 { 32 } else { 64 };
        let how = match v.op {
            0x45 => Shr,
            0x46 if width == 32 => Sar,
            0x47 => Shl,
            _ => return None,
        };
        let (dst, rm) = self.modrm(64)?;
        let src = self.vector_input(rm, if v.long { 256 } else { 128 })?;
        let b = self.b;
        b.lanes_to(dst, v.long, |hi| {
            Some(core::array::from_fn(|j| {
                let x = pair(v.input, hi)[j];
                let y = src[2 * usize::from(hi) + j];
                let mut result = Imm(0);
                for i in 0..64 / width {
                    let at = Imm(u64::from(width * i));
                    let lane = |word| b.low(b.alu(Shr, word, at), width);
                    let shifted = b.shift_lanes_by(how, width, lane(x), lane(y));
                    result = b.alu(Or, result, b.alu(Shl, b.low(shifted, width), at));
                }
                result
            }))
        })
    }

    pub(super) fn vex_test(&mut self, v: &Vex) -> Option<()> {
        let mask = match v.op {
            0x17 => u64::MAX,
            _ if self.rex & 8 != 0 => return None,
            0x0e => 0x8000_0000_8000_0000,
            _ => 1 << 63,
        };
        let (r, rm) = self.modrm(64)?;
        let bits = if v.long { 256 } else { 128 };
        let x = self.vector_input(Operand::Register(r), bits)?;
        let y = self.vector_input(rm, bits)?;
        let n = usize::from(bits / 64);
        self.b.vector_test(&x[..n], &y[..n], mask);
        Some(())
    }
}
