//! Scalar BMI instructions use the three-byte VEX encoding. Its
//! inverted register fields are independent of the mandatory prefix,
//! which selects operations even for fixed-width integer operands.

use super::*;

impl Reader<'_> {
    pub(super) fn vex(&mut self) -> Option<()> {
        if self.rex != 0 || self.word || self.repeat != 0 {
            return None;
        }
        let map = self.byte()?;
        let control = self.byte()?;
        if control & 4 != 0 {
            return None;
        }
        self.rex = 0x40 | ((!map >> 5) & 7) | ((control >> 4) & 8);
        let v = (!control >> 3) & 15;
        let op = self.byte()?;
        let bits = self.bits();
        let (r, operand) = self.modrm(bits)?;
        let form = (map & 31, control & 3, op);
        let rotation = if form == (3, 3, 0xf0) {
            self.byte()? & (bits - 1)
        } else {
            0
        };
        let x = self.get(operand, bits);
        let b = self.b;
        let y = b.low(Reg(v), bits);
        let mut dst = r;
        let mut carry = None;
        let width = Imm(bits.into());
        let below = |n| {
            let low = b.alu(Sub, b.alu(Shl, Imm(1), n), Imm(1));
            b.select(b.alu(Less, n, width), low, Imm(mask(bits)))
        };
        let result = match form {
            (2, 0, 0xf2) => {
                // ANDN
                carry = Some(Imm(0));
                b.alu(And, x, b.alu(Xor, y, Imm(u64::MAX)))
            }
            (2, 0, 0xf3) => {
                // BLSR, BLSMSK and BLSI
                dst = v;
                let zero = b.alu(Eq, x, Imm(0));
                carry = Some(if r == 3 { b.invert(zero) } else { zero });
                let prev = b.alu(Sub, x, Imm(1));
                match r {
                    1 => b.alu(And, x, prev),
                    2 => b.alu(Xor, x, prev),
                    3 => b.alu(And, x, b.alu(Sub, Imm(0), x)),
                    _ => return None,
                }
            }
            (2, 0, 0xf5) => {
                // BZHI
                let n = b.low(y, 8);
                carry = Some(b.invert(b.alu(Less, n, width)));
                b.alu(And, x, below(n))
            }
            (2, p @ (2 | 3), 0xf5) => parallel_bits(b, bits, y, x, p == 3),
            (2, 3, 0xf6) => {
                // MULX. The high destination wins on alias.
                let a = b.low(Reg(RDX), bits);
                let product = b.alu(Mul, a, x);
                if v != r {
                    self.put(Operand::Register(v), bits, product);
                }
                if bits == 64 {
                    b.alu(High, a, x)
                } else {
                    b.alu(Shr, product, width)
                }
            }
            (2, 0, 0xf7) => {
                // BEXTR. An oversized start never wraps.
                let start = b.low(y, 8);
                let len = b.low(b.alu(Shr, y, Imm(8)), 8);
                let field = b.alu(And, b.alu(Shr, x, start), below(len));
                carry = Some(Imm(0));
                b.select(b.alu(Less, start, width), field, Imm(0))
            }
            (2, p, 0xf7) => {
                let n = b.low(y, if bits == 64 { 6 } else { 5 });
                match p {
                    1 => b.alu(Shl, x, n),
                    2 => b.alu(Sar, b.signed(x, bits), n),
                    _ => b.alu(Shr, x, n),
                }
            }
            (3, 3, 0xf0) if v == 0 => {
                let right = b.alu(Shr, x, Imm(rotation.into()));
                let left = b.alu(Shl, x, Imm((bits - rotation).into()));
                b.alu(Or, right, left)
            }
            _ => return None,
        };
        let result = b.low(result, bits);
        if let Some(cf) = carry {
            b.write(C, cf);
            b.write(V, Imm(0));
            b.write(Z, b.alu(Eq, result, Imm(0)));
            b.write(N, b.bit(result, bits - 1));
        }
        self.put(Operand::Register(dst), bits, result);
        Some(())
    }
}

// At distance d, select bits with an odd number of d-bit holes below
// them. Prefix XOR supplies that parity in parallel. The same masks in
// reverse order expand packed bits into their original positions.
fn parallel_bits(b: &Builder, bits: u8, data: Value, mut mask: Value, deposit: bool) -> Value {
    let mut moves = [Imm(0); 6];
    let passes = bits.ilog2() as usize;
    let mut holes = b.alu(Shl, b.alu(Xor, mask, Imm(u64::MAX)), Imm(1));
    let mut value = if deposit {
        data
    } else {
        b.alu(And, data, mask)
    };
    for (k, stage) in moves[..passes].iter_mut().enumerate() {
        let mut parity = holes;
        for i in 0..passes {
            parity = b.alu(Xor, parity, b.alu(Shl, parity, Imm(1 << i)));
        }
        *stage = b.alu(And, parity, mask);
        let compress = |x| {
            let selected = b.alu(And, x, *stage);
            b.alu(
                Or,
                b.alu(Xor, x, selected),
                b.alu(Shr, selected, Imm(1 << k)),
            )
        };
        mask = compress(mask);
        if !deposit {
            value = compress(value);
        }
        holes = b.alu(And, holes, b.alu(Xor, parity, Imm(u64::MAX)));
    }
    if deposit {
        value = b.alu(And, value, mask);
        for (k, &stage) in moves[..passes].iter().enumerate().rev() {
            let selected = b.alu(And, value, b.alu(Shr, stage, Imm(1 << k)));
            value = b.alu(
                Or,
                b.alu(Xor, value, selected),
                b.alu(Shl, selected, Imm(1 << k)),
            );
        }
    }
    value
}
