//! FIPS 197. The fallback works on eight bytes in parallel. Arithmetic
//! in the AES field avoids both a dependency on host tables and memory
//! accesses selected by guest data.

use super::Operand;
use crate::ir::{Alu::*, Builder, Value, Value::*};
use crate::simd::{Aes, Packed, Vector};
use crate::VECTOR;

const ONES: u64 = 0x0101_0101_0101_0101;
type Pair = [Value; 2];

impl Builder {
    pub(super) fn aes(&self, dst: u8, source: Operand, x: Pair, y: Pair, op: Aes) {
        if let Operand::Register(n) = source {
            self.forms.borrow_mut().vector = Some(Vector {
                dst,
                x: dst,
                y: VECTOR + n * 2,
                bits: 8,
                op: Packed::Aes(op),
            });
        }
        let result = match op {
            Aes::InverseMix => y.map(|word| self.mix_columns(word, true)),
            Aes::Keygen(rc) => y.map(|word| {
                // Each high dword supplies both SubWord and RotWord.
                let sub = self.alu(Shr, self.sub_bytes(word, false), Imm(32));
                let pair = self.alu(Or, sub, self.alu(Shl, sub, Imm(32)));
                let rotated = self.rotate_columns(pair, 8);
                let high = self.alu(Xor, rotated, Imm(rc.into()));
                self.alu(Or, sub, self.alu(Shl, high, Imm(32)))
            }),
            Aes::Round { decrypt, last } => {
                let sub = x.map(|v| self.sub_bytes(v, decrypt));
                core::array::from_fn(|half| {
                    let mut word = Imm(0);
                    for byte in 0..8 {
                        let i = 8 * half as u8 + byte;
                        let stride = if decrypt { 12 } else { 4 };
                        let src = (i + stride * (i % 4)) % 16;
                        let value = self.element_at(sub, src, 8);
                        word = self.alu(Or, word, self.alu(Shl, value, Imm((8 * byte).into())));
                    }
                    if !last {
                        word = self.mix_columns(word, decrypt);
                    }
                    self.alu(Xor, word, y[half])
                })
            }
        };
        self.write(dst, result[0]);
        self.write(dst + 1, result[1]);
    }

    fn rotate_columns(&self, x: Value, n: u32) -> Value {
        let low = u64::from(u32::MAX >> n) * 0x1_0000_0001;
        self.alu(
            Or,
            self.alu(And, self.alu(Shr, x, Imm(n.into())), Imm(low)),
            self.alu(And, self.alu(Shl, x, Imm((32 - n).into())), Imm(!low)),
        )
    }

    fn mix_columns(&self, mut x: Value, inverse: bool) -> Value {
        let xor = |a, b| self.alu(Xor, a, b);
        if inverse {
            // Applying the forward transform after this correction
            // changes the coefficients 02,03,01,01 to 0e,0b,0d,09.
            let opposite = xor(x, self.rotate_columns(x, 16));
            x = xor(x, self.xtime(self.xtime(opposite)));
        }
        let adjacent = xor(x, self.rotate_columns(x, 8));
        let parity = xor(adjacent, self.rotate_columns(adjacent, 16));
        xor(x, xor(parity, self.xtime(adjacent)))
    }

    fn xtime(&self, x: Value) -> Value {
        let carry = self.alu(And, self.alu(Shr, x, Imm(7)), Imm(ONES));
        let doubled = self.alu(Shl, self.alu(And, x, Imm(ONES * 127)), Imm(1));
        self.alu(Xor, doubled, self.alu(Mul, carry, Imm(0x1b)))
    }

    fn field_product(&self, mut x: Value, y: Value) -> Value {
        let mut result = Imm(0);
        for i in 0..8 {
            let bits = self.alu(And, self.alu(Shr, y, Imm(i)), Imm(ONES));
            let lanes = self.alu(Mul, bits, Imm(255));
            result = self.alu(Xor, result, self.alu(And, x, lanes));
            if i < 7 {
                x = self.xtime(x);
            }
        }
        result
    }

    fn sub_bytes(&self, mut x: Value, inverse: bool) -> Value {
        let affine = |input, constant, shifts: &[u32]| {
            shifts.iter().fold(Imm(ONES * constant), |acc, &n| {
                let low = ONES * (255 >> n);
                let a = self.alu(Shl, self.alu(And, input, Imm(low)), Imm(n.into()));
                let b = self.alu(Shr, self.alu(And, input, Imm(!low)), Imm((8 - n).into()));
                self.alu(Xor, acc, self.alu(Or, a, b))
            })
        };
        if inverse {
            x = affine(x, 5, &[1, 3, 6]);
        }
        // Inversion is exponentiation to 254, also mapping zero to zero.
        let mul = |a, b| self.field_product(a, b);
        let square = |a| mul(a, a);
        let x2 = square(x);
        let x3 = mul(x2, x);
        let x12 = square(square(x3));
        let x15 = mul(x12, x3);
        let x240 = square(square(square(square(x15))));
        let inv = mul(mul(x240, x12), x2);
        if inverse {
            inv
        } else {
            affine(inv, 0x63, &[0, 1, 2, 3, 4])
        }
    }
}
