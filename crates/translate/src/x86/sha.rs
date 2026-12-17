//! Intel SHA instructions. Words here run from the least significant
//! dword to the most significant. The two round instructions consume
//! those words in opposite orders.

use super::{Operand, Reader};
use crate::ir::{Alu::*, Builder, Value, Value::*};
use crate::simd::{Packed, Sha, Vector};
use crate::VECTOR;

type Words = [Value; 4];

impl Reader<'_> {
    pub(super) fn sha(&mut self, op: u8) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let kind = match op {
            0xc8 => Sha::Next,
            0xc9 => Sha::Message1,
            0xca => Sha::Message2,
            0xcb => Sha::Rounds256,
            0xcc => Sha::Schedule1,
            0xcd => Sha::Schedule2,
            _ => return None,
        };
        self.hash(r, rm, kind)
    }

    pub(super) fn sha_rounds(&mut self) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let round = self.byte()? & 3;
        self.hash(r, rm, Sha::Rounds(round))
    }

    fn hash(&self, r: u8, rm: Operand, kind: Sha) -> Option<()> {
        let b = self.b;
        let dst = VECTOR + 2 * r;
        let words = |pair| core::array::from_fn(|i| b.element_at(pair, i as u8, 32));
        let x = words([Reg(dst), Reg(dst + 1)]);
        let y = words(self.xmm_source(rm, true)?);
        if let Operand::Register(n) = rm {
            b.forms.borrow_mut().vector = Some(Vector {
                dst,
                x: dst,
                y: VECTOR + 2 * n,
                bits: 32,
                op: Packed::Sha(kind),
            });
        }
        let result = b.hash_words(kind, x, y);
        for (h, [low, high]) in result.as_chunks::<2>().0.iter().enumerate() {
            b.write(dst + h as u8, b.alu(Or, *low, b.alu(Shl, *high, Imm(32))));
        }
        Some(())
    }
}

impl Builder {
    fn hash_words(&self, kind: Sha, x: Words, y: Words) -> Words {
        let xor = |a, b| self.alu(Xor, a, b);
        let and = |a, b| self.alu(And, a, b);
        let add = |a, b| self.low(self.alu(Add, a, b), 32);
        let shr = |x, n| self.alu(Shr, x, Imm(n));
        let rotate = |x, n| self.low(self.alu(Or, shr(x, n), self.alu(Shl, x, Imm(32 - n))), 32);
        let choose = |a, b, c| xor(c, and(a, xor(b, c)));
        let majority = |a, b, c| xor(and(a, b), and(c, xor(a, b)));
        let sigma = |a, i, j, k| xor(rotate(a, i), xor(rotate(a, j), rotate(a, k)));
        match kind {
            Sha::Next => [y[0], y[1], y[2], add(y[3], rotate(x[3], 2))],
            Sha::Message1 => [
                xor(x[0], y[2]),
                xor(x[1], y[3]),
                xor(x[2], x[0]),
                xor(x[3], x[1]),
            ],
            Sha::Message2 => {
                let last = rotate(xor(x[3], y[2]), 31);
                [
                    rotate(xor(x[0], last), 31),
                    rotate(xor(x[1], y[0]), 31),
                    rotate(xor(x[2], y[1]), 31),
                    last,
                ]
            }
            Sha::Rounds(group) => {
                let [mut d, mut c, mut b, mut a] = x;
                // The source already includes E for the first round.
                let mut e = Imm(0);
                for w in y.into_iter().rev() {
                    let f = match group {
                        0 => choose(b, c, d),
                        2 => majority(b, c, d),
                        _ => xor(b, xor(c, d)),
                    };
                    let t = add(
                        add(rotate(a, 27), f),
                        add(e, add(w, Imm(u64::from(Sha::K[group as usize])))),
                    );
                    [a, b, c, d, e] = [t, a, rotate(b, 2), c, d];
                }
                [d, c, b, a]
            }
            Sha::Schedule1 => {
                let s = |v| xor(xor(rotate(v, 7), rotate(v, 18)), shr(v, 3));
                [
                    add(x[0], s(x[1])),
                    add(x[1], s(x[2])),
                    add(x[2], s(x[3])),
                    add(x[3], s(y[0])),
                ]
            }
            Sha::Schedule2 => {
                let s = |v| xor(xor(rotate(v, 17), rotate(v, 19)), shr(v, 10));
                let lo = add(x[0], s(y[2]));
                let hi = add(x[1], s(y[3]));
                [lo, hi, add(x[2], s(lo)), add(x[3], s(hi))]
            }
            Sha::Rounds256 => {
                let [mut h, mut g, mut d, mut c] = x;
                let [mut f, mut e, mut b, mut a] = y;
                for i in 0..2 {
                    let wk = self.element_at([Reg(VECTOR), Reg(VECTOR + 1)], i, 32);
                    let t1 = add(add(h, wk), add(choose(e, f, g), sigma(e, 6, 11, 25)));
                    let t2 = add(majority(a, b, c), sigma(a, 2, 13, 22));
                    [a, b, c, d, e, f, g, h] = [add(t1, t2), a, b, c, add(d, t1), e, f, g];
                }
                [f, e, b, a]
            }
        }
    }
}
