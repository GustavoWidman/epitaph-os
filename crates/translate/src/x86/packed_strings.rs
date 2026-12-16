//! Intel SDM volume 2B section 4.1. The two inputs have independent
//! valid prefixes. Masked negative polarity flips only positions in
//! the second prefix, even for an ordered substring comparison.

use super::{Reader, RAX, RCX, RDX};
use crate::ir::{mask, Alu::*, Builder, Value, Value::*};
use crate::{A, C, N, P, V, VECTOR, Z};
use alloc::vec::Vec;

#[derive(Clone, Copy)]
struct Element {
    value: Value,
    valid: Value,
}

impl Reader<'_> {
    pub(super) fn compare_strings(&self, x: [Value; 2], y: [Value; 2], op: u8, control: u8) {
        let b = self.b;
        let bits = 8 << (control & 1);
        let count = 128 / bits;
        let mode = (control >> 2) & 3;
        // Bias the sign bit for signed ranges. The zero terminator
        // must be recognized before this transformation.
        let bias = if mode == 1 && control & 2 != 0 {
            1 << (bits - 1)
        } else {
            0
        };
        let string = |pair, r| {
            let len = (op & 2 == 0).then(|| {
                let width = if self.rex & 8 != 0 { 64 } else { 32 };
                let n = b.signed(Reg(r), width);
                b.select(b.bit(n, 63), b.alu(Sub, Imm(0), n), n)
            });
            let mut valid = Imm(1);
            (0..count)
                .map(|i| {
                    let value = b.element_at(pair, i, bits);
                    valid = match len {
                        Some(n) => b.alu(Less, Imm(i.into()), n),
                        None => b.alu(And, valid, b.invert(b.alu(Eq, value, Imm(0)))),
                    };
                    Element {
                        value: b.alu(Xor, value, Imm(bias)),
                        valid,
                    }
                })
                .collect::<Vec<_>>()
        };
        let left = string(x, RAX);
        let right = string(y, RDX);
        let mut result = Imm(0);
        for (j, e) in right.iter().enumerate() {
            let bit = b.string_match(mode, &left, &right, j);
            let bit = match (control >> 4) & 3 {
                1 => b.invert(bit),
                3 => b.alu(Xor, bit, e.valid),
                _ => bit,
            };
            result = b.alu(Or, result, b.alu(Shl, bit, Imm(j as u64)));
        }
        let empty = b.alu(Eq, result, Imm(0));
        b.write(C, b.invert(empty));
        b.write(V, b.bit(result, 0));
        b.write(Z, b.invert(right.last().unwrap().valid));
        b.write(N, b.invert(left.last().unwrap().valid));
        b.write(A, Imm(0));
        b.write(P, Imm(0));

        let high = control & 64 != 0;
        if op & 1 != 0 {
            let index = if high {
                b.alu(Sub, Imm(63), b.alu(Clz, result, Imm(0)))
            } else {
                b.alu(Ctz, result, Imm(0))
            };
            b.write(RCX, b.select(empty, Imm(count.into()), index));
        } else if high {
            let per_half = count / 2;
            for h in 0..2 {
                let mut word = Imm(0);
                for i in 0..per_half {
                    let value = b.alu(Mul, b.bit(result, h * per_half + i), Imm(mask(bits)));
                    word = b.alu(Or, word, b.alu(Shl, value, Imm((i * bits).into())));
                }
                b.write(VECTOR + h, word);
            }
        } else {
            b.write(VECTOR, result);
            b.write(VECTOR + 1, Imm(0));
        }
    }
}

impl Builder {
    fn string_match(&self, mode: u8, x: &[Element], y: &[Element], j: usize) -> Value {
        let r = y[j];
        let and = |a, b| self.alu(And, a, b);
        let or = |a, b| self.alu(Or, a, b);
        let eq = |a, b| self.alu(Eq, a, b);
        match mode {
            0 => {
                let any = x
                    .iter()
                    .fold(Imm(0), |acc, l| or(acc, and(l.valid, eq(l.value, r.value))));
                and(r.valid, any)
            }
            1 => {
                // A range needs both endpoints. Validity of the
                // upper endpoint implies validity of the lower one.
                let inside = x.as_chunks::<2>().0.iter().fold(Imm(0), |acc, pair| {
                    let below = self.alu(Less, r.value, pair[0].value);
                    let above = self.alu(Less, pair[1].value, r.value);
                    or(acc, and(pair[1].valid, self.invert(or(below, above))))
                });
                and(r.valid, inside)
            }
            2 => and(
                eq(x[j].valid, r.valid),
                or(self.invert(r.valid), eq(x[j].value, r.value)),
            ),
            // The fragment boundary truncates the search. A terminator
            // within that fragment still invalidates a required element.
            3 => x.iter().zip(&y[j..]).fold(Imm(1), |acc, (a, b)| {
                and(
                    acc,
                    or(self.invert(a.valid), and(b.valid, eq(a.value, b.value))),
                )
            }),
            _ => unreachable!(),
        }
    }
}
