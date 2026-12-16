//! A64 base encodings, Arm DDI 0602. Register 31 denotes SP only where
//! the encoding names it. Elsewhere a read gives zero and a write vanishes.

use crate::ir::{
    mask,
    Alu::{self, *},
    Atomic, Builder,
    Value::{self, *},
};
use crate::{Exit, TLS};

const SP: u8 = 31;
const LR: u8 = 30;
const NOP: u32 = 0xd503201f;
const SVC: u32 = 0xd4000001;

fn reg(n: u8) -> Value {
    if n == SP {
        Imm(0)
    } else {
        Reg(n)
    }
}
fn put(b: &Builder, n: u8, v: Value) {
    if n != SP {
        b.write(n, v)
    }
}
fn sext(value: u32, bits: u32) -> u64 {
    (((value << (32 - bits)) as i32) >> (32 - bits)) as u64
}

struct Word(u32);
impl Word {
    fn bit(&self, index: u32) -> bool {
        self.0 & (1 << index) != 0
    }
    fn field(&self, start: u32, count: u32) -> u32 {
        (self.0 >> start) & ((1 << count) - 1)
    }
    fn r(&self, at: u32) -> u8 {
        self.field(at, 5) as u8
    }
    fn offset(&self, at: u32, bits: u32, scale: u32) -> u64 {
        sext(self.field(at, bits), bits) << scale
    }
    fn bits(&self) -> u8 {
        if self.bit(31) {
            64
        } else {
            32
        }
    }
}

pub(super) fn read(b: &Builder, pc: u64, bytes: &[u8]) -> Option<usize> {
    if pc & 3 != 0 {
        return None;
    }
    let w = u32::from_le_bytes(*bytes.first_chunk()?);
    let i = Word(w);
    let (d, n, m) = (i.r(0), i.r(5), i.r(16));
    let bits = i.bits();
    let next = pc.wrapping_add(4);
    match w {
        NOP => {}
        // Prefetch hints need no guest access and cannot fault.
        _ if matches!(w & 0xffc00000, 0xf9800000)
            || w & 0xffe04c00 == 0xf8a04800
            || w & 0xffe00c00 == 0xf8800000
            || w & 0xff000000 == 0xd8000000 => {}
        // DCZID_EL0.DZP advertises that DC ZVA is unavailable.
        _ if w & 0xffffffe0 == 0xd53b00e0 => put(b, d, Imm(1 << 4)),
        _ if w & 0x3fe00410 == 0x3a400000 => {
            let op = if i.bit(30) { Sub } else { Add };
            let x = b.low(reg(n), bits);
            let y = if i.bit(11) {
                Imm(m.into())
            } else {
                b.low(reg(m), bits)
            };
            let cond = b.condition(i.field(12, 4) as u8);
            b.flags(op, x, y, b.low(b.alu(op, x, y), bits), bits);
            condition_flags(b, &i, cond)
        }
        _ if matches!(w & 0xbfe0fc00, 0x0e003c00 | 0x0e001c00) => {
            let imm = i.field(16, 5);
            let size = imm.trailing_zeros();
            if size > 3 {
                return None;
            }
            let width = 8 << size;
            let bit = (imm >> (size + 1)) * u32::from(width);
            let at = Imm(u64::from(bit % 64));
            let half = (bit / 64) as u8;
            if i.bit(13) {
                if (width == 64) != i.bit(30) {
                    return None;
                }
                let lane = Reg(crate::VECTOR + 2 * n + half);
                put(b, d, b.low(b.alu(Shr, lane, at), width))
            } else {
                if !i.bit(30) {
                    return None;
                }
                let dst = crate::VECTOR + 2 * d + half;
                let kept = b.alu(And, Reg(dst), Imm(!(mask(width) << (bit % 64))));
                b.write(dst, b.alu(Or, kept, b.alu(Shl, b.low(reg(n), width), at)))
            }
        }
        _ if matches!(w & 0xbfe0fc00, 0x0e000c00 | 0x0e000400) || w & 0xffe0fc00 == 0x5e000400 => {
            let size = i.field(16, 5).trailing_zeros();
            if size > 3 || (size == 3 && !i.bit(30)) {
                return None;
            }
            let width = 8 << size;
            let lane = if i.bit(11) {
                b.low(reg(n), width)
            } else {
                let bit = (i.field(16, 5) >> (size + 1)) * u32::from(width);
                b.low(
                    b.alu(
                        Shr,
                        Reg(crate::VECTOR + 2 * n + (bit / 64) as u8),
                        Imm(u64::from(bit % 64)),
                    ),
                    width,
                )
            };
            let value = if i.bit(28) {
                lane
            } else {
                b.alu(Mul, lane, Imm(u64::MAX / mask(width)))
            };
            let lo = crate::VECTOR + d * 2;
            b.write(lo, value);
            b.write(
                lo + 1,
                if i.bit(30) && !i.bit(28) {
                    value
                } else {
                    Imm(0)
                },
            )
        }
        SVC => b.exit.set(Some(Exit::Trap)),
        _ if w & 0xffdfffe0 == 0xd51b4200 => {
            let mut packed = Imm(0);
            for (flag, shift) in [
                (crate::N, 31),
                (crate::Z, 30),
                (crate::C, 29),
                (crate::V, 28),
            ] {
                if i.bit(21) {
                    packed = b.alu(Or, packed, b.alu(Shl, Reg(flag), Imm(shift.into())))
                } else {
                    b.write(flag, b.bit(reg(d), shift))
                }
            }
            if i.bit(21) {
                put(b, d, packed)
            }
        }
        _ if w & 0xffffffe0 == 0xd53bd040 => put(b, d, Reg(TLS)),
        _ if w & 0xffffffe0 == 0xd51bd040 => b.write(TLS, reg(d)),
        _ if w & 0x7c000000 == 0x14000000 => {
            let target = pc.wrapping_add(i.offset(0, 26, 2));
            let exit = if i.bit(31) {
                b.write(LR, Imm(next));
                Exit::Call(next)
            } else {
                Exit::Direct(target)
            };
            b.jump(Imm(target), exit)
        }
        _ if w & 0xfffffc1f == 0xd61f0000
            || w & 0xfffffc1f == 0xd63f0000
            || w & 0xfffffc1f == 0xd65f0000 =>
        {
            let exit = match i.field(21, 2) {
                1 => {
                    b.write(LR, Imm(next));
                    Exit::Call(next)
                }
                2 => Exit::Return,
                _ => Exit::Indirect,
            };
            b.jump(reg(n), exit)
        }
        _ if w & 0xff000010 == 0x54000000 => {
            let code = (w & 15) as u8;
            b.branch_code.set(Some(code));
            b.branch(b.condition(code), pc.wrapping_add(i.offset(5, 19, 2)), next)
        }
        _ if w & 0x7e000000 == 0x34000000 || w & 0x7e000000 == 0x36000000 => {
            let (value, width) = if i.bit(25) {
                (b.bit(reg(d), i.r(19) | ((w >> 26) as u8 & 32)), 14)
            } else {
                (b.low(reg(d), bits), 19)
            };
            let zero = b.alu(Eq, value, Imm(0));
            b.branch(
                if i.bit(24) { b.invert(zero) } else { zero },
                pc.wrapping_add(i.offset(5, width, 2)),
                next,
            );
        }
        _ if w & 0x1f000000 == 0x10000000 => {
            let offset = sext((i.field(5, 19) << 2) | i.field(29, 2), 21);
            let addr = if i.bit(31) {
                (pc & !4095).wrapping_add(offset << 12)
            } else {
                pc.wrapping_add(offset)
            };
            put(b, d, Imm(addr))
        }
        _ if w & 0x1f800000 == 0x12800000 => {
            let shift = i.field(21, 2) * 16;
            if shift >= u32::from(bits) {
                return None;
            }
            let imm = u64::from(i.field(5, 16)) << shift;
            let v = match i.field(29, 2) {
                0 => Imm(!imm),
                2 => Imm(imm),
                3 => b.alu(Or, b.alu(And, reg(d), Imm(!(0xffff << shift))), Imm(imm)),
                _ => return None,
            };
            put(b, d, b.low(v, bits))
        }
        _ if w & 0x1f800000 == 0x11000000 || w & 0x1f000000 == 0x0b000000 => add_sub(b, &i)?,
        _ if w & 0x1f800000 == 0x12000000 || w & 0x1f000000 == 0x0a000000 => logical(b, &i)?,
        _ if w & 0x7fa00000 == 0x13800000 => {
            let count = i.field(10, 6) as u8;
            if count >= bits || i.bit(22) != i.bit(31) {
                return None;
            }
            if n == m {
                b.shifted.set(Some(crate::ir::Shifted {
                    op: Or,
                    bits,
                    lhs: SP,
                    rhs: m,
                    kind: crate::ir::ShiftKind::RotateRight,
                    count,
                    invert: false,
                }));
            }
            let low = b.low(reg(m), bits);
            let value = if count == 0 {
                low
            } else {
                let high = b.alu(Shl, reg(n), Imm((bits - count).into()));
                b.low(b.alu(Or, high, b.alu(Shr, low, Imm(count.into()))), bits)
            };
            put(b, d, value)
        }
        _ if w & 0x1f800000 == 0x13000000 => bitfield(b, &i)?,
        _ if w & 0x1fe0fc00 == 0x1a000000 => {
            let op = if i.bit(30) { Sub } else { Add };
            put(
                b,
                d,
                b.with_carry(
                    op,
                    b.low(reg(n), bits),
                    b.low(reg(m), bits),
                    bits,
                    i.bit(29),
                ),
            )
        }
        _ if w & 0xff60fc00 == 0x9b407c00 => put(
            b,
            d,
            b.alu(if i.bit(23) { High } else { SignedHigh }, reg(n), reg(m)),
        ),
        _ if w & 0xff600000 == 0x9b200000 => {
            let widen = |v| {
                if i.bit(23) {
                    b.low(v, 32)
                } else {
                    b.signed(v, 32)
                }
            };
            let product = b.alu(Mul, widen(reg(n)), widen(reg(m)));
            put(
                b,
                d,
                b.alu(if i.bit(15) { Sub } else { Add }, reg(i.r(10)), product),
            )
        }
        _ if w & 0x7fe0f800 == 0x1ac00800 => {
            let x = b.low(reg(n), bits);
            let y = b.low(reg(m), bits);
            let value = if i.bit(10) {
                let absolute =
                    |v| b.select(b.bit(v, bits - 1), b.low(b.alu(Sub, Imm(0), v), bits), v);
                let q = b.alu(Div, absolute(x), absolute(y));
                let negative = b.bit(b.alu(Xor, x, y), bits - 1);
                b.select(negative, b.alu(Sub, Imm(0), q), q)
            } else {
                b.alu(Div, x, y)
            };
            put(b, d, b.low(value, bits))
        }
        _ if w & 0x7ffffc00 == 0x5ac01000 => {
            let zeros = b.alu(Clz, b.low(reg(n), bits), Imm(0));
            put(b, d, b.alu(Sub, zeros, Imm((64 - bits).into())))
        }
        _ if w & 0x7ffffc00 == 0x5ac00400 => {
            let even = Imm(0x00ff00ff00ff00ff);
            let left = b.alu(Shl, b.alu(And, reg(n), even), Imm(8));
            let right = b.alu(And, b.alu(Shr, reg(n), Imm(8)), even);
            put(b, d, b.low(b.alu(Or, left, right), bits))
        }
        _ if w & 0x7ffffc00 == 0x5ac00000
            || w & 0x7ffffc00 == 0x5ac00800
            || w & 0xfffffc00 == 0xdac00c00 =>
        {
            let value = if i.field(10, 2) == 0 {
                b.reverse_bits(reg(n))
            } else {
                b.alu(ReverseBytes, reg(n), Imm(0))
            };
            let value = if bits == 64 && i.field(10, 2) == 2 {
                shifted(b, value, 3, Imm(32), 64)
            } else {
                b.alu(Shr, value, Imm((64 - bits).into()))
            };
            put(b, d, value)
        }
        _ if w & 0x7fe00000 == 0x1b000000 => {
            let product = b.alu(Mul, reg(n), reg(m));
            let result = b.alu(if i.bit(15) { Sub } else { Add }, reg(i.r(10)), product);
            put(b, d, b.low(result, bits))
        }
        _ if w & 0x3fe00800 == 0x1a800000 => {
            let cond = b.condition(i.field(12, 4) as u8);
            let mut other = reg(m);
            if i.bit(30) {
                other = b.alu(Xor, other, Imm(u64::MAX))
            }
            if i.bit(10) {
                other = b.alu(Add, other, Imm(1))
            }
            put(b, d, b.low(b.select(cond, reg(n), other), bits))
        }
        _ if w & 0x7fe0f000 == 0x1ac02000 => {
            let count = b.low(reg(m), if bits == 64 { 6 } else { 5 });
            put(b, d, shifted(b, reg(n), i.field(10, 2), count, bits))
        }
        _ if w & 0xbf200000 == 0x0c000000 => structures(b, &i)?,
        _ if w & 0x3b000000 == 0x18000000 && !i.bit(26) => {
            let addr = Imm(pc.wrapping_add(i.offset(5, 19, 2)));
            let value = match i.field(30, 2) {
                0 => b.load(addr, 32),
                1 => b.load(addr, 64),
                2 => b.signed(b.load(addr, 32), 32),
                _ => return None,
            };
            put(b, d, value)
        }
        _ if w & 0xfffff0ff == 0xd503305f => b.write(crate::RESERVATION, Imm(0)),
        _ if w & 0x3fa07c00 == 0x08007c00 => {
            let width = 8 << i.field(30, 2);
            let addr = Reg(n);
            let tag = b.alu(Or, addr, Imm(u64::from(width) << 32));
            if i.bit(22) {
                if m != SP {
                    return None;
                }
                let value = b.load(addr, width);
                b.write(crate::RESERVATION, tag);
                b.write(crate::EXPECTED, value);
                put(b, d, value);
                if i.bit(15) {
                    b.fence()
                }
            } else {
                if m == SP || m == d || m == n {
                    return None;
                }
                let held = b.alu(Eq, Reg(crate::RESERVATION), tag);
                b.step(crate::ir::Op::SkipZero(Some(m)), held, Imm(next));
                let old = b.atomic(Atomic::Compare(crate::EXPECTED), width, addr, reg(d));
                b.write(m, b.invert(b.alu(Eq, old, Reg(crate::EXPECTED))));
                b.jump(Imm(next), Exit::Direct(next))
            }
        }
        _ if w & 0xfffff0ff == 0xd50330bf || w & 0xfffff0ff == 0xd503309f => b.fence(),
        _ if w & 0x3fbffc00 == 0x089ffc00 => {
            let width = 8 << i.field(30, 2);
            if i.bit(22) {
                put(b, d, b.load(Reg(n), width));
                b.fence()
            } else {
                b.fence();
                b.store(Reg(n), width, reg(d));
                b.fence()
            }
        }
        _ if w & 0x3f200c00 == 0x38200000 => {
            let kind = match i.field(12, 4) {
                0 => Atomic::Add,
                1 => Atomic::And,
                2 => Atomic::Xor,
                3 => Atomic::Or,
                8 => Atomic::Swap,
                _ => return None,
            };
            let width = 8 << i.field(30, 2);
            let source = if matches!(kind, Atomic::And) {
                b.alu(Xor, reg(m), Imm(u64::MAX))
            } else {
                reg(m)
            };
            put(b, d, b.atomic(kind, width, Reg(n), source))
        }
        _ if w & 0x3fa07c00 == 0x08a07c00 && m != SP => {
            let width = 8 << i.field(30, 2);
            put(b, m, b.atomic(Atomic::Compare(m), width, Reg(n), reg(d)))
        }
        _ if w & 0x3a000000 == 0x28000000 => pair(b, &i)?,
        _ if w & 0x3a000000 == 0x38000000 => single(b, &i)?,
        _ => simd(b, &i)?,
    }
    Some(4)
}

fn shifted(b: &Builder, x: Value, kind: u32, count: Value, bits: u8) -> Value {
    let low = b.low(x, bits);
    let v = match kind {
        0 => b.alu(Shl, x, count),
        1 => b.alu(Shr, low, count),
        2 => b.alu(Sar, b.signed(x, bits), count),
        _ => b.alu(
            Or,
            b.alu(Shr, low, count),
            b.alu(Shl, x, b.alu(Sub, Imm(bits.into()), count)),
        ),
    };
    b.low(v, bits)
}

fn extend(b: &Builder, x: Value, option: u32, shift: u32) -> Value {
    let width = 8 << (option & 3);
    let value = if option & 4 != 0 {
        b.signed(x, width)
    } else {
        b.low(x, width)
    };
    b.alu(Shl, value, Imm(shift.into()))
}

fn shifted_operand(i: &Word, op: Alu) -> crate::ir::Shifted {
    use crate::ir::ShiftKind::*;
    crate::ir::Shifted {
        op,
        bits: i.bits(),
        lhs: i.r(5),
        rhs: i.r(16),
        kind: [Left, Right, SignedRight, RotateRight][i.field(22, 2) as usize],
        count: i.field(10, 6) as u8,
        invert: i.bit(21),
    }
}

fn add_sub(b: &Builder, i: &Word) -> Option<()> {
    let bits = i.bits();
    let (d, n, m) = (i.r(0), i.r(5), i.r(16));
    let (x, y) = if !i.bit(27) {
        (
            Reg(n),
            Imm(u64::from(i.field(10, 12)) << if i.bit(22) { 12 } else { 0 }),
        )
    } else if i.bit(21) {
        if i.field(22, 2) != 0 || i.field(10, 3) > 4 {
            return None;
        }
        (Reg(n), extend(b, reg(m), i.field(13, 3), i.field(10, 3)))
    } else {
        let count = i.field(10, 6);
        if i.field(22, 2) == 3 || count >= bits.into() {
            return None;
        }
        (
            reg(n),
            shifted(b, reg(m), i.field(22, 2), Imm(count.into()), bits),
        )
    };
    let op = if i.bit(30) { Sub } else { Add };
    if i.bit(27) && !i.bit(21) {
        b.shifted.set(Some(shifted_operand(i, op)));
    }
    let result = b.low(b.alu(op, x, y), bits);
    if i.bit(29) {
        b.arithmetic.set(Some(crate::ir::Arithmetic {
            carry: crate::ir::Carry::Output,
            op,
            args: [x, y],
            bits,
            dst: (d != SP).then_some(d),
            live: 0,
        }));
        b.flags(op, b.low(x, bits), b.low(y, bits), result, bits)
    }
    if !i.bit(29) && (!i.bit(27) || i.bit(21)) {
        b.write(d, result)
    } else {
        put(b, d, result)
    }
    Some(())
}

/// DecodeBitMasks for a logical immediate. The highest set bit of
/// N:NOT(imms) gives the width of the repeated element.
fn pattern(i: &Word) -> Option<u64> {
    let s = i.field(10, 6);
    let encoded = (i.field(22, 1) << 6) | (!s & 63);
    if encoded < 2 || (!i.bit(31) && i.bit(22)) {
        return None;
    }
    let width = 1u32 << (31 - encoded.leading_zeros());
    let ones = (s & (width - 1)) + 1;
    if ones == width {
        return None;
    }
    let mut value = 0;
    for pos in (0..64).step_by(width as usize) {
        value |= mask(ones as u8) << pos;
    }
    Some(value.rotate_right(i.field(16, 6)))
}

fn logical(b: &Builder, i: &Word) -> Option<()> {
    let bits = i.bits();
    let immediate = !i.bit(27);
    let y = if immediate {
        Imm(pattern(i)?)
    } else {
        let count = i.field(10, 6);
        if count >= bits.into() {
            return None;
        }
        let v = shifted(b, reg(i.r(16)), i.field(22, 2), Imm(count.into()), bits);
        if i.bit(21) {
            b.alu(Xor, v, Imm(u64::MAX))
        } else {
            v
        }
    };
    let op: [Alu; 4] = [And, Or, Xor, And];
    let op = op[i.field(29, 2) as usize];
    if !immediate {
        b.shifted.set(Some(shifted_operand(i, op)));
    }
    let x = reg(i.r(5));
    let result = b.low(b.alu(op, x, y), bits);
    if i.field(29, 2) == 3 {
        let d = i.r(0);
        b.arithmetic.set(Some(crate::ir::Arithmetic {
            carry: crate::ir::Carry::Output,
            op,
            args: [x, y],
            bits,
            dst: (d != SP).then_some(d),
            live: 0,
        }));
        b.flags(op, x, y, result, bits);
        put(b, i.r(0), result)
    } else if immediate {
        b.write(i.r(0), result)
    } else {
        put(b, i.r(0), result)
    }
    Some(())
}

fn bitfield(b: &Builder, i: &Word) -> Option<()> {
    let bits = i.bits();
    let (r, s) = (i.field(16, 6) as u8, i.field(10, 6) as u8);
    if i.bit(22) != i.bit(31) || r >= bits || s >= bits {
        return None;
    }
    let (start, len, shift) = if s >= r {
        (r, s - r + 1, 0)
    } else {
        (0, s + 1, bits - r)
    };
    let field = b.alu(Shr, reg(i.r(5)), Imm(start.into()));
    let signed = i.field(29, 2) == 0;
    let field = if signed {
        b.signed(field, len)
    } else {
        b.low(field, len)
    };
    let field = b.alu(Shl, field, Imm(shift.into()));
    let value = match i.field(29, 2) {
        0 | 2 => field,
        1 => b.alu(
            Or,
            field,
            b.alu(And, reg(i.r(0)), Imm(!(mask(len) << shift))),
        ),
        _ => return None,
    };
    put(b, i.r(0), b.low(value, bits));
    Some(())
}

fn transfer(b: &Builder, addr: Value, r: u8, bits: u8, load: bool, vector: bool) {
    if vector {
        let lo = crate::VECTOR + 2 * r;
        let second = b.alu(Add, addr, Imm(8));
        if load {
            b.write(lo, b.load(addr, bits.min(64)));
            b.write(
                lo + 1,
                if bits == 128 {
                    b.load(second, 64)
                } else {
                    Imm(0)
                },
            );
        } else {
            b.store(addr, bits.min(64), Reg(lo));
            if bits == 128 {
                b.store(second, 64, Reg(lo + 1))
            }
        }
    } else if load {
        put(b, r, b.load(addr, bits))
    } else {
        b.store(addr, bits, reg(r))
    }
}

fn pair(b: &Builder, i: &Word) -> Option<()> {
    let (r, t, n) = (i.r(0), i.r(10), i.r(5));
    let load = i.bit(22);
    let vector = i.bit(26);
    let mode = i.field(23, 2);
    let signed_pair = !vector && i.field(30, 2) == 1;
    let scale = match (vector, i.field(30, 2)) {
        (false, 1) if load && mode != 0 => 2,
        (false, 0) => 2,
        (false, 2) => 3,
        (true, v @ 0..=2) => v + 2,
        _ => return None,
    };
    if load && r == t {
        return None;
    }
    let updated = b.alu(Add, Reg(n), Imm(i.offset(15, 7, scale)));
    let addr = if mode == 1 { Reg(n) } else { updated };
    if mode & 1 != 0 {
        if !vector && n != SP && (r == n || t == n) {
            return None;
        }
        b.write(n, updated)
    }
    let second = b.alu(Add, addr, Imm(1 << scale));
    for (address, register) in [(addr, r), (second, t)] {
        if signed_pair {
            put(b, register, b.signed(b.load(address, 32), 32))
        } else {
            transfer(b, address, register, 8 << scale, load, vector)
        }
    }
    Some(())
}

fn single(b: &Builder, i: &Word) -> Option<()> {
    let (r, n) = (i.r(0), i.r(5));
    let vector = i.bit(26);
    let op = i.field(22, 2);
    let scale = match (vector, op, i.field(30, 2)) {
        (true, 2 | 3, 0) => 4,
        (true, 2 | 3, _) | (false, 2, 3) | (false, 3, 2 | 3) => return None,
        (_, _, s) => s,
    };
    let addr = if i.bit(24) {
        b.alu(Add, Reg(n), Imm(u64::from(i.field(10, 12)) << scale))
    } else if i.bit(21) {
        if i.field(10, 2) != 2 || !i.bit(14) {
            return None;
        }
        let offset = extend(
            b,
            reg(i.r(16)),
            i.field(13, 3),
            if i.bit(12) { scale } else { 0 },
        );
        b.alu(Add, Reg(n), offset)
    } else {
        let mode = i.field(10, 2);
        if mode == 2 {
            return None;
        }
        let updated = b.alu(Add, Reg(n), Imm(i.offset(12, 9, 0)));
        if mode != 0 {
            if !vector && n != SP && n == r {
                return None;
            }
            b.write(n, updated)
        }
        if mode == 1 {
            Reg(n)
        } else {
            updated
        }
    };
    let bits = 8 << scale;
    if vector && bits == 128 {
        b.transfer(addr, crate::VECTOR + r * 2, op & 1 != 0);
    } else if !vector && op >= 2 {
        let v = b.signed(b.load(addr, bits), bits);
        put(b, r, if op == 3 { b.low(v, 32) } else { v })
    } else {
        transfer(b, addr, r, bits, op & 1 != 0, vector)
    }
    Some(())
}

fn condition_flags(b: &Builder, i: &Word, cond: Value) {
    for (bit, slot) in [crate::V, crate::C, crate::Z, crate::N]
        .into_iter()
        .enumerate()
    {
        b.flag(slot, |v| {
            b.select(cond, v, Imm(u64::from(i.bit(bit as u32))))
        })
    }
}

/// VFPExpandImm. The leading exponent bit is the complement of the
/// repeated bit, and six bits supply the exponent tail and fraction.
fn float_immediate(imm: u32, bits: u8) -> u64 {
    let exponent = if bits == 32 { 8 } else { 11 };
    let fraction = bits - exponent - 1;
    let sign = u64::from(imm >> 7) << (bits - 1);
    let prefix = if imm & 64 == 0 {
        1 << (exponent - 1)
    } else {
        mask(exponent - 3) << 2
    };
    sign | (prefix << fraction) | (u64::from(imm & 63) << (fraction - 4))
}

fn simd(b: &Builder, i: &Word) -> Option<()> {
    use crate::{
        simd::{Float, Lane},
        VECTOR,
    };
    let w = i.0;
    let (d, n, m) = (i.r(0), i.r(5), i.r(16));
    let (dst, x, y) = (VECTOR + d * 2, VECTOR + n * 2, VECTOR + m * 2);
    let bits = if i.bit(22) { 64 } else { 32 };
    let scalar = |v| {
        b.write(dst, b.low(v, bits));
        b.write(dst + 1, Imm(0))
    };
    let a = b.low(Reg(x), bits);
    let c = b.low(Reg(y), bits);
    match w {
        _ if matches!(
            w & 0xbfa0fc00,
            0x0e20d400 | 0x0ea0d400 | 0x2e20dc00 | 0x2e20fc00
        ) =>
        {
            if bits == 64 && !i.bit(30) {
                return None;
            }
            let op = match w & 0xbfa0fc00 {
                0x0e20d400 => Float::Add,
                0x0ea0d400 => Float::Sub,
                0x2e20dc00 => Float::Mul,
                _ => Float::Div,
            };
            for half in 0..2 {
                let value = if half == 0 || i.bit(30) {
                    b.packed_float(op, bits, Reg(x + half), Reg(y + half))
                } else {
                    Imm(0)
                };
                b.write(dst + half, value)
            }
        }
        _ if matches!(w & 0xffe0fc00, 0x5ee08400 | 0x7ee08400 | 0x7ee08c00) => {
            let value = if i.bit(11) {
                b.alu(Sub, Imm(0), b.alu(Eq, Reg(x), Reg(y)))
            } else {
                b.alu(if i.bit(29) { Sub } else { Add }, Reg(x), Reg(y))
            };
            b.write(dst, value);
            b.write(dst + 1, Imm(0))
        }
        _ if w & 0xbffffc00 == 0x2e205800 => {
            b.write(dst, b.alu(Xor, Reg(x), Imm(u64::MAX)));
            b.write(
                dst + 1,
                if i.bit(30) {
                    b.alu(Xor, Reg(x + 1), Imm(u64::MAX))
                } else {
                    Imm(0)
                },
            )
        }
        _ if w & 0xbf3ffc00 == 0x0e212800
            || w & 0x9f20dc00 == 0x0e204000
            || (w & 0xbfc0f400 == 0x0f008400 && i.field(19, 4) != 0) =>
        {
            narrow(b, i, dst, x, y)?
        }
        _ if w & 0xbf3ffc00 == 0x2e213800
            || (w & 0x9fc0fc00 == 0x0f00a400 && i.field(19, 4) != 0)
            || w & 0x9f20dc00 == 0x0e201000 =>
        {
            widen(b, i, dst, x, y)?
        }
        _ if w & 0xbf80ec00 == 0x2f004400 && i.field(19, 4) != 0 => {
            let imm = i.field(16, 7) as u8;
            let width = 1u8 << (7 - imm.leading_zeros());
            if width == 64 && !i.bit(30) {
                return None;
            }
            let left = i.bit(12);
            let count = if left { imm - width } else { width * 2 - imm };
            let low = |n| if n == 0 { 0 } else { mask(n) };
            let keep = if left {
                low(count)
            } else {
                mask(width) ^ low(width - count)
            };
            let keep = Imm(keep * (u64::MAX / mask(width)));
            for half in 0..2 {
                let v = if half == 0 || i.bit(30) {
                    let shifted =
                        b.shift_lanes(if left { Shl } else { Shr }, width, Reg(x + half), count);
                    b.alu(Or, shifted, b.alu(And, Reg(dst + half), keep))
                } else {
                    Imm(0)
                };
                b.write(dst + half, v)
            }
        }
        _ if w & 0xff20fc00 == 0x7e202c00 => {
            let width = 8 << i.field(22, 2);
            let a = b.low(Reg(x), width);
            let c = b.low(Reg(y), width);
            let borrow = b.alu(Less, a, c);
            b.write(dst, b.select(borrow, Imm(0), b.alu(Sub, a, c)));
            b.write(dst + 1, Imm(0));
            b.write(
                crate::FPSR,
                b.alu(Or, Reg(crate::FPSR), b.alu(Shl, borrow, Imm(27))),
            );
        }
        _ if w & 0x7fbefc00 == 0x1e380000 => {
            put(b, d, b.truncate_float(bits, a, i.bits(), i.bit(16)))
        }
        _ if w & 0x7fbefc00 == 0x1e220000 => scalar(b.int_float(bits, reg(n), i.bits(), i.bit(16))),
        _ if w & 0xffa01fe0 == 0x1e201000 => scalar(Imm(float_immediate(i.field(13, 8), bits))),
        _ if w & 0xffa00c00 == 0x1e200400 => {
            b.compare_float(bits, a, c);
            condition_flags(b, i, b.condition(i.field(12, 4) as u8))
        }
        _ if w & 0xffa0cc00 == 0x1e200800 => {
            let op = [Float::Mul, Float::Div, Float::Add, Float::Sub][i.field(12, 2) as usize];
            b.scalar.set(Some(crate::simd::Scalar {
                guest: b.guest,
                op,
                bits,
                dst,
                x,
                y,
            }));
            scalar(b.float(op, bits, a, c))
        }
        _ if w & 0xffbffc00 == 0x1e204000 => scalar(a),
        _ if w & 0xffa0fc07 == 0x1e202000 => {
            if i.bit(3) && m != 0 {
                return None;
            }
            b.compare_float(bits, a, if i.bit(3) { Imm(0) } else { c })
        }
        _ if w & 0x7fbffc00 == 0x1e260000 && i.bit(31) == i.bit(22) => put(b, d, a),
        _ if w & 0x7fbffc00 == 0x1e270000 && i.bit(31) == i.bit(22) => scalar(reg(n)),
        _ if matches!(w & 0x9f80fc00, 0x0f000400 | 0x0f005400) && i.field(19, 4) != 0
            || matches!(w & 0xdf80fc00, 0x5f000400 | 0x5f005400) =>
        {
            let imm = i.field(16, 7) as u8;
            let width = 1u8.checked_shl(7u32.checked_sub(imm.leading_zeros())?)?;
            let scalar = i.bit(28);
            if width < 8 || (width == 64 && !i.bit(30)) || (scalar && width != 64) {
                return None;
            }
            let (op, count) = if i.bit(12) {
                if i.bit(29) {
                    return None;
                }
                (Shl, imm - width)
            } else {
                (if i.bit(29) { Shr } else { Sar }, 2 * width - imm)
            };
            b.write(dst, b.shift_lanes(op, width, Reg(x), count));
            b.write(
                dst + 1,
                if !scalar && i.bit(30) {
                    b.shift_lanes(op, width, Reg(x + 1), count)
                } else {
                    Imm(0)
                },
            );
        }
        _ if w & 0x9ff80c00 == 0x0f000400 => modified_immediate(b, i, dst)?,
        _ if w & 0xbfe08c00 == 0x0e000000 => {
            let words = (i.field(13, 2) + 1) * 2;
            for half in 0..2 {
                let mut result = Imm(0);
                if half == 0 || i.bit(30) {
                    for bit in (0..64).step_by(8) {
                        let index = b.low(b.alu(Shr, Reg(y + half), Imm(bit)), 8);
                        let mut word = Reg(x);
                        for part in 1..words {
                            let slot = VECTOR + (2 * n + part as u8) % 64;
                            let selected = b.alu(Eq, b.alu(Shr, index, Imm(3)), Imm(part.into()));
                            word = b.select(selected, Reg(slot), word)
                        }
                        // The scalar shift masks its count to six bits.
                        let byte = b.alu(Shr, word, b.alu(Shl, index, Imm(3)));
                        let fallback = if i.bit(12) {
                            b.alu(Shr, Reg(dst + half), Imm(bit))
                        } else {
                            Imm(0)
                        };
                        let valid = b.alu(Less, index, Imm(u64::from(words * 8)));
                        let lane = b.low(b.select(valid, byte, fallback), 8);
                        result = b.alu(Or, result, b.alu(Shl, lane, Imm(bit)))
                    }
                }
                b.write(dst + half, result)
            }
        }
        _ if matches!(w & 0xbf20bc00, 0x0e001800 | 0x0e002800) => {
            let width = 8 << i.field(22, 2);
            if width == 64 && !i.bit(30) {
                return None;
            }
            let count = if i.bit(30) { 128 / width } else { 64 / width };
            let mut result = [Imm(0); 2];
            // UZP concatenates the even or odd lanes. TRN alternates
            // sources while selecting the same parity in each pair.
            for j in 0..count {
                let (base, pair) = if i.bit(13) {
                    (if j % 2 == 0 { x } else { y }, j / 2)
                } else {
                    (if j < count / 2 { x } else { y }, j % (count / 2))
                };
                let bit = (pair * 2 + u8::from(i.bit(14))) * width;
                let lane = b.low(
                    b.alu(Shr, Reg(base + bit / 64), Imm(u64::from(bit % 64))),
                    width,
                );
                let out = j * width;
                let word = &mut result[usize::from(out / 64)];
                *word = b.alu(Or, *word, b.alu(Shl, lane, Imm(u64::from(out % 64))));
            }
            b.write(dst, result[0]);
            b.write(dst + 1, result[1])
        }
        _ if w & 0xbf20bc00 == 0x0e003800 => {
            let bits = 8 << i.field(22, 2);
            let high = u8::from(i.bit(14));
            if bits == 64 && !i.bit(30) {
                return None;
            }
            let part = |base| {
                if i.bit(30) {
                    Reg(base + high)
                } else {
                    b.alu(Shr, Reg(base), Imm(32 * u64::from(high)))
                }
            };
            let halves = b.interleave(bits, part(x), part(y));
            b.write(dst, halves[0]);
            b.write(dst + 1, if i.bit(30) { halves[1] } else { Imm(0) })
        }
        _ if matches!(w & 0x9f20fc00, 0x0e20a400 | 0x0e20ac00) || w & 0xbf20fc00 == 0x0e20bc00 => {
            let width = 8 << i.field(22, 2);
            let add = i.bit(12);
            if width == 64 && (!add || !i.bit(30)) {
                return None;
            }
            let count = if i.bit(30) { 128 / width } else { 64 / width };
            let mut result = [Imm(0); 2];
            for j in 0..count {
                let base = if j < count / 2 { x } else { y };
                let lane = |k: u8| {
                    let bit = (2 * j % count + k) * width;
                    b.low(
                        b.alu(Shr, Reg(base + bit / 64), Imm(u64::from(bit % 64))),
                        width,
                    )
                };
                let (a, c) = (lane(0), lane(1));
                let value = if add {
                    b.low(b.alu(Add, a, c), width)
                } else {
                    let key = |v| {
                        if i.bit(29) {
                            v
                        } else {
                            b.alu(Xor, v, Imm(1 << (width - 1)))
                        }
                    };
                    let less = b.alu(Less, key(a), key(c));
                    if i.bit(11) {
                        b.select(less, a, c)
                    } else {
                        b.select(less, c, a)
                    }
                };
                let bit = j * width;
                let part = &mut result[usize::from(bit / 64)];
                *part = b.alu(Or, *part, b.alu(Shl, value, Imm(u64::from(bit % 64))))
            }
            b.write(dst, result[0]);
            b.write(dst + 1, result[1])
        }
        _ if w & 0x9f3efc00 == 0x0e30a800 || w & 0xbf3ffc00 == 0x0e31b800 => {
            let width = 8 << i.field(22, 2);
            if width == 64 || (width == 32 && !i.bit(30)) {
                return None;
            }
            let key = |v| {
                if i.bit(29) {
                    v
                } else {
                    b.alu(Xor, v, Imm(1 << (width - 1)))
                }
            };
            let mut result = b.low(Reg(x), width);
            let count = if i.bit(30) { 128 } else { 64 };
            for bit in (width..count).step_by(width as usize) {
                let v = b.low(
                    b.alu(Shr, Reg(x + bit / 64), Imm(u64::from(bit % 64))),
                    width,
                );
                result = if i.bit(12) {
                    b.alu(Add, result, v)
                } else {
                    let less = b.alu(Less, key(v), key(result));
                    if i.bit(16) {
                        b.select(less, v, result)
                    } else {
                        b.select(less, result, v)
                    }
                }
            }
            b.write(dst, b.low(result, width));
            b.write(dst + 1, Imm(0))
        }
        _ if matches!(
            w & 0xbf3ffc00,
            0x0e209800 | 0x0e208800 | 0x2e208800 | 0x2e209800 | 0x0e20a800
        ) =>
        {
            let width = 8 << i.field(22, 2);
            if width == 64 && !i.bit(30) {
                return None;
            }
            for half in 0..2 {
                let source = Reg(x + half);
                let value = if half == 1 && !i.bit(30) {
                    Imm(0)
                } else {
                    let greater = |v, t| b.lanes(Lane::Greater(true), width, v, t);
                    match w & 0xbf3ffc00 {
                        0x0e209800 => b.packed(Eq, width, source, Imm(0)),
                        0x0e208800 => greater(source, Imm(0)),
                        0x2e208800 => b.alu(Xor, greater(Imm(0), source), Imm(u64::MAX)),
                        0x2e209800 => b.alu(Xor, greater(source, Imm(0)), Imm(u64::MAX)),
                        _ => greater(Imm(0), source),
                    }
                };
                b.write(dst + half, value)
            }
        }
        _ if w & 0xbf3ffc00 == 0x2e204800 => {
            let width = 8 << i.field(22, 2);
            if width == 64 {
                return None;
            }
            for half in 0..2 {
                let v = if half == 0 || i.bit(30) {
                    b.lanes(Lane::LeadingZeros, width, Reg(x + half), Imm(0))
                } else {
                    Imm(0)
                };
                b.write(dst + half, v)
            }
        }
        _ if w & 0xbf3ffc00 == 0x0e200800 => {
            // REV64 reverses the lane order within each 64-bit half.
            let size = i.field(22, 2);
            if size == 3 {
                return None;
            }
            for half in 0..2 {
                let mut v = Reg(x + half);
                for stride in size..3 {
                    let shift = 8 << stride;
                    let low = u64::MAX / ((1u64 << shift) + 1);
                    let even = b.alu(Shl, b.alu(And, v, Imm(low)), Imm(shift));
                    let odd = b.alu(And, b.alu(Shr, v, Imm(shift)), Imm(low));
                    v = b.alu(Or, even, odd)
                }
                b.write(dst + half, if half == 1 && !i.bit(30) { Imm(0) } else { v })
            }
        }
        _ if w & 0xbfe08400 == 0x2e000000 => {
            let index = i.field(11, 4);
            let q = i.bit(30);
            if !q && index >= 8 {
                return None;
            }
            let parts = if q {
                [x, x + 1, y, y + 1]
            } else {
                [x, y, 0, 0]
            };
            let shift = u64::from(index % 8) * 8;
            for half in 0..2 {
                let n = (index / 8) as usize + half;
                let value = if !q && half == 1 {
                    Imm(0)
                } else if shift == 0 {
                    Reg(parts[n])
                } else {
                    b.alu(
                        Or,
                        b.alu(Shr, Reg(parts[n]), Imm(shift)),
                        b.alu(Shl, Reg(parts[n + 1]), Imm(64 - shift)),
                    )
                };
                b.write(dst + half as u8, value)
            }
        }
        _ => {
            let logic = w & 0xbfe0fc00;
            let packed = w & 0xbf20fc00;
            if i.bit(30) {
                use crate::simd::Packed as P;
                let bits = 8 << i.field(22, 2);
                let op = match logic {
                    0x0e201c00 => Some(P::And),
                    0x0ea01c00 => Some(P::Or),
                    0x2e201c00 => Some(P::Xor),
                    0x0e601c00 => Some(P::Bic),
                    0x2e206c00 | 0x0e606c00 => Some(P::Min),
                    0x2e206400 | 0x0e606400 => Some(P::Max),
                    _ => match packed {
                        0x0e208400 => Some(P::Add),
                        0x2e208400 => Some(P::Sub),
                        0x2e208c00 if bits < 64 => Some(P::Equal),
                        0x0e203400 if bits < 64 => Some(P::Greater),
                        0x0e209c00 if bits == 16 => Some(P::Mul),
                        _ => None,
                    },
                };
                if let Some(op) = op {
                    b.vector.set(Some(crate::simd::Vector {
                        dst,
                        x,
                        y,
                        op,
                        bits,
                    }));
                }
            }
            for half in 0..2 {
                let (a, c) = (Reg(x + half), Reg(y + half));
                let value = match logic {
                    0x0e201c00 => b.alu(And, a, c),
                    0x2e601c00 | 0x2ea01c00 | 0x2ee01c00 => {
                        let old = Reg(dst + half);
                        let (mask, yes, no) = match logic {
                            0x2e601c00 => (old, a, c),
                            0x2ea01c00 => (c, a, old),
                            _ => (c, old, a),
                        };
                        b.alu(Xor, no, b.alu(And, mask, b.alu(Xor, yes, no)))
                    }
                    _ if matches!(packed & !0x20000000, 0x0e204400 | 0x0e203c00)
                        || packed == 0x0e208c00 =>
                    {
                        let width = 8 << i.field(22, 2);
                        if width == 64 && !i.bit(30) {
                            return None;
                        }
                        if packed == 0x0e208c00 {
                            b.lanes(Lane::Test, width, a, c)
                        } else if i.bit(11) {
                            b.alu(
                                Xor,
                                b.lanes(Lane::Greater(!i.bit(29)), width, c, a),
                                Imm(u64::MAX),
                            )
                        } else {
                            b.lanes(Lane::Shift(!i.bit(29)), width, a, c)
                        }
                    }
                    0x0ea01c00 => b.alu(Or, a, c),
                    0x2e201c00 => b.alu(Xor, a, c),
                    0x0e601c00 => b.alu(And, a, b.alu(Xor, c, Imm(u64::MAX))),
                    _ if matches!(packed & !0x20000000, 0x0e203400 | 0x0e206400 | 0x0e206c00) => {
                        let signed = !i.bit(29);
                        let width = 8 << i.field(22, 2);
                        let how = match packed & !0x20000000 {
                            0x0e203400 if width != 64 || i.bit(30) => Lane::Greater(signed),
                            0x0e206400 if width != 64 => Lane::Max(signed),
                            0x0e206c00 if width != 64 => Lane::Min(signed),
                            _ => return None,
                        };
                        b.lanes(how, width, a, c)
                    }
                    _ => {
                        let op = match packed {
                            0x0e208400 => Add,
                            0x2e208400 => Sub,
                            0x2e208c00 => Eq,
                            0x0e209c00 if i.field(22, 2) != 3 => Mul,
                            _ => return None,
                        };
                        let width = 8 << i.field(22, 2);
                        if width == 64 && !i.bit(30) {
                            return None;
                        }
                        b.packed(op, width, a, c)
                    }
                };
                b.write(
                    dst + half,
                    if half == 1 && !i.bit(30) {
                        Imm(0)
                    } else {
                        value
                    },
                )
            }
        }
    }
    Some(())
}

/// AdvSIMDExpandImm. Even modes move a literal, odd modes below 12
/// combine it with the old vector. The last four modes encode masks
/// and floating-point constants.
fn modified_immediate(b: &Builder, i: &Word, dst: u8) -> Option<()> {
    let mode = i.field(12, 4);
    let inv = i.bit(29);
    let byte = (i.field(16, 3) << 5) | i.field(5, 5);
    let repeat = |x: u64, width| x * (u64::MAX / mask(width));
    let shifted = |n| u64::from(byte) << n;
    let mut value = match mode {
        0..=7 => repeat(shifted(8 * (mode / 2)), 32),
        8..=11 => repeat(shifted(8 * ((mode - 8) / 2)), 16),
        12 => repeat(shifted(8) | 255, 32),
        13 => repeat(shifted(16) | 65535, 32),
        14 if !inv => repeat(byte.into(), 8),
        14 => (0..8).fold(0u64, |v, n| {
            if byte & (1 << n) == 0 {
                v
            } else {
                v | (255u64 << (8 * n))
            }
        }),
        15 if !inv => repeat(float_immediate(byte, 32), 32),
        15 if i.bit(30) => float_immediate(byte, 64),
        _ => return None,
    };
    if inv && mode < 14 {
        value = !value
    }
    for half in 0..2 {
        let result = if half == 1 && !i.bit(30) {
            Imm(0)
        } else if mode < 12 && mode & 1 != 0 {
            b.alu(if inv { And } else { Or }, Reg(dst + half), Imm(value))
        } else {
            Imm(value)
        };
        b.write(dst + half, result)
    }
    Some(())
}

/// Multiple-structure transfers visit memory in lane order. LD1 and
/// ST1 repeat a one-register structure, even for a register list.
fn structures(b: &Builder, i: &Word) -> Option<()> {
    let (repeats, fields) = match i.field(12, 4) {
        0 => (1, 4),
        2 => (4, 1),
        4 => (1, 3),
        6 => (3, 1),
        7 => (1, 1),
        8 => (1, 2),
        10 => (2, 1),
        _ => return None,
    };
    let (d, n, m) = (i.r(0), i.r(5), i.r(16));
    let wide = i.bit(30);
    let width = 8 << i.field(10, 2);
    if (!i.bit(23) && m != 0) || (!wide && width == 64 && fields != 1) {
        return None;
    }
    let bits = if fields == 1 { 64 } else { width };
    let lanes = if wide { 128 / bits } else { 64 / bits };
    let mut offset = 0u64;
    for r in 0..repeats {
        let mut values = [[Imm(0); 2]; 4];
        let base = |f| crate::VECTOR + 2 * ((d + r + f) & 31);
        for lane in 0..lanes {
            let half = lane * bits / 64;
            let shift = Imm(u64::from(lane * bits % 64));
            for f in 0..fields {
                let addr = b.alu(Add, Reg(n), Imm(offset));
                if i.bit(22) {
                    let v = &mut values[f as usize][half as usize];
                    *v = b.alu(Or, *v, b.alu(Shl, b.load(addr, bits), shift));
                } else {
                    b.store(addr, bits, b.alu(Shr, Reg(base(f) + half), shift));
                }
                offset += u64::from(bits / 8);
            }
        }
        if i.bit(22) {
            for f in 0..fields {
                let [lo, hi] = values[f as usize];
                b.write(base(f), lo);
                b.write(base(f) + 1, hi);
            }
        }
    }
    if i.bit(23) {
        let delta = if m == SP { Imm(offset) } else { Reg(m) };
        b.write(n, b.alu(Add, Reg(n), delta))
    }
    Some(())
}

fn narrow(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let imm = i.field(16, 7) as u8;
    let shifted = i.bit(24);
    let width = if shifted {
        1u8 << (7 - imm.leading_zeros())
    } else {
        8 << i.field(22, 2)
    };
    if width == 64 {
        return None;
    }
    let (shift, round) = if shifted {
        (width * 2 - imm, i.bit(11))
    } else if i.bit(14) {
        (width, i.bit(29))
    } else {
        (0, false)
    };
    let mut result = Imm(0);
    for bit in (0..64u8).step_by(width as usize) {
        let lane = |base| b.alu(Shr, Reg(base + bit / 32), Imm(u64::from(2 * bit % 64)));
        let mut v = lane(x);
        if !shifted && i.bit(14) {
            v = b.alu(if i.bit(13) { Sub } else { Add }, v, lane(y))
        }
        if round {
            v = b.alu(Add, v, Imm(1 << (shift - 1)))
        }
        let low = b.low(b.alu(Shr, v, Imm(shift.into())), width);
        result = b.alu(Or, result, b.alu(Shl, low, Imm(bit.into())))
    }
    b.write(dst + u8::from(i.bit(30)), result);
    if !i.bit(30) {
        b.write(dst + 1, Imm(0))
    }
    Some(())
}

fn widen(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let imm = i.field(16, 7) as u8;
    let width = if i.bit(24) {
        1u8 << (7 - imm.leading_zeros())
    } else {
        8 << i.field(22, 2)
    };
    if width == 64 {
        return None;
    }
    let combine = !i.bit(24) && !i.bit(11);
    let source = Reg((if combine { y } else { x }) + u8::from(i.bit(30)));
    let shift = if i.bit(24) { imm - width } else { width };
    for half in 0..2 {
        let mut word = Imm(0);
        for bit in (0..64u8).step_by(usize::from(width * 2)) {
            let part = b.alu(Shr, source, Imm(u64::from(32 * half + bit / 2)));
            let value = if i.bit(29) {
                b.low(part, width)
            } else {
                b.signed(part, width)
            };
            let v = if combine {
                let a = b.alu(Shr, Reg(x + half), Imm(bit.into()));
                b.alu(if i.bit(13) { Sub } else { Add }, a, value)
            } else {
                b.alu(Shl, value, Imm(shift.into()))
            };
            word = b.alu(Or, word, b.alu(Shl, b.low(v, width * 2), Imm(bit.into())))
        }
        b.write(dst + half, word)
    }
    Some(())
}
