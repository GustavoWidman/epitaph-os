//! A64 base encodings, Arm DDI 0602. Register 31 denotes SP only where
//! the encoding names it. Elsewhere a read gives zero and a write vanishes.

mod vector;
use vector::{simd, structures};

use crate::ir::{
    mask,
    Alu::{self, *},
    ArmForm, Atomic, Builder,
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
            let code = i.field(12, 4) as u8;
            if n != SP {
                b.arm.set(Some(ArmForm::Compare {
                    lhs: n,
                    rhs: if i.bit(11) { Imm(m.into()) } else { reg(m) },
                    bits,
                    op,
                    cond: code,
                    fallback: (w & 15) as u8,
                }));
            }
            let cond = b.condition(code);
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
        _ if w & 0xffdfffc0 == 0xd51b4400 => {
            // AArch64-only execution with exception traps disabled.
            // The AArch32 NZCV, vector length and stride fields are RES0.
            const CONTROL: u64 = 0x07c0_0000;
            const STATUS: u64 = 0x0800_009f;
            let (slot, mask) = if i.bit(5) {
                (crate::FPSR, STATUS)
            } else {
                (crate::FPCR, CONTROL)
            };
            if i.bit(21) {
                put(b, d, Reg(slot))
            } else {
                b.write(slot, b.alu(And, reg(d), Imm(mask)))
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
            if d != SP {
                b.arm.set(Some(ArmForm::Test {
                    reg: d,
                    bits,
                    bit: i.bit(25).then_some(i.r(19) | ((w >> 26) as u8 & 32)),
                    nonzero: i.bit(24),
                }));
            }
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
                3 => {
                    b.arm.set(Some(ArmForm::Keep {
                        reg: d,
                        bits,
                        shift: shift as u8,
                        value: i.field(5, 16) as u16,
                    }));
                    b.alu(Or, b.alu(And, reg(d), Imm(!(0xffff << shift))), Imm(imm))
                }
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
        _ if w & 0x7fe0e000 == 0x1ac04000 => {
            let width = 8 << i.field(10, 2);
            if i.bit(31) != (width == 64) {
                return None;
            }
            let op = crate::ir::Op::Crc {
                bits: width,
                castagnoli: i.bit(12),
            };
            put(b, d, b.step(op, reg(n), reg(m)));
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
                b.alu(Shr, b.reverse_bits(reg(n)), Imm((64 - bits).into()))
            } else {
                let swapped = b.alu(ReverseBytes(bits), reg(n), Imm(0));
                if bits == 64 && i.field(10, 2) == 2 {
                    shifted(b, swapped, 3, Imm(32), 64)
                } else {
                    swapped
                }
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
        _ if w & 0xbfa00000 == 0x88200000 => exclusive_pair(b, &i, next)?,
        _ if w & 0x3fa07c00 == 0x08007c00 => {
            let width = 8 << i.field(30, 2);
            let addr = Reg(n);
            let tag = reservation(b, addr, width, false);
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

/// Address bits 0..46 and distinct size tags for single and paired
/// reservations. A guest address can never overlap the size field.
fn reservation(b: &Builder, addr: Value, width: u8, pair: bool) -> Value {
    let tag = u64::from(width) | (u64::from(pair) << 8);
    b.alu(Or, addr, Imm(tag << 48))
}

fn exclusive_pair(b: &Builder, i: &Word, next: u64) -> Option<()> {
    let (first, second, base, status) = (i.r(0), i.r(10), i.r(5), i.r(16));
    let bits = if i.bit(30) { 64 } else { 32 };
    let addr = Reg(base);
    let tag = reservation(b, addr, bits, true);
    if i.bit(22) {
        if status != SP || first == second {
            return None;
        }
        let low = b.load(addr, 64);
        b.write(crate::RESERVATION, tag);
        b.write(crate::EXPECTED, low);
        if bits == 32 {
            put(b, first, b.low(low, 32));
            put(b, second, b.alu(Shr, low, Imm(32)));
        } else {
            let high = b.load(b.alu(Add, addr, Imm(8)), 64);
            b.write(crate::EXPECTED_HIGH, high);
            put(b, first, low);
            put(b, second, high);
        }
        if i.bit(15) {
            b.fence()
        }
    } else {
        if status == SP || [first, second, base].contains(&status) {
            return None;
        }
        let held = b.alu(Eq, Reg(crate::RESERVATION), tag);
        b.step(crate::ir::Op::SkipZero(Some(status)), held, Imm(next));
        let failed = if bits == 32 {
            let packed = b.alu(Or, b.low(reg(first), 32), b.alu(Shl, reg(second), Imm(32)));
            let old = b.atomic(Atomic::Compare(crate::EXPECTED), 64, addr, packed);
            b.invert(b.alu(Eq, old, Reg(crate::EXPECTED)))
        } else {
            b.step(
                crate::ir::Op::StoreExclusivePair(first, second),
                addr,
                Imm(0),
            )
        };
        put(b, status, failed);
        b.jump(Imm(next), Exit::Direct(next));
    }
    Some(())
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
            high_byte: false,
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
            high_byte: false,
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
    if !load && !vector {
        let delta = i.offset(15, 7, scale) as i32;
        b.arm.set(Some(ArmForm::StorePair {
            first: r,
            second: t,
            base: n,
            bits: 8 << scale,
            offset: if mode == 1 { 0 } else { delta },
            update: if mode & 1 == 0 { 0 } else { delta },
        }));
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
