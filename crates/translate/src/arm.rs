//! A64 base encodings, Arm DDI 0602. Register 31 denotes SP only where
//! the encoding names it. Elsewhere a read gives zero and a write vanishes.

mod bits;
mod clamped;
mod control;
mod convert;
mod doubling;
mod elements;
mod estimates;
mod floating;
mod halving;
mod integer;
mod lanes;
mod long;
mod memory;
mod precision;
mod saturating;
mod shifts;
mod vector;
use elements::structures;
use integer::{add_sub, bitfield, extend, logical, shifted};
use memory::{pair, single};
use vector::simd;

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
const CNTFRQ_EL0: u32 = 0xd53be000;
const CNTVCT_EL0: u32 = 0xd53be040;
const CTR_EL0: u32 = 0xd53b0020;
const IC_IVAU: u32 = 0xd50b7520;
const DCZID_EL0: u32 = 0xd53b00e0;
const DC_ZVA: u32 = 0xd50b7420;
const ISB: u32 = 0xd5033fdf;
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
        // HINT includes YIELD, event hints, disabled extensions and
        // unallocated encodings. None needs a guest state change.
        _ if w & 0xfffff01f == NOP => {}
        ISB | 0xd50330ff /* SB */ => b.ordered(),
        // FMADD, FMSUB, FNMADD and FNMSUB share the single-rounding
        // implementation with x86. FMSUB subtracts the product.
        _ if w & 0xff800000 == 0x1f000000 => {
            b.jump(Imm(next),Exit::Fma(crate::Fma {
                dst:d,
                bits: if i.bit(22) {64} else {32},
                count:1,
                operands:crate::simd::fused::Operands::Arm {
                    registers:[n,m,i.r(10)],element:None,
                    negate:i.bit(15)^i.bit(21),
                    subtract:i.bit(21),
                }
            }));
        }
        // FMLA and FMLS, vector or indexed element (including scalar).
        _ if w & 0xbf20fc00 == 0x0e20cc00 ||
            matches!(w & 0xbf80f400,0x0f801000|0x0f805000) ||
            matches!(w & 0xff80f400,0x5f801000|0x5f805000) => {
            let bits = if i.bit(22) {64} else {32};
            let indexed=i.bit(24);
            if bits==64 && (!i.bit(30) || indexed && i.bit(21)) {return None;}
            let element=indexed.then(|| if bits==64 { u8::from(i.bit(11)) } else {
                2*u8::from(i.bit(11))+u8::from(i.bit(21))
            });
            let count=if i.bit(28) {1} else if i.bit(30) {128/bits} else {64/bits};
            b.jump(Imm(next),Exit::Fma(crate::Fma {
                dst:d,bits,count,
                operands:crate::simd::fused::Operands::Arm {
                    registers:[n,m,d],element,
                    negate:if indexed {i.bit(14)} else {i.bit(23)},
                    subtract:false,
                }
            }));
        }
        // DC CVAC, CVAU and CIVAC, which Linux lets EL0 run like IC IVAU.
        // Preserve ordering with respect to publication.
        _ if matches!(w & !31, 0xd50b7a20 | 0xd50b7b20 | 0xd50b7e20) => b.ordered(),
        _ if w & !31 == IC_IVAU => b.exit.set(Some(Exit::Flush(d))),
        _ if w & !31 == CNTFRQ_EL0 => put(b, d, Imm(1_000_000_000)),
        _ if w & !31 == CNTVCT_EL0 => b.exit.set(Some(Exit::Counter(Some(d)))),
        // 64-byte lines. IDC and DIC are clear, so that programs name the
        // lines they change. Not every store to code is seen.
        _ if w & !31 == CTR_EL0 => put(b, d, Imm((1 << 31) | (4 << 16) | 4)),
        // Prefetch hints need no guest access and cannot fault.
        _ if matches!(w & 0xffc00000, 0xf9800000)
            || w & 0xffe04c00 == 0xf8a04800
            || w & 0xffe00c00 == 0xf8800000
            || w & 0xff000000 == 0xd8000000 => {}
        _ if w & !31 == DCZID_EL0 => put(b, d, Imm(memory::ZVA_WORDS_LOG2)),
        _ if w & !31 == DC_ZVA => memory::zero_block(b, reg(d)),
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
                b.forms.borrow_mut().arm = Some(ArmForm::Compare {
                    lhs: n,
                    rhs: if i.bit(11) { Imm(m.into()) } else { reg(m) },
                    bits,
                    op,
                    cond: code,
                    fallback: (w & 15) as u8,
                });
            }
            let cond = b.condition(code);
            b.flags(op, x, y, b.low(b.alu(op, x, y), bits), bits);
            condition_flags(b, &i, cond)
        }
        _ if matches!(w & 0xbfe0fc00, 0x0e003c00 | 0x0e002c00 | 0x0e001c00)
            || w & 0xffe08400 == 0x6e000400 => {
            let imm = i.field(16, 5);
            let size = imm.trailing_zeros();
            if size > 3 {
                return None;
            }
            let width = 8 << size;
            let bit = (imm >> (size + 1)) * u32::from(width);
            let at = Imm(u64::from(bit % 64));
            let half = (bit / 64) as u8;
            if !i.bit(29) && i.bit(13) {
                let lane = Reg(crate::VECTOR + 2 * n + half);
                let value = b.alu(Shr,lane,at);
                let output=if i.bit(30) {64} else {32};
                let value=if !i.bit(12) && width<output {
                    b.low(b.signed(value,width),output)
                }else if i.bit(12) && (width==64)==i.bit(30) {
                    b.low(value,width)
                }else {return None;};
                put(b,d,value)
            } else {
                if !i.bit(30) {
                    return None;
                }
                let dst = crate::VECTOR + 2 * d + half;
                let kept = b.alu(And, Reg(dst), Imm(!(mask(width) << (bit % 64))));
                let value=if i.bit(29){
                    let source=i.field(11,4) as u8 & !((1<<size)-1);
                    b.alu(Shr,Reg(crate::VECTOR+2*n+source/8),Imm(u64::from(source%8)*8))
                } else {reg(n)};
                b.write(dst, b.alu(Or, kept, b.alu(Shl, b.low(value, width), at)))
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
        _ if w & 0xffe0001f == SVC => b.exit.set(Some(Exit::Trap)),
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
                let mut value = Reg(slot);
                if b.hosted && slot == crate::FPSR {
                    value = b.alu(Or, value, control::raised(b));
                }
                put(b, d, value)
            } else {
                let value = b.alu(And, reg(d), Imm(mask));
                if b.hosted {
                    if slot == crate::FPSR {
                        control::clear(b);
                    } else {
                        control::round(b, value);
                    }
                }
                b.write(slot, value)
            }
        }
        _ if w & 0xffffffe0 == 0xd53bd040 => put(b, d, Reg(TLS)),
        _ if w & 0xffffffe0 == 0xd51bd040 => b.write(TLS, reg(d)),
        _ if w & 0x7c000000 == 0x14000000 => {
            let target = pc.wrapping_add(i.offset(0, 26, 2));
            let exit = if i.bit(31) {
                b.write(LR, b.address(next));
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
                    b.write(LR, b.address(next));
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
                b.forms.borrow_mut().arm = Some(ArmForm::Test {
                    reg: d,
                    bits,
                    bit: i.bit(25).then_some(i.r(19) | ((w >> 26) as u8 & 32)),
                    nonzero: i.bit(24),
                });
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
            put(b, d, b.address(addr))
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
                    b.forms.borrow_mut().arm = Some(ArmForm::Keep {
                        reg: d,
                        bits,
                        shift: shift as u8,
                        value: i.field(5, 16) as u16,
                    });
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
                b.forms.borrow_mut().shifted = Some(crate::ir::Shifted {
                    op: Or,
                    bits,
                    lhs: SP,
                    rhs: m,
                    kind: crate::ir::ShiftKind::RotateRight,
                    count,
                    invert: false,
                });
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
        _ if w & 0x7ffffc00 == 0x5ac01400 => {
            let sign=b.alu(Sar,b.signed(reg(n),bits),Imm(63));
            let changes=b.low(b.alu(Xor,reg(n),sign),bits);
            put(b,d,b.alu(Sub,b.alu(Clz,changes,Imm(0)),Imm((65-bits).into())))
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
        _ if w & 0xbf000000 == 0x0d000000 => elements::single_structure(b, &i)?,
        _ if w & 0xbf200000 == 0x0c000000 => structures(b, &i)?,
        _ if w & 0x3f000000 == 0x1c000000 && i.field(30,2)<3 => {
            let addr=b.address(pc.wrapping_add(i.offset(5,19,2)));
            memory::transfer(b,addr,d,32<<i.field(30,2),true,true);
        }
        _ if w & 0x3b000000 == 0x18000000 && !i.bit(26) => {
            let addr = b.address(pc.wrapping_add(i.offset(5, 19, 2)));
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
                    b.ordered()
                }
            } else {
                // For constrained status/base overlap, use the incoming
                // address and commit the status only after the access.
                // The failed-reservation path writes it without a store.
                if m != SP && m == d {
                    return None;
                }
                let held = b.alu(Eq, Reg(crate::RESERVATION), tag);
                b.step(crate::ir::Op::SkipZero(Some(m)), held, b.address(next));
                let old = b.atomic(Atomic::Compare(crate::EXPECTED), width, addr, reg(d));
                put(b,m, b.invert(b.alu(Eq, old, Reg(crate::EXPECTED))));
                b.jump(Imm(next), Exit::Direct(next))
            }
        }
        _ if w & 0xfffff0ff == 0xd50330bf || w & 0xfffff0ff == 0xd503309f => {
            if matches!(i.field(8,2),1|2) { b.ordered() } else { b.fence() }
        }
        _ if w & 0x3ffffc00 == 0x38bfc000 => {
            put(b,d,b.load(Reg(n),8 << i.field(30,2)));
            b.ordered();
        }
        _ if w & 0x3fbffc00 == 0x089ffc00 => {
            let width = 8 << i.field(30, 2);
            if i.bit(22) {
                put(b, d, b.load(Reg(n), width));
                b.ordered()
            } else {
                b.ordered();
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
        _ if w & 0x3fa07c00 == 0x08a07c00 => {
            let width = 8 << i.field(30, 2);
            put(b, m, b.atomic(Atomic::Compare(m), width, Reg(n), reg(d)))
        }
        _ if w & 0x3a000000 == 0x28000000 => pair(b, &i)?,
        _ if w & 0x3a000000 == 0x38000000 => single(b, &i)?,
        _ => {
            simd(b, &i)?;
            if b.forms.borrow().vector.is_none() && b.forms.borrow().arm.is_none() {
                b.forms.borrow_mut().arm = Some(ArmForm::Neon(w));
            }
        }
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
            b.ordered()
        }
    } else {
        if status != SP && [first, second, base].contains(&status) {
            return None;
        }
        let held = b.alu(Eq, Reg(crate::RESERVATION), tag);
        b.step(crate::ir::Op::SkipZero(Some(status)), held, b.address(next));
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
