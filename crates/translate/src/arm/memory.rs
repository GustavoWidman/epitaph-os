//! Scalar, vector and paired register transfers.

use super::*;

/// DCZID_EL0 counts words. A naturally aligned 64-byte block never
/// crosses a page. All eight stores see the same page permissions.
pub(super) const ZVA_WORDS_LOG2: u64 = 4;

pub(super) fn zero_block(b: &Builder, address: Value) {
    const BYTES: u64 = 4 << ZVA_WORDS_LOG2;
    let start = b.alu(And, address, Imm(!(BYTES - 1)));
    for offset in (0..BYTES).step_by(8) {
        b.store(b.alu(Add, start, Imm(offset)), 64, Imm(0));
    }
}

pub(super) fn transfer(b: &Builder, addr: Value, r: u8, bits: u8, load: bool, vector: bool) {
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

pub(super) fn pair(b: &Builder, i: &Word) -> Option<()> {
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
        b.forms.borrow_mut().arm = Some(ArmForm::StorePair {
            first: r,
            second: t,
            base: n,
            bits: 8 << scale,
            offset: if mode == 1 { 0 } else { delta },
            update: if mode & 1 == 0 { 0 } else { delta },
        });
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

pub(super) fn single(b: &Builder, i: &Word) -> Option<()> {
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
        if mode == 2 && vector {
            return None;
        }
        let updated = b.alu(Add, Reg(n), Imm(i.offset(12, 9, 0)));
        if mode & 1 != 0 {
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
