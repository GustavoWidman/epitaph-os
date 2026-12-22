//! Polynomial products and bit reversal, computed on all the lanes of a
//! 64-bit word at once.

use super::*;

/// PMUL: the low byte of each product.
fn low_products(b: &Builder, x: Value, y: Value) -> Value {
    let mut result = Imm(0);
    for bit in 0..8 {
        // One byte of ones where the multiplier has this bit.
        let has = b.alu(And, b.alu(Shr, y, Imm(bit)), Imm(0x0101_0101_0101_0101));
        let has = b.alu(Mul, has, Imm(0xff));
        let stays = 0x0101_0101_0101_0101 * (0xff >> bit);
        let shifted = b.alu(Shl, b.alu(And, x, Imm(stays)), Imm(bit));
        result = b.alu(Xor, result, b.alu(And, shifted, has));
    }
    result
}

/// Move the four low bytes of a word to the low byte of four halfwords.
fn spread(b: &Builder, v: Value) -> Value {
    let v = b.low(v, 32);
    let v = b.alu(Or, v, b.alu(Shl, v, Imm(16)));
    let v = b.alu(And, v, Imm(0x0000_ffff_0000_ffff));
    let v = b.alu(Or, v, b.alu(Shl, v, Imm(8)));
    b.alu(And, v, Imm(0x00ff_00ff_00ff_00ff))
}

/// PMULL of four lanes of bytes into halfwords.
fn long_products(b: &Builder, x: Value, y: Value) -> Value {
    let (x, y) = (spread(b, x), spread(b, y));
    let mut result = Imm(0);
    for bit in 0..8 {
        let has = b.alu(And, b.alu(Shr, y, Imm(bit)), Imm(0x0001_0001_0001_0001));
        let has = b.alu(Mul, has, Imm(0xffff));
        let shifted = b.alu(Shl, x, Imm(bit));
        result = b.alu(Xor, result, b.alu(And, shifted, has));
    }
    result
}

/// Reverse the bits of each byte.
fn reversed(b: &Builder, mut v: Value) -> Value {
    for (shift, low) in [
        (1, 0x5555_5555_5555_5555),
        (2, 0x3333_3333_3333_3333),
        (4, 0x0f0f_0f0f_0f0f_0f0f),
    ] {
        let up = b.alu(Shl, b.alu(And, v, Imm(low)), Imm(shift));
        let down = b.alu(And, b.alu(Shr, v, Imm(shift)), Imm(low));
        v = b.alu(Or, up, down);
    }
    v
}

pub(super) fn decode(b: &Builder, i: &Word, dst: u8, x: u8, y: u8) -> Option<()> {
    let words = if i.0 & 0xbfe0_fc00 == 0x2e20_9c00 {
        // PMUL
        [0, 1].map(|half| low_products(b, Reg(x + half), Reg(y + half)))
    } else if i.0 & 0xbfe0_fc00 == 0x0e20_e000 {
        // PMULL from the half of each source that Q names.
        let half = u8::from(i.bit(30));
        let (a, c) = (Reg(x + half), Reg(y + half));
        let upper = |v| b.alu(Shr, v, Imm(32));
        let result = [long_products(b, a, c), long_products(b, upper(a), upper(c))];
        b.write(dst, result[0]);
        b.write(dst + 1, result[1]);
        return Some(());
    } else if i.0 & 0xbfff_fc00 == 0x2e60_5800 {
        // RBIT
        [0, 1].map(|half| reversed(b, Reg(x + half)))
    } else {
        return None;
    };
    b.write(dst, words[0]);
    b.write(dst + 1, if i.bit(30) { words[1] } else { Imm(0) });
    Some(())
}
