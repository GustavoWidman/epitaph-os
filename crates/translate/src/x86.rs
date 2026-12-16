//! Long mode, AMD64 APM volume 3, chapter 1 and appendix A. Keep
//! RIP-relative addresses unevaluated until the immediate has been read.

mod division;
mod vector;

pub use division::Division;

use crate::ir::{
    mask,
    Alu::*,
    Atomic, Builder, Carry,
    Value::{self, *},
};
use crate::{Exit, A, C, D, N, P, TLS, V, Z};
const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;
const RSP: u8 = 4;
const RBP: u8 = 5;
const RSI: u8 = 6;
const RDI: u8 = 7;
const R11: u8 = 11;
const STATUS: [(u8, u8); 5] = [(C, 0), (P, 2), (A, 4), (Z, 6), (N, 7)];

#[derive(Clone, Copy, Debug)]
enum Operand {
    Register(u8),
    High(u8),
    Memory(Value, bool),
}

struct Reader<'a> {
    b: &'a Builder,
    bytes: &'a [u8],
    pc: u64,
    pos: usize,
    rex: u8,
    word: bool,
    fs: bool,
    short_addr: bool,
    repeat: u8,
    lock: bool,
}

pub(super) fn read(b: &Builder, pc: u64, bytes: &[u8]) -> Option<usize> {
    let mut r = Reader {
        b,
        pc,
        bytes: &bytes[..bytes.len().min(15)],
        pos: 0,
        rex: 0,
        word: false,
        fs: false,
        short_addr: false,
        repeat: 0,
        lock: false,
    };
    let op = loop {
        let byte = r.byte()?;
        match byte {
            0x40..=0x4f => {
                r.rex = byte;
                continue;
            }
            0xf0 => r.lock = true,
            0x66 => r.word = true,
            0x67 => r.short_addr = true,
            0x64 => r.fs = true,
            0x2e | 0x3e | 0x26 | 0x36 => r.fs = false,
            0xf2 | 0xf3 => r.repeat = byte,
            _ => break byte,
        }
        r.rex = 0;
    };
    if r.lock {
        r.locked(op)?
    } else {
        r.instruction(op)?
    }
    Some(r.pos)
}

impl Reader<'_> {
    fn next(&self) -> u64 {
        self.pc.wrapping_add(self.pos as u64)
    }
    fn byte(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }
    fn imm(&mut self, bits: u8) -> Option<u64> {
        let mut num = 0;
        for shift in (0..bits).step_by(8) {
            num |= u64::from(self.byte()?) << shift
        }
        Some(num)
    }
    fn signed(&mut self, bits: u8) -> Option<u64> {
        let shift = 64 - bits;
        Some(((self.imm(bits)? << shift) as i64 >> shift) as u64)
    }
    fn bits(&self) -> u8 {
        if self.rex & 8 != 0 {
            64
        } else if self.word {
            16
        } else {
            32
        }
    }
    fn register(&self, r: u8, bits: u8) -> Operand {
        if self.rex == 0 && bits == 8 && (4..8).contains(&r) {
            Operand::High(r - 4)
        } else {
            Operand::Register(r)
        }
    }
    fn ext(&self, r: u8) -> u8 {
        (r & 7) | ((self.rex & 1) << 3)
    }
    fn modrm(&mut self, bits: u8) -> Option<(u8, Operand)> {
        let byte = self.byte()?;
        let mode = byte >> 6;
        let reg = ((byte >> 3) & 7) | ((self.rex & 4) << 1);
        if mode == 3 {
            return Some((reg, self.register(self.ext(byte), bits)));
        }
        let sib = byte & 7 == 4;
        let base = if sib { self.byte()? } else { byte };
        let absent = mode == 0 && base & 7 == 5;
        let mut addr = if absent { Imm(0) } else { Reg(self.ext(base)) };
        if sib {
            let index = ((base >> 3) & 7) | ((self.rex & 2) << 2);
            if index != 4 {
                let off = self.b.alu(Shl, Reg(index), Imm((base >> 6).into()));
                addr = self.b.alu(Add, addr, off)
            }
        }
        let disp = match mode {
            1 => self.signed(8)?,
            2 => self.signed(32)?,
            _ if absent => self.signed(32)?,
            _ => 0,
        };
        Some((
            reg,
            Operand::Memory(self.b.alu(Add, addr, Imm(disp)), absent && !sib),
        ))
    }
    fn addr(&self, operand: Operand, segment: bool) -> Option<Value> {
        let Operand::Memory(mut addr, rip) = operand else {
            return None;
        };
        if rip {
            addr = self.b.alu(Add, addr, Imm(self.next()))
        }
        if self.short_addr {
            addr = self.b.low(addr, 32)
        }
        if segment && self.fs {
            addr = self.b.alu(Add, addr, Reg(TLS))
        }
        Some(addr)
    }
    fn get(&self, operand: Operand, bits: u8) -> Value {
        let b = self.b;
        match operand {
            Operand::Register(r) => b.low(Reg(r), bits),
            Operand::High(r) => b.low(b.alu(Shr, Reg(r), Imm(8)), 8),
            Operand::Memory(..) => b.load(self.addr(operand, true).unwrap(), bits),
        }
    }
    fn put(&self, operand: Operand, bits: u8, v: Value) {
        let b = self.b;
        let v = b.low(v, bits);
        match operand {
            Operand::Register(r) if bits >= 32 => b.write(r, v),
            Operand::Register(r) => b.write(r, b.alu(Or, b.alu(And, Reg(r), Imm(!mask(bits))), v)),
            Operand::High(r) => b.write(
                r,
                b.alu(Or, b.alu(And, Reg(r), Imm(!0xff00)), b.alu(Shl, v, Imm(8))),
            ),
            Operand::Memory(..) => b.store(self.addr(operand, true).unwrap(), bits, v),
        }
    }
    fn push(&self, value: Value) {
        let sp = self.b.alu(Sub, Reg(RSP), Imm(8));
        self.b.store(sp, 64, value);
        self.b.write(RSP, sp)
    }
    fn jump(&self, target: Value, call: bool) {
        let exit = if call {
            self.push(Imm(self.next()));
            Exit::Call(self.next())
        } else if let Imm(address) = target {
            Exit::Direct(address)
        } else {
            Exit::Indirect
        };
        self.b.jump(target, exit)
    }
    fn branch(&mut self, op: u8, width: u8) -> Option<()> {
        let disp = self.signed(width)?;
        if op & 14 != 10 {
            self.b.branch_code.set(Some(op & 15));
        }
        self.b.branch(
            self.b.condition(op & 15),
            self.next().wrapping_add(disp),
            self.next(),
        );
        Some(())
    }
    fn arithmetic(&self, group: u8, dest: Operand, y: Value, bits: u8) -> Option<()> {
        let op = match group {
            0 | 2 => Add,
            1 => Or,
            4 | 8 => And,
            3 | 5 | 7 => Sub,
            6 => Xor,
            _ => return None,
        };
        let x = self.get(dest, bits);
        let result = if matches!(group, 2 | 3) {
            self.b.with_carry(op, x, y, bits, true)
        } else {
            let result = self.b.low(self.b.alu(op, x, y), bits);
            self.b.flags(op, x, y, result, bits);
            result
        };
        // Memory destinations retain the original store computation.
        // Recompute flags only after that store can no longer fault.
        if group >= 7 || bits >= 32 {
            let dst = match dest {
                Operand::Register(r) if group < 7 => Some(r),
                _ => None,
            };
            self.b.arithmetic.set(Some(crate::ir::Arithmetic {
                op,
                carry: if matches!(group, 2 | 3) {
                    Carry::InputOutput
                } else {
                    Carry::Output
                },
                args: [x, y],
                bits,
                dst,
                live: 0,
            }));
        }
        if group < 7 {
            self.put(dest, bits, result)
        }
        Some(())
    }

    fn instruction(&mut self, op: u8) -> Option<()> {
        use Operand::Register;
        let b = self.b;
        let width = self.bits();
        let bits = if op & 1 == 0 { 8 } else { width };
        match op {
            0x0f => self.escape()?,
            0x00..=0x3d if op & 7 < 6 => {
                let (dest, y) = if op & 4 != 0 {
                    (Register(RAX), Imm(self.signed(bits.min(32))? & mask(bits)))
                } else {
                    let (r, rm) = self.modrm(bits)?;
                    let reg = self.register(r, bits);
                    let (dest, source) = if op & 2 == 0 { (rm, reg) } else { (reg, rm) };
                    (dest, self.get(source, bits))
                };
                self.arithmetic(op >> 3, dest, y, bits)?
            }
            0x50..=0x57 if !self.word => self.push(Reg(self.ext(op))),
            0x58..=0x5f if !self.word => {
                let r = self.ext(op);
                b.write(r, b.load(Reg(RSP), 64));
                if r != RSP {
                    b.write(RSP, b.alu(Add, Reg(RSP), Imm(8)))
                }
            }
            0x63 if width == 64 => {
                let (r, rm) = self.modrm(32)?;
                b.write(r, b.signed(self.get(rm, 32), 32))
            }
            0x68 | 0x6a if !self.word => {
                let value = self.signed(if op == 0x68 { 32 } else { 8 })?;
                self.push(Imm(value))
            }
            0x69 | 0x6b => {
                let (r, rm) = self.modrm(width)?;
                let imm = self.signed(if op == 0x6b { 8 } else { width.min(32) })?;
                self.multiply(width, self.get(rm, width), Imm(imm), true, Some(r))
            }
            0x70..=0x7f => self.branch(op, 8)?,
            0x80 | 0x81 | 0x83 => {
                let (g, rm) = self.modrm(bits)?;
                let imm = self.signed(if op == 0x83 { 8 } else { bits.min(32) })?;
                self.arithmetic(g & 7, rm, Imm(imm & mask(bits)), bits)?
            }
            0x84..=0x8b => {
                let (r, rm) = self.modrm(bits)?;
                let reg = self.register(r, bits);
                match op {
                    0x84 | 0x85 => self.arithmetic(8, rm, self.get(reg, bits), bits)?,
                    0x86 | 0x87 => {
                        if let Some(addr) = self.addr(rm, true) {
                            let old = b.atomic(Atomic::Swap, bits, addr, self.get(reg, bits));
                            self.put(reg, bits, old)
                        } else {
                            if bits == 8 {
                                return None;
                            }
                            self.put(rm, bits, self.get(reg, bits));
                            self.put(reg, bits, self.get(rm, bits))
                        }
                    }
                    0x88 | 0x89 => self.put(rm, bits, self.get(reg, bits)),
                    _ => self.put(reg, bits, self.get(rm, bits)),
                }
            }
            0x8d => {
                let (r, rm) = self.modrm(width)?;
                self.put(Register(r), width, self.addr(rm, false)?)
            }
            0x90 if self.rex & 1 == 0 => {}
            0x90..=0x97 => {
                let r = self.ext(op);
                self.put(Register(RAX), width, Reg(r));
                self.put(Register(r), width, Reg(RAX));
            }
            0x9c if !self.word => self.push(self.packed_flags()),
            0x9e => {
                for (slot, bit) in STATUS {
                    b.write(slot, b.bit(Reg(RAX), bit + 8));
                }
            }
            0x9f => self.put(Operand::High(RAX), 8, self.packed_flags()),
            0x98 => self.put(Register(RAX), width, b.signed(Reg(RAX), width / 2)),
            0x99 => self.put(
                Register(RDX),
                width,
                b.alu(Sar, b.signed(Reg(RAX), width), Imm(63)),
            ),
            0xa4..=0xa7 | 0xaa..=0xaf => self.string(op, bits),
            0xc0 | 0xc1 | 0xd0..=0xd3 => self.shift(op, bits)?,
            0xa8 | 0xa9 => {
                let y = Imm(self.signed(bits.min(32))? & mask(bits));
                self.arithmetic(8, Register(RAX), y, bits)?
            }
            0xb0..=0xbf => {
                let size = if op < 0xb8 { 8 } else { width };
                let imm = self.imm(size)?;
                self.put(self.register(self.ext(op), size), size, Imm(imm))
            }
            0xc2 | 0xc3 if !self.word => {
                let pop = if op == 0xc2 { self.imm(16)? } else { 0 };
                b.jump(b.load(Reg(RSP), 64), Exit::Return);
                b.write(RSP, b.alu(Add, Reg(RSP), Imm(8 + pop)))
            }
            0xc6 | 0xc7 => {
                let (g, rm) = self.modrm(bits)?;
                if g & 7 != 0 {
                    return None;
                }
                let imm = self.signed(bits.min(32))?;
                self.put(rm, bits, Imm(imm))
            }
            0xc9 if !self.word => {
                b.write(RBP, b.load(Reg(RBP), 64));
                b.write(RSP, b.alu(Add, Reg(RBP), Imm(8)))
            }
            0xe0..=0xe3 => {
                let disp = self.signed(8)?;
                let count_bits = if self.short_addr { 32 } else { 64 };
                let take = if op == 0xe3 {
                    b.alu(Eq, b.low(Reg(RCX), count_bits), Imm(0))
                } else {
                    let count = b.low(b.alu(Sub, Reg(RCX), Imm(1)), count_bits);
                    b.write(RCX, count);
                    let more = b.invert(b.alu(Eq, count, Imm(0)));
                    match op {
                        0xe0 => b.alu(And, more, b.invert(Reg(Z))),
                        0xe1 => b.alu(And, more, Reg(Z)),
                        _ => more,
                    }
                };
                b.branch(take, self.next().wrapping_add(disp), self.next())
            }
            0xe8 | 0xe9 | 0xeb => {
                let disp = self.signed(if op == 0xeb { 8 } else { 32 })?;
                self.jump(Imm(self.next().wrapping_add(disp)), op == 0xe8)
            }
            0xf6 | 0xf7 => {
                let (g, rm) = self.modrm(bits)?;
                match g & 7 {
                    0 => {
                        let imm = self.signed(bits.min(32))? & mask(bits);
                        self.arithmetic(8, rm, Imm(imm), bits)?
                    }
                    2 => self.put(rm, bits, b.alu(Xor, self.get(rm, bits), Imm(mask(bits)))),
                    3 => {
                        let x = self.get(rm, bits);
                        let result = b.low(b.alu(Sub, Imm(0), x), bits);
                        b.flags(Sub, Imm(0), x, result, bits);
                        self.put(rm, bits, result)
                    }
                    4 | 5 => self.multiply(bits, Reg(RAX), self.get(rm, bits), g & 1 != 0, None),
                    6 | 7 => {
                        b.write(crate::DIVISOR, self.get(rm, bits));
                        b.jump(
                            Imm(self.pc),
                            Exit::Divide(Division {
                                bits,
                                signed: g & 1 != 0,
                                next: self.next(),
                            }),
                        );
                    }
                    _ => return None,
                }
            }
            0xf5 => b.write(C, b.invert(Reg(C))),
            0xf8 | 0xf9 => b.write(C, Imm((op & 1).into())),
            0xfc | 0xfd => b.write(D, Imm((op & 1).into())),
            0xfe | 0xff => {
                let (g, rm) = self.modrm(bits)?;
                match g & 7 {
                    0 | 1 => {
                        self.arithmetic(if g & 1 == 0 { 0 } else { 5 }, rm, Imm(1), bits)?;
                        let candidate = b.arithmetic.get();
                        b.flag(C, |_| Reg(C));
                        b.arithmetic.set(candidate.map(|a| crate::ir::Arithmetic {
                            carry: Carry::Preserve,
                            ..a
                        }));
                    }
                    _ if op == 0xfe => return None,
                    2 | 4 => self.jump(self.get(rm, 64), g & 7 == 2),
                    6 if !self.word => self.push(self.get(rm, 64)),
                    _ => return None,
                }
            }
            _ => return None,
        }
        Some(())
    }
    fn multiply(&self, bits: u8, x: Value, y: Value, signed: bool, destination: Option<u8>) {
        let b = self.b;
        if signed && bits >= 32 && destination.is_some() {
            b.arithmetic.set(Some(crate::ir::Arithmetic {
                op: Mul,
                carry: Carry::Output,
                args: [x, y],
                bits,
                dst: destination,
                live: 0,
            }));
        }
        let widen = |v| {
            if signed {
                b.signed(v, bits)
            } else {
                b.low(v, bits)
            }
        };
        let (a, c) = (widen(x), widen(y));
        let product = b.alu(Mul, a, c);
        let hi = if bits == 64 {
            b.alu(if signed { SignedHigh } else { High }, a, c)
        } else {
            b.low(b.alu(Shr, product, Imm(bits.into())), bits)
        };
        let expected = if signed {
            b.low(b.alu(Sar, b.signed(product, bits), Imm(63)), bits)
        } else {
            Imm(0)
        };
        let overflow = b.invert(b.alu(Eq, hi, expected));
        b.write(C, overflow);
        b.write(V, overflow);
        match destination {
            Some(r) => self.put(Operand::Register(r), bits, product),
            None if bits == 8 => self.put(Operand::Register(RAX), 16, product),
            None => {
                self.put(Operand::Register(RAX), bits, product);
                self.put(Operand::Register(RDX), bits, hi)
            }
        }
    }

    fn packed_flags(&self) -> Value {
        // Bit one is fixed. User mode runs with interrupts enabled.
        let mut flags = Imm(0x202);
        for (slot, bit) in STATUS.into_iter().chain([(D, 10), (V, 11)]) {
            flags = self
                .b
                .alu(Or, flags, self.b.alu(Shl, Reg(slot), Imm(bit.into())))
        }
        flags
    }

    fn cpuid(&self) {
        // Describe the guest independently of the host. Partial support
        // for SSE2 does not suffice to advertise the whole extension.
        let b = self.b;
        let leaf = b.low(Reg(RAX), 32);
        let basic = b.alu(Eq, leaf, Imm(0));
        let version = b.alu(Eq, leaf, Imm(1));
        let extended = b.alu(Eq, leaf, Imm(0x8000_0000));
        let features = b.alu(Eq, leaf, Imm(0x8000_0001));
        let vendor = |name| Imm(u32::from_le_bytes(name).into());
        const CX16: u64 = 1 << 13;
        const CMOV: u64 = 1 << 15;
        const LONG_MODE: u64 = 1 << 29;
        const SYSCALL: u64 = 1 << 11;
        b.fence();
        b.write(
            RAX,
            b.select(basic, Imm(1), b.select(extended, Imm(0x8000_0001), Imm(0))),
        );
        b.write(RBX, b.select(basic, vendor(*b"Epit"), Imm(0)));
        b.write(
            RDX,
            b.select(
                basic,
                vendor(*b"aphO"),
                b.select(
                    version,
                    Imm(CMOV),
                    b.select(features, Imm(LONG_MODE | SYSCALL), Imm(0)),
                ),
            ),
        );
        b.write(
            RCX,
            b.select(
                basic,
                vendor(*b"S   "),
                b.select(version, Imm(CX16), Imm(0)),
            ),
        );
    }

    fn escape(&mut self) -> Option<()> {
        let b = self.b;
        let op = self.byte()?;
        let bits = self.bits();
        match op {
            0xa2 => self.cpuid(),
            0xa4 | 0xa5 | 0xac | 0xad => self.double_shift(op, bits)?,
            0xae if !self.word
                && self.repeat == 0
                && matches!(self.byte()?, 0xe8 | 0xf0 | 0xf8) =>
            {
                b.fence()
            }
            0xb0 | 0xb1 | 0xc0 | 0xc1 | 0xc7 => self.exchange(op)?,
            0x05 => {
                b.write(R11, self.packed_flags());
                b.write(RCX, Imm(self.next()));
                b.exit.set(Some(Exit::Trap))
            }
            0x1e if self.repeat == 0xf3 && self.byte()? == 0xfa => {}
            0x18 => {
                let (hint, addr) = self.modrm(bits)?;
                if hint & 7 > 3 || !matches!(addr, Operand::Memory(..)) {
                    return None;
                }
            }
            0x1f => {
                if self.modrm(bits)?.0 & 7 != 0 {
                    return None;
                }
            }
            0x12 | 0x13 | 0x16 | 0x17 if self.repeat == 0 => self.move_half(op)?,
            0x10 | 0x11 if self.repeat != 0 => self.scalar(op)?,
            0x58 | 0x59 | 0x5c | 0x5e if self.repeat == 0 => self.vector(op)?,
            0x2a | 0x2c | 0x2e | 0x2f | 0x58 | 0x59 | 0x5c | 0x5e => self.scalar(op)?,
            0x50 if self.repeat == 0 => self.sign_mask(if self.word { 64 } else { 32 })?,
            0xd7 if self.word && self.repeat == 0 => self.sign_mask(8)?,
            0x63 | 0x67 | 0x6b | 0xf4..=0xf6 if self.word && self.repeat == 0 => {
                self.reduce_lanes(op)?
            }
            0xc4 | 0xc5 if self.word && self.repeat == 0 => self.word_lane(op)?,
            0x71..=0x73 if self.word && self.repeat == 0 => self.shift_lanes(op)?,
            0x70 if self.word && self.repeat == 0 => self.shuffle_words(false)?,
            0xc6 if self.repeat == 0 => self.shuffle_words(true)?,
            0x6e | 0x7e | 0xd6 => self.move_lane(op)?,
            0x10
            | 0x11
            | 0x28
            | 0x29
            | 0x54..=0x57
            | 0x60..=0x62
            | 0x64..=0x66
            | 0x68..=0x6a
            | 0x6c..=0x6d
            | 0x6f
            | 0xd5
            | 0xd8..=0xda
            | 0xdc..=0xde
            | 0xe0
            | 0xe3..=0xe5
            | 0xe8..=0xea
            | 0xec..=0xee
            | 0x7f
            | 0xdb
            | 0xdf
            | 0xeb
            | 0xef
            | 0x74..=0x76
            | 0xd4
            | 0xf8..=0xfe => self.vector(op)?,
            0x40..=0x4f => {
                let (r, rm) = self.modrm(bits)?;
                let result = b.select(b.condition(op & 15), self.get(rm, bits), Reg(r));
                self.put(Operand::Register(r), bits, result)
            }
            0x80..=0x8f => self.branch(op, 32)?,
            0x90..=0x9f => {
                let (_, rm) = self.modrm(8)?;
                self.put(rm, 8, b.condition(op & 15))
            }
            0xaf => {
                let (r, rm) = self.modrm(bits)?;
                self.multiply(bits, Reg(r), self.get(rm, bits), true, Some(r))
            }
            // Without BMI1 or ABM, REP is an ignored prefix on BSF/BSR.
            0xbc | 0xbd if matches!(self.repeat, 0 | 0xf3) => {
                let (r, rm) = self.modrm(bits)?;
                let x = self.get(rm, bits);
                let zero = b.alu(Eq, x, Imm(0));
                let index = if op == 0xbc {
                    b.alu(Clz, b.reverse_bits(x), Imm(0))
                } else {
                    b.alu(Sub, Imm(63), b.alu(Clz, x, Imm(0)))
                };
                b.write(Z, zero);
                self.put(Operand::Register(r), bits, b.select(zero, Reg(r), index))
            }
            0xc8..=0xcf if bits != 16 => {
                let r = self.ext(op);
                let full = b.alu(ReverseBytes, Reg(r), Imm(0));
                b.write(r, b.alu(Shr, full, Imm((64 - bits).into())))
            }
            0xba | 0xa3 | 0xab | 0xb3 | 0xbb => self.test_bit(op, bits)?,
            0xb6 | 0xb7 | 0xbe | 0xbf => {
                let source = if op & 1 == 0 { 8 } else { 16 };
                let (r, rm) = self.modrm(source)?;
                let x = self.get(rm, source);
                self.put(
                    Operand::Register(r),
                    bits,
                    if op & 8 != 0 { b.signed(x, source) } else { x },
                )
            }
            _ => return None,
        }
        Some(())
    }
}

impl Reader<'_> {
    /// One iteration is a block exit. The next fetch tests the count
    /// before any memory access, including a zero count on entry.
    fn string(&self, op: u8, bits: u8) {
        let b = self.b;
        let width = if self.short_addr { 32 } else { 64 };
        let count = b.low(Reg(RCX), width);
        if self.repeat != 0 {
            b.step(crate::ir::Op::SkipZero(None), count, Imm(self.next()));
        }
        let size = u64::from(bits / 8);
        let step = b.select(Reg(D), Imm(size.wrapping_neg()), Imm(size));
        let index = |r| {
            b.write(r, b.low(b.alu(Add, Reg(r), step), width));
            b.low(Reg(r), width)
        };
        let kind = op & !1;
        if self.repeat != 0 && !self.short_addr && !self.fs && matches!(kind, 0xa4 | 0xaa) {
            b.repeat.set(Some(crate::ir::Repeat {
                bits,
                copy: kind == 0xa4,
            }));
        }
        let source = if matches!(kind, 0xa4 | 0xa6 | 0xac) {
            let mut addr = index(RSI);
            if self.fs {
                addr = b.alu(Add, addr, Reg(TLS))
            }
            b.load(addr, bits)
        } else {
            b.low(Reg(RAX), bits)
        };
        let mut again = Imm(1);
        match kind {
            0xac => self.put(Operand::Register(RAX), bits, source),
            0xa4 | 0xaa => b.store(index(RDI), bits, source),
            _ => {
                let dest = b.load(index(RDI), bits);
                let result = b.low(b.alu(Sub, source, dest), bits);
                b.flags(Sub, source, dest, result, bits);
                let equal = b.alu(Eq, result, Imm(0));
                again = if self.repeat == 0xf3 {
                    equal
                } else {
                    b.invert(equal)
                };
            }
        }
        if self.repeat != 0 {
            let rest = b.low(b.alu(Sub, count, Imm(1)), width);
            b.write(RCX, rest);
            b.branch(
                b.alu(And, again, b.invert(b.alu(Eq, rest, Imm(0)))),
                self.pc,
                self.next(),
            )
        }
    }

    fn double_shift(&mut self, op: u8, bits: u8) -> Option<()> {
        let (r, rm) = self.modrm(bits)?;
        let b = self.b;
        let count = if op & 1 == 0 {
            Imm(self.byte()?.into())
        } else {
            Reg(RCX)
        };
        let n = b.low(count, if bits == 64 { 6 } else { 5 });
        let zero = b.alu(Eq, n, Imm(0));
        let rest = b.alu(Sub, Imm(bits.into()), n);
        let x = self.get(rm, bits);
        let y = b.low(Reg(r), bits);
        let (left, right, carry) = if op & 8 == 0 {
            (b.alu(Shl, x, n), b.alu(Shr, y, rest), b.alu(Shr, x, rest))
        } else {
            (
                b.alu(Shl, y, rest),
                b.alu(Shr, x, n),
                b.alu(Shr, x, b.alu(Sub, n, Imm(1))),
            )
        };
        let result = b.select(zero, x, b.low(b.alu(Or, left, right), bits));
        b.flags(And, x, Imm(0), result, bits);
        for flag in [N, Z, P, A] {
            b.flag(flag, |v| b.select(zero, Reg(flag), v));
        }
        b.flag(C, |_| b.select(zero, Reg(C), b.low(carry, 1)));
        b.flag(V, |_| {
            b.select(zero, Reg(V), b.bit(b.alu(Xor, x, result), bits - 1))
        });
        self.put(rm, bits, result);
        Some(())
    }

    fn shift(&mut self, op: u8, bits: u8) -> Option<()> {
        let (group, rm) = self.modrm(bits)?;
        let count = match op {
            0xc0 | 0xc1 => Imm(self.byte()?.into()),
            0xd0 | 0xd1 => Imm(1),
            _ => Reg(RCX),
        };
        let b = self.b;
        let kind = group & 7;
        if let Operand::Register(reg) = rm {
            if bits >= 32 && !matches!(kind, 2 | 3) {
                use crate::ir::{Shift, ShiftKind::*};
                b.shift.set(Some(Shift {
                    reg,
                    bits,
                    kind: match kind {
                        0 => RotateLeft,
                        1 => RotateRight,
                        4 | 6 => Left,
                        5 => Right,
                        7 => SignedRight,
                        _ => unreachable!(),
                    },
                    count: match count {
                        Imm(n) => Some(n as u8 & (bits - 1)),
                        _ => None,
                    },
                }));
            }
        }
        let count = b.low(count, if bits == 64 { 6 } else { 5 });
        let count = if matches!(kind, 2 | 3) && bits < 32 {
            // The ring includes CF. After masking the shift count, at
            // most two conditional subtractions reduce it modulo 9 or 17.
            let reduce = |n, step: u8| {
                b.select(
                    b.alu(Less, n, Imm(step.into())),
                    n,
                    b.alu(Sub, n, Imm(step.into())),
                )
            };
            if bits == 8 {
                reduce(reduce(count, 18), 9)
            } else {
                reduce(count, 17)
            }
        } else {
            count
        };
        let zero = b.alu(Eq, count, Imm(0));
        let x = self.get(rm, bits);
        let sign = b.bit(x, bits - 1);
        let remaining = b.alu(Sub, Imm(bits.into()), count);
        let (result, carry, overflow) = match kind {
            0 | 1 => {
                let n = b.alu(And, count, Imm((bits - 1).into()));
                let other = b.alu(Sub, Imm(bits.into()), n);
                let (l, r) = if kind == 0 { (n, other) } else { (other, n) };
                let v = b.low(b.alu(Or, b.alu(Shl, x, l), b.alu(Shr, x, r)), bits);
                let msb = b.bit(v, bits - 1);
                let carry = if kind == 0 { b.bit(v, 0) } else { msb };
                let high = if kind == 0 { carry } else { b.bit(v, bits - 2) };
                (v, carry, b.alu(Xor, msb, high))
            }
            2 | 3 => {
                let minus_one = b.alu(Sub, count, Imm(1));
                let (direction, incoming, outgoing) = if kind == 2 {
                    (Shl, minus_one, remaining)
                } else {
                    (Shr, remaining, minus_one)
                };
                // Split the wraparound into two shifts so a count of one
                // never needs a host shift by the full register width.
                let other = if kind == 2 { Shr } else { Shl };
                let wrap = b.alu(other, b.alu(other, x, Imm(1)), remaining);
                let shifted = b.alu(direction, x, count);
                let cf = b.alu(Shl, Reg(C), incoming);
                let result = b.low(b.alu(Or, shifted, b.alu(Or, cf, wrap)), bits);
                let carry = b.low(b.alu(Shr, x, outgoing), 1);
                let second = if kind == 2 {
                    carry
                } else {
                    b.bit(result, bits - 2)
                };
                (
                    b.select(zero, x, result),
                    carry,
                    b.alu(Xor, b.bit(result, bits - 1), second),
                )
            }
            4 | 6 => {
                let v = b.low(b.alu(Shl, x, count), bits);
                let c = b.low(b.alu(Shr, x, remaining), 1);
                (v, c, b.alu(Xor, c, b.bit(v, bits - 1)))
            }
            5 | 7 => {
                let signed = kind == 7;
                let src = if signed { b.signed(x, bits) } else { x };
                let v = b.low(b.alu(if signed { Sar } else { Shr }, src, count), bits);
                let c = b.low(b.alu(Shr, src, b.alu(Sub, count, Imm(1))), 1);
                (v, c, if signed { Imm(0) } else { sign })
            }
            _ => return None,
        };
        if kind >= 4 {
            b.flags(And, x, Imm(0), result, bits);
            for flag in [N, Z, A, P] {
                b.flag(flag, |v| b.select(zero, Reg(flag), v))
            }
            b.flag(C, |_| b.select(zero, Reg(C), carry));
            b.flag(V, |_| b.select(zero, Reg(V), overflow));
        } else {
            b.write(C, b.select(zero, Reg(C), carry));
            b.write(V, b.select(zero, Reg(V), overflow))
        }
        self.put(rm, bits, result);
        Some(())
    }
}

impl Reader<'_> {
    fn locked(&mut self, op: u8) -> Option<()> {
        let b = self.b;
        let bits = if op & 1 != 0 { self.bits() } else { 8 };
        if op == 0x0f {
            let ext = self.byte()?;
            return self.exchange(ext);
        }
        let (g, rm) = self.modrm(bits)?;
        let group = match op {
            0x00 | 0x01 | 0x08 | 0x09 | 0x20 | 0x21 | 0x28 | 0x29 | 0x30 | 0x31 => op >> 3,
            0x80 | 0x81 | 0x83 => g & 7,
            0xfe | 0xff if g & 7 <= 1 => {
                if g & 1 == 0 {
                    0
                } else {
                    5
                }
            }
            0x86 | 0x87 => {
                let addr = self.addr(rm, true)?;
                let reg = self.register(g, bits);
                self.put(
                    reg,
                    bits,
                    b.atomic(Atomic::Swap, bits, addr, self.get(reg, bits)),
                );
                return Some(());
            }
            _ => return None,
        };
        let arg = match op {
            0x80 | 0x81 | 0x83 => {
                Imm(self.signed(if op == 0x83 { 8 } else { bits.min(32) })? & mask(bits))
            }
            0xfe | 0xff => Imm(1),
            _ => self.get(self.register(g, bits), bits),
        };
        let addr = self.addr(rm, true)?;
        let (how, kind, source) = match group {
            0 => (Add, Atomic::Add, arg),
            1 => (Or, Atomic::Or, arg),
            4 => (And, Atomic::And, arg),
            5 => (Sub, Atomic::Add, b.alu(Sub, Imm(0), arg)),
            6 => (Xor, Atomic::Xor, arg),
            _ => return None,
        };
        let old = b.atomic(kind, bits, addr, source);
        b.flags(how, old, arg, b.low(b.alu(how, old, arg), bits), bits);
        if op >= 0xfe {
            b.flag(C, |_| Reg(C))
        }
        Some(())
    }
    fn exchange(&mut self, op: u8) -> Option<()> {
        let b = self.b;
        let bits = if op & 1 != 0 { self.bits() } else { 8 };
        let (r, rm) = self.modrm(bits)?;
        let addr = self.addr(rm, true)?;
        if op == 0xc7 {
            if r & 7 != 1 || self.repeat != 0 {
                return None;
            }
            if bits != 64 {
                b.step(crate::ir::Op::ComparePair(32), addr, Imm(0));
                return Some(());
            }
            // The instruction requires 16-byte alignment even when the
            // host permits unaligned scalar memory operations.
            let aligned = b.alu(Eq, b.low(addr, 4), Imm(0));
            b.step(
                crate::ir::Op::ComparePair(64),
                b.select(aligned, addr, Imm(0)),
                Imm(0),
            );
            return Some(());
        }
        let reg = self.register(r, bits);
        let value = self.get(reg, bits);
        match op {
            0xb0 | 0xb1 => {
                let acc = b.low(Reg(RAX), bits);
                let old = b.atomic(Atomic::Compare(RAX), bits, addr, value);
                let difference = b.low(b.alu(Sub, acc, old), bits);
                b.flags(Sub, acc, old, difference, bits);
                if bits == 32 {
                    b.write(RAX, b.select(b.alu(Eq, difference, Imm(0)), Reg(RAX), old))
                } else {
                    self.put(Operand::Register(RAX), bits, old)
                }
            }
            0xc0 | 0xc1 => {
                let old = b.atomic(Atomic::Add, bits, addr, value);
                b.flags(Add, old, value, b.low(b.alu(Add, old, value), bits), bits);
                self.put(reg, bits, old)
            }
            _ => return None,
        }
        Some(())
    }
}

impl Reader<'_> {
    fn test_bit(&mut self, op: u8, bits: u8) -> Option<()> {
        let b = self.b;
        let (r, mut rm) = self.modrm(bits)?;
        let (group, index) = if op == 0xba {
            (r & 7, Imm(self.byte()?.into()))
        } else {
            // A register offset addresses a bit string, including bits
            // before the base. Only the low bits select within the word.
            if let Operand::Memory(addr, rip) = rm {
                let bytes = b.alu(Sar, b.signed(Reg(r), bits), Imm(3));
                let adjustment = b.alu(And, bytes, Imm(!(u64::from(bits / 8) - 1)));
                rm = Operand::Memory(b.alu(Add, addr, adjustment), rip)
            }
            ((op >> 3) & 7, Reg(r))
        };
        let x = self.get(rm, bits);
        let bit = b.alu(Shl, Imm(1), b.alu(And, index, Imm((bits - 1).into())));
        b.write(C, b.invert(b.alu(Eq, b.alu(And, x, bit), Imm(0))));
        match group {
            4 => {}
            5 => self.put(rm, bits, b.alu(Or, x, bit)),
            6 => self.put(rm, bits, b.alu(And, x, b.alu(Xor, bit, Imm(u64::MAX)))),
            7 => self.put(rm, bits, b.alu(Xor, x, bit)),
            _ => return None,
        }
        Some(())
    }
}
