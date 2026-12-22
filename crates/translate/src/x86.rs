//! Long mode, AMD64 APM volume 3, chapter 1 and appendix A. Keep
//! RIP-relative addresses unevaluated until the immediate has been read.

mod aes;
mod avx;
mod bmi;
mod convert;
mod division;
mod extended;
mod lanes;
mod memory;
mod packed_strings;
mod repeat;
mod segments;
mod sha;
mod sse4;
mod ssse3;
mod system;
mod vector;
mod x87;
pub(crate) use x87::Inline;
pub use x87::{FloatingStack, X87};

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
    segment: Option<u8>,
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
        segment: None,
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
            0x64 => r.segment = Some(TLS),
            0x65 => r.segment = Some(crate::X86_GS),
            0x2e | 0x3e | 0x26 | 0x36 => r.segment = None,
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
        self.address_operand(bits, None, Reg(RSP))
    }
    fn address_operand(
        &mut self,
        bits: u8,
        vsib: Option<&mut (u8, u8)>,
        sp: Value,
    ) -> Option<(u8, Operand)> {
        let byte = self.byte()?;
        let mode = byte >> 6;
        let reg = ((byte >> 3) & 7) | ((self.rex & 4) << 1);
        if vsib.is_some() && (mode == 3 || byte & 7 != 4) {
            return None;
        }
        if mode == 3 {
            return Some((reg, self.register(self.ext(byte), bits)));
        }
        let sib = byte & 7 == 4;
        let base = if sib { self.byte()? } else { byte };
        let absent = mode == 0 && base & 7 == 5;
        let mut addr = if absent {
            Imm(0)
        } else if self.ext(base) == RSP {
            sp
        } else {
            Reg(self.ext(base))
        };
        if sib {
            let index = ((base >> 3) & 7) | ((self.rex & 2) << 2);
            if let Some(out) = vsib {
                *out = (index, base >> 6);
            } else if index != 4 {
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
            addr = self.b.alu(Add, addr, self.b.address(self.next()))
        }
        if self.short_addr {
            addr = self.b.low(addr, 32)
        }
        if let Some(base) = self.segment.filter(|_| segment) {
            addr = self.b.alu(Add, addr, Reg(base))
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
        match operand {
            Operand::Register(r) if bits >= 32 => b.write(r, b.low(v, bits)),
            Operand::Register(r) => b.write(r, b.alu(Insert { at: 0, bits }, Reg(r), v)),
            Operand::High(r) => b.write(r, b.alu(Insert { at: 8, bits: 8 }, Reg(r), v)),
            Operand::Memory(..) => b.store(self.addr(operand, true).unwrap(), bits, b.low(v, bits)),
        }
    }
    // Two byte destinations may name different halves of one register.
    // For identical operands (XADD EAX,EAX) the second write wins.
    fn pair_write(&self, bits: u8, (left, x): (Operand, Value), (right, y): (Operand, Value)) {
        let part = |operand| match operand {
            Operand::Register(r) => (r, 0),
            Operand::High(r) => (r, 8),
            _ => unreachable!(),
        };
        let (a, lo) = part(left);
        let (b, hi) = part(right);
        if a != b {
            self.put(left, bits, x);
            self.put(right, bits, y);
        } else if lo == hi {
            self.put(right, bits, y);
        } else {
            let partial = self.b.alu(Insert { at: lo, bits }, Reg(a), x);
            self.b
                .write(a, self.b.alu(Insert { at: hi, bits }, partial, y));
        }
    }
    /// PUSH, POP and their like move 64 bits, or 16 with an operand size
    /// prefix that REX.W does not override.
    fn stack_bits(&self) -> u8 {
        if self.bits() == 16 {
            16
        } else {
            64
        }
    }
    fn push_sized(&self, value: Value, bits: u8) {
        if bits == 64 {
            return self.push(value);
        }
        let sp = self.b.alu(Sub, Reg(RSP), Imm(u64::from(bits / 8)));
        self.b.store(sp, bits, self.b.low(value, bits));
        self.b.write(RSP, sp)
    }
    fn push(&self, value: Value) {
        if let Reg(r) = value {
            self.b.forms.borrow_mut().stack = Some(crate::ir::Stack::Push(r));
        }
        let sp = self.b.alu(Sub, Reg(RSP), Imm(8));
        self.b.store(sp, 64, value);
        self.b.write(RSP, sp)
    }
    fn jump(&self, target: Value, call: bool) {
        let exit = if call {
            if !matches!(target, Temp(_)) {
                self.b.forms.borrow_mut().stack = Some(crate::ir::Stack::Call {
                    next: self.next(),
                    target: if let Reg(r) = target { Some(r) } else { None },
                });
            }
            self.push(self.b.address(self.next()));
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
        self.binary(group, dest, bits, op, [x, y]);
        Some(())
    }

    fn binary(&self, group: u8, dest: Operand, bits: u8, op: crate::ir::Alu, [x, y]: [Value; 2]) {
        let result = if matches!(group, 2 | 3) {
            self.b.with_carry(op, x, y, bits, true)
        } else {
            let result = self.b.low(self.b.alu(op, x, y), bits);
            self.b.flags(op, x, y, result, bits);
            result
        };
        // Memory destinations retain the original store computation.
        // Recompute flags only after that store can no longer fault.
        if bits >= 32 || !matches!(group, 2 | 3) {
            let dst = match dest {
                Operand::Register(r) | Operand::High(r) if group < 7 => Some(r),
                _ => None,
            };
            self.b.arithmetic.set(Some(crate::ir::Arithmetic {
                op,
                high_byte: matches!(dest, Operand::High(_)),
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
    }

    fn instruction(&mut self, op: u8) -> Option<()> {
        use Operand::Register;
        let b = self.b;
        let width = self.bits();
        let bits = if op & 1 == 0 { 8 } else { width };
        match op {
            0x0f => self.escape()?,
            0xc4 | 0xc5 => self.vex(op)?,
            0xd8..=0xdf => self.x87(op)?,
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
            0x50..=0x57 => self.push_sized(Reg(self.ext(op)), self.stack_bits()),
            0x58..=0x5f | 0x8f => {
                // POP addresses its memory destination after advancing
                // RSP. A faulting store must leave RSP unchanged.
                let bits = self.stack_bits();
                let next = b.alu(Add, Reg(RSP), Imm(u64::from(bits / 8)));
                let rm = if op == 0x8f {
                    let (group, rm) = self.address_operand(bits, None, next)?;
                    if group & 7 != 0 {
                        return None;
                    }
                    rm
                } else {
                    Register(self.ext(op))
                };
                if let Register(r) = rm {
                    if bits == 64 {
                        b.forms.borrow_mut().stack = Some(crate::ir::Stack::Pop(r));
                    }
                }
                let value = b.load(Reg(RSP), bits);
                if matches!(rm, Register(RSP)) {
                    b.write(
                        RSP,
                        if bits == 64 {
                            value
                        } else {
                            b.alu(Insert { at: 0, bits }, next, value)
                        },
                    );
                } else {
                    self.put(rm, bits, value);
                    b.write(RSP, next);
                }
            }
            0x63 => {
                let bits = width.min(32);
                let (r, rm) = self.modrm(bits)?;
                self.put(Register(r), width, b.signed(self.get(rm, bits), bits))
            }
            0x68 | 0x6a => {
                let bits = self.stack_bits();
                let value = self.signed(if op == 0x68 { bits.min(32) } else { 8 })?;
                self.push_sized(Imm(value), bits)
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
                            self.pair_write(
                                bits,
                                (reg, self.get(rm, bits)),
                                (rm, self.get(reg, bits)),
                            )
                        }
                    }
                    0x88 | 0x89 => self.put(rm, bits, self.get(reg, bits)),
                    _ => self.put(reg, bits, self.get(rm, bits)),
                }
            }
            0x8c => self.store_selector()?,
            0x8e => self.load_selector()?,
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
            0xcc => b.exit.set(Some(Exit::Breakpoint)),
            0xcd => {
                let vector = self.byte()?;
                self.interrupt(vector)
            }
            // INS and OUTS, IN and OUT, HLT, CLI and STI.
            0x6c..=0x6f | 0xec..=0xef | 0xf4 | 0xfa | 0xfb => self.protection_fault(0),
            0xe4..=0xe7 => {
                self.byte()?;
                self.protection_fault(0)
            }
            0x9b => {} // FWAIT, exceptions are masked.
            0x9c => self.push_sized(self.packed_flags(), self.stack_bits()),
            0x9d => {
                let bits = self.stack_bits();
                let flags = b.load(Reg(RSP), bits);
                for (slot, bit) in STATUS.into_iter().chain([(D, 10), (V, 11)]) {
                    b.write(slot, b.bit(flags, bit));
                }
                if bits == 64 {
                    let kept = b.alu(And, Reg(crate::X86_EXTRA_FLAGS), Imm(!crate::X86_AC_ID));
                    let new = b.alu(And, flags, Imm(crate::X86_AC_ID));
                    b.write(crate::X86_EXTRA_FLAGS, b.alu(Or, kept, new));
                }
                b.write(RSP, b.alu(Add, Reg(RSP), Imm(u64::from(bits / 8))));
            }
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
            0xa0..=0xa3 => {
                let address = self.imm(if self.short_addr { 32 } else { 64 })?;
                let mem = Operand::Memory(Imm(address), false);
                if op & 2 == 0 {
                    self.put(Register(RAX), bits, self.get(mem, bits));
                } else {
                    self.put(mem, bits, Reg(RAX));
                }
            }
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
            // Intel's CPUs ignore the operand size prefix, as for CALL.
            0xc2 | 0xc3 => {
                let pop = if op == 0xc2 { self.imm(16)? } else { 0 };
                if pop + 8 < 4096 {
                    b.forms.borrow_mut().stack = Some(crate::ir::Stack::Return(8 + pop as u32));
                }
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
            0xc8 => {
                let size = self.imm(16)?;
                let level = self.byte()? & 31;
                let bits = self.stack_bits();
                let stride = Imm(u64::from(bits / 8));
                let frame = b.alu(Sub, Reg(RSP), stride);
                b.store(frame, bits, Reg(RBP));
                let mut sp = frame;
                let mut parent = Reg(RBP);
                for _ in 1..level {
                    parent = b.alu(Sub, parent, stride);
                    sp = b.alu(Sub, sp, stride);
                    b.store(sp, bits, b.load(parent, bits));
                }
                if level != 0 {
                    sp = b.alu(Sub, sp, stride);
                    b.store(sp, bits, frame);
                }
                self.put(Register(RBP), bits, frame);
                b.write(RSP, b.alu(Sub, sp, Imm(size)));
            }
            0xc9 => {
                let bits = self.stack_bits();
                self.put(Register(RBP), bits, b.load(Reg(RBP), bits));
                b.write(RSP, b.alu(Add, Reg(RBP), Imm(u64::from(bits / 8))))
            }
            0xd7 => {
                let entry = b.alu(Add, Reg(RBX), b.low(Reg(RAX), 8));
                self.put(Register(RAX), 8, self.get(Operand::Memory(entry, false), 8));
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
                    0 | 1 => {
                        let imm = self.signed(bits.min(32))? & mask(bits);
                        self.arithmetic(8, rm, Imm(imm), bits)?
                    }
                    2 => self.put(rm, bits, b.alu(Xor, self.get(rm, bits), Imm(mask(bits)))),
                    3 => {
                        let x = self.get(rm, bits);
                        // NEG uses the same flag and commit rules as SUB.
                        self.binary(5, rm, bits, Sub, [Imm(0), x]);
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
                    _ => unreachable!(),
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
                    6 => {
                        let bits = self.stack_bits();
                        self.push_sized(self.get(rm, bits), bits)
                    }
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
                high_byte: false,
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
        let extra = self
            .b
            .alu(And, Reg(crate::X86_EXTRA_FLAGS), Imm(crate::X86_AC_ID));
        let mut flags = self.b.alu(Or, Imm(0x202), extra);
        for (slot, bit) in STATUS.into_iter().chain([(D, 10), (V, 11)]) {
            flags = self
                .b
                .alu(Or, flags, self.b.alu(Shl, Reg(slot), Imm(bit.into())))
        }
        flags
    }
}
