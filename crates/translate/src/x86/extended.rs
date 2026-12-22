//! Two-byte opcodes and operations that also accept LOCK.

use super::*;

impl Reader<'_> {
    fn byte_swap(&self, to: Operand, from: Operand, bits: u8) {
        // High register bits shift out. Memory must read the exact width.
        let input = match from {
            Operand::Register(r) => Reg(r),
            _ => self.get(from, bits),
        };
        let value = self.b.alu(ReverseBytes(bits), input, Imm(0));
        self.put(to, bits, value)
    }

    pub(super) fn movbe(&mut self, store: bool) -> Option<()> {
        let bits = self.bits();
        let (r, mem @ Operand::Memory(..)) = self.modrm(bits)? else {
            return None;
        };
        let reg = Operand::Register(r);
        let (to, from) = if store { (mem, reg) } else { (reg, mem) };
        self.byte_swap(to, from, bits);
        Some(())
    }

    fn cpuid(&self) {
        // Guest capabilities are independent of host acceleration.
        // Capture ECX before writing the vendor string or leaf-one flags.
        let b = self.b;
        let leaf = b.low(Reg(RAX), 32);
        let basic = b.alu(Eq, leaf, Imm(0));
        let version = b.alu(Eq, leaf, Imm(1));
        let structured = b.alu(
            And,
            b.alu(Eq, leaf, Imm(7)),
            b.alu(Eq, b.low(Reg(RCX), 32), Imm(0)),
        );
        let extended = b.alu(Eq, leaf, Imm(0x8000_0000));
        let features = b.alu(Eq, leaf, Imm(0x8000_0001));
        // glibc skips even leaf 1 for an unrecognized vendor. Use its
        // generic Intel path. HotSpot skips the feature bits on family 4
        // and below. Leave the model unspecified to avoid special tuning.
        const FAMILY: u64 = 6 << 8;
        let vendor = |name| Imm(u32::from_le_bytes(name).into());

        // ECX. SSE3, SSSE3, CX16, SSE4.1, SSE4.2 and POPCNT.
        const V2: u64 = 1 | 1 << 9 | 1 << 13 | 1 << 19 | 1 << 20 | 1 << 23;
        const PCLMUL: u64 = 1 << 1;
        const MOVBE: u64 = 1 << 22;
        const AES: u64 = 1 << 25;
        const SHA: u64 = 1 << 29;
        const CLFLUSH_SIZE: u64 = (64 / 8) << 8; // EBX[15:8] in eight-byte units
        const LAHF: u64 = 1;
        const LONG_MODE: u64 = 1 << 29;
        const SYSCALL: u64 = 1 << 11;
        b.fence();
        b.write(
            RAX,
            b.select(
                basic,
                Imm(7),
                b.select(
                    extended,
                    Imm(0x8000_0001),
                    b.select(version, Imm(FAMILY), Imm(0)),
                ),
            ),
        );
        b.write(
            RBX,
            b.select(
                basic,
                vendor(*b"Genu"),
                b.select(
                    structured,
                    Imm(SHA),
                    b.select(version, Imm(CLFLUSH_SIZE), Imm(0)),
                ),
            ),
        );
        b.write(
            RDX,
            b.select(
                basic,
                vendor(*b"ineI"),
                b.select(
                    version,
                    Imm(crate::X86_HWCAP),
                    b.select(features, Imm(LONG_MODE | SYSCALL), Imm(0)),
                ),
            ),
        );
        b.write(
            RCX,
            b.select(
                basic,
                vendor(*b"ntel"),
                b.select(
                    version,
                    Imm(V2 | PCLMUL | MOVBE | AES),
                    b.select(features, Imm(LAHF), Imm(0)),
                ),
            ),
        );
    }

    pub(super) fn mxcsr_transfer(&self, group: u8, rm: Operand) -> Option<()> {
        let Operand::Memory(..) = rm else {
            return None;
        };
        match group {
            2 => {
                self.b
                    .step(crate::ir::Op::WriteMxcsr, self.get(rm, 32), Imm(0));
            }
            3 => self.put(
                rm,
                32,
                self.b.step(crate::ir::Op::ReadMxcsr, Imm(0), Imm(0)),
            ),
            _ => return None,
        }
        Some(())
    }
    pub(super) fn escape(&mut self) -> Option<()> {
        let b = self.b;
        let op = self.byte()?;
        let bits = self.bits();
        match op {
            0xa2 => self.cpuid(),
            0x00 => self.descriptor()?,
            0x01 => self.descriptor_table()?,
            0x02 | 0x03 => self.selector_rights(op)?,
            0xa0 | 0xa8 => {
                let register = segments::pushed(op);
                self.push_sized(self.selector(register), self.stack_bits())
            }
            0xa1 | 0xa9 => {
                let bits = self.stack_bits();
                self.set_selector(segments::pushed(op), b.load(Reg(RSP), bits))?;
                b.write(RSP, b.alu(Add, Reg(RSP), Imm(u64::from(bits / 8))))
            }
            // CLTS, SYSRET, INVD, WBINVD, WRMSR, RDMSR, RDPMC and SYSEXIT.
            0x06..=0x09 | 0x30 | 0x32 | 0x33 | 0x35 => self.protection_fault(0),
            0x20..=0x23 => self.control_register(op)?,
            0x31 => b.exit.set(Some(Exit::Counter(None))), // RDTSC
            0x60..=0x6b
            | 0x6e
            | 0x6f
            | 0x71..=0x77
            | 0x7e
            | 0x7f
            | 0xd1..=0xd5
            | 0xd8..=0xdf
            | 0xe0..=0xe5
            | 0xe8..=0xef
            | 0xf1..=0xf6
            | 0xf8..=0xfe
                if self.repeat == 0 && !self.word =>
            {
                self.mmx(op)?
            }
            0xb8 if self.repeat == 0xf3 => {
                let (r, rm) = self.modrm(bits)?;
                let x = self.get(rm, bits);
                let count = b.step(crate::ir::Op::Population, x, Imm(0));
                self.put(Operand::Register(r), bits, count);
                b.write(Z, b.alu(Eq, x, Imm(0)));
                for flag in [C, N, P, V, A] {
                    b.write(flag, Imm(0));
                }
            }
            0x38 | 0x3a if self.repeat == 0 => self.ssse3(op)?,
            0x38 if self.repeat == 0xf2 => {
                let width = match self.byte()? {
                    0xf0 => 8,
                    0xf1 => bits,
                    _ => return None,
                };
                let (r, rm) = self.modrm(width)?;
                let op = crate::ir::Op::Crc {
                    bits: width,
                    castagnoli: true,
                };
                b.write(r, b.step(op, Reg(r), self.get(rm, width)));
            }
            0xa4 | 0xa5 | 0xac | 0xad => self.double_shift(op, bits)?,
            0xae if !self.word && self.repeat == 0 => {
                let (group, rm) = self.modrm(64)?;
                match (group & 7, rm) {
                    (5..=7, Operand::Register(_)) => b.fence(),
                    // CLFLUSH checks the address even on a coherent cache.
                    (7, Operand::Memory(..)) => {
                        self.get(rm, 8);
                        b.fence();
                    }
                    (0 | 1, Operand::Memory(..)) => self.fx_state(rm, group & 1 != 0)?,
                    (2 | 3, _) => self.mxcsr_transfer(group & 7, rm)?,
                    _ => return None,
                }
            }
            0xb0 | 0xb1 | 0xc0 | 0xc1 | 0xc7 => self.exchange(op)?,
            0x05 => {
                b.write(R11, self.packed_flags());
                b.write(RCX, b.address(self.next()));
                b.exit.set(Some(Exit::Trap))
            }
            // PREFETCHW and its kin, reserved hint NOPs and disabled CET
            // instructions consume the entire addressing form without
            // touching its memory. Intel's CPUs take 0F 0D without a bit
            // in CPUID.
            0x0d | 0x18..=0x1f => {
                self.modrm(bits)?;
            }
            0x70 | 0xc4 | 0xc5 | 0xd7 if self.repeat == 0 && !self.word => self.mmx_lanes(op)?,
            0xd6 if self.repeat != 0 && !self.word => self.mmx_lanes(op)?,
            0xf7 if self.repeat == 0 => self.mask_move()?,
            0x2b | 0xc3 | 0xe7 if self.repeat == 0 => self.streaming_store(op)?,
            0x12 | 0x13 | 0x16 | 0x17 if self.repeat == 0 => self.move_half(op)?,
            0x12 | 0x16 | 0x7c | 0x7d | 0xd0 | 0xf0 => self.sse3(op)?,
            0x10 | 0x11 if self.repeat != 0 => self.scalar(op)?,
            0x51 | 0x58 | 0x59 | 0x5c | 0x5e if self.repeat == 0 => self.vector(op)?,
            0x52 | 0x53 if !self.word && matches!(self.repeat, 0 | 0xf3) => {
                self.reciprocal(op == 0x52)?
            }
            0x5a | 0x5b | 0xe6 => self.convert(op)?,
            0x2a | 0x2c | 0x2d if self.repeat == 0 => self.convert(op)?,
            0x2a | 0x2c..=0x2f | 0x51 | 0x58 | 0x59 | 0x5c | 0x5e => self.scalar(op)?,
            0x5d | 0x5f | 0xc2 => self.float_selection(op, false)?,
            0x50 if self.repeat == 0 => self.sign_mask(if self.word { 64 } else { 32 })?,
            0xd7 if self.word && self.repeat == 0 => self.sign_mask(8)?,
            0x63 | 0x67 | 0x6b | 0xf4..=0xf6 if self.word && self.repeat == 0 => {
                self.reduce_lanes(op)?
            }
            0xc4 | 0xc5 if self.word && self.repeat == 0 => self.word_lane(op)?,
            0x71..=0x73 if self.word && self.repeat == 0 => self.shift_lanes(op)?,
            0x70 if self.word == (self.repeat == 0) => self.shuffle_words(false)?,
            0x14 | 0x15 if self.repeat == 0 => self.vector(op)?,
            0xd1..=0xd3 | 0xe1 | 0xe2 | 0xf1..=0xf3 if self.word && self.repeat == 0 => {
                self.variable_shift(op)?
            }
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
                // A memory source must fault even on the false path.
                if let Operand::Register(src) = rm {
                    if op & 14 != 10 {
                        b.forms.borrow_mut().selection = Some(crate::ir::Selection::Move {
                            code: op & 15,
                            dst: r,
                            src,
                            bits,
                        });
                    }
                }
                let result = b.select(b.condition(op & 15), self.get(rm, bits), Reg(r));
                self.put(Operand::Register(r), bits, result)
            }
            0x80..=0x8f => self.branch(op, 32)?,
            0x90..=0x9f => {
                let (_, rm) = self.modrm(8)?;
                if let Operand::Register(dst) | Operand::High(dst) = rm {
                    if op & 14 != 10 {
                        b.forms.borrow_mut().selection = Some(crate::ir::Selection::Set {
                            code: op & 15,
                            dst,
                            high: matches!(rm, Operand::High(_)),
                        });
                    }
                }
                self.put(rm, 8, b.condition(op & 15))
            }
            0xaf => {
                let (r, rm) = self.modrm(bits)?;
                self.multiply(bits, Reg(r), self.get(rm, bits), true, Some(r))
            }
            // Without BMI1 or ABM, REP is an ignored prefix on BSF/BSR.
            0xbc | 0xbd => {
                let (r, rm) = self.modrm(bits)?;
                let x = self.get(rm, bits);
                let zero = b.alu(Eq, x, Imm(0));
                if self.repeat == 0xf3 && b.guest_bit_counts {
                    let count = if op == 0xbc {
                        b.select(zero, Imm(bits.into()), b.alu(Ctz, x, Imm(0)))
                    } else {
                        b.alu(Sub, b.alu(Clz, x, Imm(0)), Imm((64 - bits).into()))
                    };
                    b.write(C, zero);
                    b.write(Z, b.alu(Eq, count, Imm(0)));
                    self.put(Operand::Register(r), bits, count);
                    return Some(());
                }
                let index = if op == 0xbc {
                    b.alu(Ctz, x, Imm(0))
                } else {
                    b.alu(Sub, Imm(63), b.alu(Clz, x, Imm(0)))
                };
                b.write(Z, zero);
                self.put(Operand::Register(r), bits, b.select(zero, Reg(r), index))
            }
            0xc8..=0xcf if bits != 16 => {
                let reg = Operand::Register(self.ext(op));
                self.byte_swap(reg, reg, bits)
            }
            0xba | 0xa3 | 0xab | 0xb3 | 0xbb => self.test_bit(op, bits, false)?,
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
    pub(super) fn locked(&mut self, op: u8) -> Option<()> {
        let b = self.b;
        let bits = if op & 1 != 0 { self.bits() } else { 8 };
        if op == 0x0f {
            let ext = self.byte()?;
            if matches!(ext, 0xba | 0xab | 0xb3 | 0xbb) {
                return self.test_bit(ext, bits, true);
            }
            return self.exchange(ext);
        }
        let (g, rm) = self.modrm(bits)?;
        let group = match op {
            0xf6 | 0xf7 if matches!(g & 7, 2 | 3) => {
                let addr = self.addr(rm, true)?;
                if g & 7 == 2 {
                    b.atomic(Atomic::Xor, bits, addr, Imm(mask(bits)));
                } else {
                    let old = b.atomic(Atomic::Negate, bits, addr, Imm(0));
                    b.flags(Sub, Imm(0), old, b.low(b.alu(Sub, Imm(0), old), bits), bits);
                }
                return Some(());
            }
            0x00 | 0x01 | 0x08 | 0x09 | 0x10 | 0x11 | 0x18 | 0x19 | 0x20 | 0x21 | 0x28 | 0x29
            | 0x30 | 0x31 => op >> 3,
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
        if matches!(group, 2 | 3) {
            let op = if group == 2 { Add } else { Sub };
            let total = b.alu(Add, arg, Reg(crate::C));
            let delta = if group == 2 {
                total
            } else {
                b.alu(Sub, Imm(0), total)
            };
            let old = b.atomic(Atomic::Add, bits, addr, delta);
            b.with_carry(op, old, arg, bits, true);
            return Some(());
        }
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
        if !matches!(rm, Operand::Memory(..)) {
            if self.lock {
                return None;
            }
            let reg = self.register(r, bits);
            let old = self.get(rm, bits);
            let value = self.get(reg, bits);
            match op {
                0xb0 | 0xb1 => {
                    let acc = b.low(Reg(RAX), bits);
                    let difference = b.low(b.alu(Sub, acc, old), bits);
                    b.flags(Sub, acc, old, difference, bits);
                    let equal = b.alu(Eq, difference, Imm(0));
                    if matches!(rm, Operand::Register(RAX)) {
                        self.put(rm, bits, value);
                    } else if bits == 32 {
                        let Operand::Register(dst) = rm else {
                            unreachable!()
                        };
                        b.write(RAX, b.select(equal, Reg(RAX), old));
                        b.write(dst, b.select(equal, value, Reg(dst)));
                    } else {
                        self.pair_write(
                            bits,
                            (Operand::Register(RAX), b.select(equal, acc, old)),
                            (rm, b.select(equal, value, old)),
                        );
                    }
                }
                0xc0 | 0xc1 => {
                    let sum = b.low(b.alu(Add, old, value), bits);
                    b.flags(Add, old, value, sum, bits);
                    self.pair_write(bits, (reg, old), (rm, sum));
                }
                _ => return None,
            }
            return Some(());
        }
        let addr = self.addr(rm, true)?;
        if op == 0xc7 {
            if r & 7 != 1 {
                return None;
            }
            if bits != 64 {
                b.step(crate::ir::Op::ComparePair(32), addr, Imm(0));
                return Some(());
            }
            // The instruction requires 16-byte alignment even when the
            // host permits unaligned scalar memory operations.
            b.step(crate::ir::Op::ComparePair(64), self.aligned(addr), Imm(0));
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
    fn test_bit(&mut self, op: u8, bits: u8, locked: bool) -> Option<()> {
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
        let bit = b.alu(Shl, Imm(1), b.alu(And, index, Imm((bits - 1).into())));
        let operation = match group {
            4 if !locked => None,
            5 => Some((Or, Atomic::Or, bit)),
            6 => Some((And, Atomic::And, b.alu(Xor, bit, Imm(u64::MAX)))),
            7 => Some((Xor, Atomic::Xor, bit)),
            _ => return None,
        };
        let x = if locked {
            let (_, kind, source) = operation?;
            b.atomic(kind, bits, self.addr(rm, true)?, source)
        } else {
            let x = self.get(rm, bits);
            if let Some((op, _, source)) = operation {
                self.put(rm, bits, b.alu(op, x, source));
            }
            x
        };
        b.write(C, b.invert(b.alu(Eq, b.alu(And, x, bit), Imm(0))));
        Some(())
    }
}
