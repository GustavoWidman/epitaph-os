//! A test interpreter, including the state a failed access leaves behind.
//! Run the same cases with and without dead result elimination.

use super::*;
use alloc::vec;
use ir::{Op, Value::*};
use Arch::*;

#[derive(Debug, PartialEq, Eq, Clone)]
struct Cpu {
    slots: [u64; SLOTS],
    memory: [u8; 256],
}

impl Cpu {
    fn new() -> Self {
        Self {
            slots: [0; SLOTS],
            memory: [0; 256],
        }
    }
    fn step(&mut self, i: &Instruction, pruned: bool) -> Option<()> {
        let mut temps = vec![0; i.steps.len()];
        let mut vector = None;
        let get = |v, temps: &[u64]| match v {
            Reg(r) => self.slots[r as usize],
            Imm(c) => c,
            Temp(t) => temps[t],
        };
        for (id, s) in i.steps.iter().enumerate() {
            if pruned && !s.live {
                continue;
            }
            let [x, y] = s.args.map(|v| get(v, &temps));
            temps[id] = match s.op {
                Op::SkipZero(status) if x == 0 => {
                    if let Some(r) = status {
                        self.slots[r as usize] = 1;
                        self.slots[RESERVATION as usize] = 0;
                    }
                    self.slots[PC as usize] = y;
                    return Some(());
                }
                Op::SkipZero(_) => 0,
                Op::Fence => 0,
                Op::Transfer { load, slot } => {
                    let bytes = self.memory.get_mut(x as usize..)?.get_mut(..16)?;
                    let low = usize::from(slot);
                    if load {
                        vector = Some((
                            low,
                            [0, 8].map(|n| u64::from_le_bytes(bytes[n..n + 8].try_into().unwrap())),
                        ));
                    } else {
                        bytes[..8].copy_from_slice(&self.slots[low].to_le_bytes());
                        bytes[8..].copy_from_slice(&self.slots[low + 1].to_le_bytes());
                    }
                    0
                }
                Op::StoreExclusivePair(first, second) => {
                    let r = |n: u8| if n == 31 { 0 } else { self.slots[n as usize] };
                    let bytes = self.memory.get_mut(x as usize..)?.get_mut(..16)?;
                    let equal =
                        [EXPECTED, EXPECTED_HIGH]
                            .into_iter()
                            .enumerate()
                            .all(|(n, slot)| {
                                bytes[n * 8..n * 8 + 8] == self.slots[slot as usize].to_le_bytes()
                            });
                    if equal {
                        bytes[..8].copy_from_slice(&r(first).to_le_bytes());
                        bytes[8..].copy_from_slice(&r(second).to_le_bytes());
                    }
                    u64::from(!equal)
                }
                Op::ComparePair(bits) => {
                    let len = usize::from(bits / 8);
                    let bytes = self.memory.get_mut(x as usize..)?.get_mut(..2 * len)?;
                    let read = |s: &[u8]| {
                        let mut b = [0; 8];
                        b[..len].copy_from_slice(s);
                        u64::from_le_bytes(b)
                    };
                    let (lo, hi) = bytes.split_at_mut(len);
                    let old = [read(lo), read(hi)];
                    let equal = old == [0, 2].map(|r| self.slots[r] & ir::mask(bits));
                    if equal {
                        lo.copy_from_slice(&self.slots[3].to_le_bytes()[..len]);
                        hi.copy_from_slice(&self.slots[1].to_le_bytes()[..len]);
                    } else {
                        self.slots[0] = old[0];
                        self.slots[2] = old[1];
                    }
                    self.slots[Z as usize] = u64::from(equal);
                    return Some(());
                }
                Op::Atomic(bits, kind) => {
                    let len = usize::from(bits / 8);
                    let bytes = self.memory.get_mut(x as usize..)?.get_mut(..len)?;
                    let mut value = [0; 8];
                    value[..len].copy_from_slice(bytes);
                    let old = u64::from_le_bytes(value);
                    let next = match kind {
                        ir::Atomic::Add => old.wrapping_add(y),
                        ir::Atomic::And => old & y,
                        ir::Atomic::Or => old | y,
                        ir::Atomic::Xor => old ^ y,
                        ir::Atomic::Swap => y,
                        ir::Atomic::Compare(r)
                            if old == self.slots[r as usize] & ir::mask(bits) =>
                        {
                            y
                        }
                        ir::Atomic::Compare(_) => old,
                    };
                    bytes.copy_from_slice(&next.to_le_bytes()[..len]);
                    old
                }
                Op::SignedFloat(bits) => {
                    if bits == 64 {
                        (x as i64 as f64).to_bits()
                    } else {
                        (x as i64 as f32).to_bits().into()
                    }
                }
                Op::Float(op, bits) => {
                    use crate::simd::Float::*;
                    if bits == 64 {
                        let (a, b) = (f64::from_bits(x), f64::from_bits(y));
                        match op {
                            Add => a + b,
                            Sub => a - b,
                            Mul => a * b,
                            Div => a / b,
                            Sqrt => b.sqrt(),
                        }
                        .to_bits()
                    } else {
                        let (a, b) = (f32::from_bits(x as u32), f32::from_bits(y as u32));
                        match op {
                            Add => a + b,
                            Sub => a - b,
                            Mul => a * b,
                            Div => a / b,
                            Sqrt => b.sqrt(),
                        }
                        .to_bits()
                        .into()
                    }
                }
                Op::Compute(op) => op.eval(x, y),
                Op::Population => u64::from(x.count_ones()),
                Op::Crc { bits, castagnoli } => {
                    let mut crc = x as u32;
                    for i in 0..bits {
                        let bit = (crc ^ (y >> i) as u32) & 1;
                        crc = (crc >> 1) ^ (bit.wrapping_neg() & ir::polynomial(castagnoli));
                    }
                    u64::from(crc)
                }
                Op::IndexedLoad(bits, _) | Op::Load(bits, _) | Op::Store(bits, _) => {
                    let x = match s.op {
                        Op::IndexedLoad(_, scaled) => x.wrapping_add(y.wrapping_mul(if scaled {
                            u64::from(bits / 8)
                        } else {
                            1
                        })),
                        Op::Load(_, offset) | Op::Store(_, offset) => {
                            x.wrapping_add_signed(i64::from(offset))
                        }
                        _ => unreachable!(),
                    };
                    let len = usize::from(bits / 8);
                    let bytes = self.memory.get_mut(x as usize..)?.get_mut(..len)?;
                    let mut data = [0u8; 8];
                    if matches!(s.op, Op::Load(..) | Op::IndexedLoad(..)) {
                        data[..len].copy_from_slice(bytes)
                    } else {
                        bytes.copy_from_slice(&y.to_le_bytes()[..len])
                    }
                    u64::from_le_bytes(data)
                }
            };
        }
        let writes: Vec<_> = i.writes.iter().map(|&(r, v)| (r, get(v, &temps))).collect();
        if let Some((slot, pair)) = vector {
            self.slots[slot..slot + 2].copy_from_slice(&pair);
        }
        for (r, x) in writes {
            self.slots[r as usize] = x
        }
        Some(())
    }
    fn run(&mut self, arch: Arch, code: &[u8]) -> Result<Exit, u64> {
        let (mut block, exit) = decode(arch, 0, code).map_err(|e| e.pc)?;
        let mut reference = self.clone();
        let execute = |cpu: &mut Cpu, list: &[Instruction], pruned: bool| {
            for i in list {
                cpu.step(i, pruned).ok_or(i.pc)?;
            }
            Ok(exit)
        };
        let expected = execute(&mut reference, &block, false);
        ir::prune(&mut block);
        let actual = execute(self, &block, true);
        assert_eq!(actual, expected);
        assert_eq!(self, &reference);
        actual
    }
}

fn random(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

#[test]
fn arithmetic_flags() {
    let mut seed = 0xa18d_6a78;
    for _ in 0..2048 {
        let (x, y) = (random(&mut seed), random(&mut seed));
        for (sub, xop, arm) in [(false, 0x01, 0xab010000u32), (true, 0x29, 0xeb010000)] {
            for arch in [Arm, X86] {
                let mut cpu = Cpu::new();
                cpu.slots[..2].copy_from_slice(&[x, y]);
                let bytes = arm.to_le_bytes();
                let x86 = [0x48, xop, 0xc8];
                cpu.run(arch, if arch == Arm { &bytes } else { &x86 })
                    .unwrap();
                let (result, carry) = if sub {
                    x.overflowing_sub(y)
                } else {
                    x.overflowing_add(y)
                };
                let overflow = if sub {
                    (x as i64).overflowing_sub(y as i64).1
                } else {
                    (x as i64).overflowing_add(y as i64).1
                };
                assert_eq!(cpu.slots[0], result);
                assert_eq!(
                    cpu.slots[C as usize],
                    u64::from(carry ^ (sub && arch == Arm))
                );
                assert_eq!(cpu.slots[Z as usize], u64::from(result == 0));
                assert_eq!(cpu.slots[N as usize], result >> 63);
                assert_eq!(cpu.slots[V as usize], u64::from(overflow));
                if arch == X86 {
                    assert_eq!(
                        cpu.slots[P as usize],
                        u64::from((result as u8).count_ones().is_multiple_of(2))
                    );
                    assert_eq!(cpu.slots[A as usize], ((result ^ x ^ y) >> 4) & 1)
                }
            }
        }
    }
}

#[test]
fn fault_precedes_overwrite() {
    let mut cpu = Cpu::new();
    cpu.slots[0] = u64::MAX;
    cpu.slots[1] = 256;
    // ADD RAX,1; MOV EDX,[RCX]; XOR EAX,EAX
    assert_eq!(
        cpu.run(X86, &[0x48, 0x83, 0xc0, 1, 0x8b, 0x11, 0x31, 0xc0]),
        Err(4)
    );
    assert_eq!(cpu.slots[C as usize], 1);
    assert_eq!(cpu.slots[0], 0);
}

#[test]
fn addressing_and_partial_registers() {
    let mut cpu = Cpu::new();
    // MOV dword [RIP+8],42; MOV AH,[RIP+2]
    cpu.slots[0] = u64::MAX;
    cpu.run(
        X86,
        &[0xc7, 5, 8, 0, 0, 0, 42, 0, 0, 0, 0x8a, 0x25, 2, 0, 0, 0],
    )
    .unwrap();
    assert_eq!(cpu.memory[18], 42);
    assert_eq!(cpu.slots[0], 0xffff_ffff_ffff_2aff);
    // STP X29,X30,[SP,#-16]!; LDP X0,X1,[SP],#16
    cpu.slots[29..32].copy_from_slice(&[15, 27, 208]);
    cpu.run(Arm, &[0xfd, 0x7b, 0xbf, 0xa9, 0xe0, 7, 0xc1, 0xa8])
        .unwrap();
    assert_eq!(&cpu.slots[..2], &[15, 27]);
    assert_eq!(cpu.slots[31], 208);
}

#[test]
fn x86_lengths_and_registers() {
    use iced_x86::{Decoder, DecoderOptions, Register};
    let mut seed = 42;
    for _ in 0..4096 {
        let mut bytes = [0; 15];
        for byte in &mut bytes {
            *byte = random(&mut seed) as u8
        }
        bytes[0] = 0x48 | (bytes[0] & 7);
        bytes[1] = 0x8b;
        let reference = Decoder::new(64, &bytes, DecoderOptions::NONE).decode();
        let b = Builder::new(X86);
        assert_eq!(x86::read(&b, 0, &bytes), Some(reference.len()));
        assert_eq!(
            b.finish(0).writes[0].0,
            reference.op0_register() as u8 - Register::RAX as u8
        );
    }
}

#[test]
fn arm_arithmetic_opcodes() {
    use yaxpeax_arch::{Decoder, U8Reader};
    use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode};
    let mut seed = 88;
    for _ in 0..4096 {
        let word = 0x11000000 | (random(&mut seed) as u32 & 0xe07fffff);
        let bytes = word.to_le_bytes();
        let reference = InstDecoder::default()
            .decode(&mut U8Reader::new(&bytes))
            .unwrap();
        let b = Builder::new(Arm);
        assert_eq!(arm::read(&b, 0, &bytes), Some(4));
        let i = b.finish(0);
        let flags = i.writes.iter().any(|&(r, _)| r == C);
        let sub = i
            .steps
            .iter()
            .any(|s| matches!(s.op, Op::Compute(ir::Alu::Sub)));
        // ADD/SUB of zero can fold away.
        if word & 0x3ffc00 != 0 {
            assert_eq!(sub, matches!(reference.opcode, Opcode::SUB | Opcode::SUBS))
        }
        assert_eq!(
            flags,
            matches!(reference.opcode, Opcode::ADDS | Opcode::SUBS)
        );
    }
}

#[test]
fn every_pair_stops_before_illegal() {
    for (arch, code, len) in [
        (Arm, &[0x1f, 0x20, 3, 0xd5, 0, 0, 0, 0][..], 4),
        (X86, &[0x90, 15, 11], 1),
    ] {
        for host in [Arm, X86] {
            let block = translate(arch, host, Features::default(), 0, code).unwrap();
            assert_eq!(block.exit, Exit::Direct(len));
            assert_eq!(block.sites.len(), 1);
            assert!(!block.code.is_empty());
            assert!(
                translate(arch, host, Features::default(), len, &code[len as usize..]).is_err()
            );
        }
    }
}

#[test]
fn memory_order_is_a_host_input() {
    let code = [0x8b, 0, 0x89, 0x01];
    for tso in [false, true] {
        let block = translate(
            X86,
            Arm,
            Features {
                tso,
                ..Features::default()
            },
            0,
            &code,
        )
        .unwrap();
        let count = block
            .code
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|w| **w == 0xd5033bbfu32.to_le_bytes())
            .count();
        assert_eq!(count, if tso { 0 } else { 2 })
    }
}

#[test]
fn repeat_checks_count_before_touching_memory() {
    let mut cpu = Cpu::new();
    cpu.slots[7] = u64::MAX;
    cpu.run(X86, &[0xf3, 0x48, 0xab]).unwrap();
    assert_eq!(cpu.slots[PC as usize], 3);
    cpu.slots[1] = 2;
    cpu.slots[7] = 24;
    cpu.slots[0] = 1;
    cpu.slots[D as usize] = 1;
    for pc in [0, 3] {
        cpu.run(X86, &[0xf3, 0x48, 0xab]).unwrap();
        assert_eq!(cpu.slots[PC as usize], pc)
    }
    assert_eq!((cpu.memory[16], cpu.memory[24], cpu.slots[7]), (1, 1, 8))
}

#[test]
fn shifts_preserve_flags_for_a_masked_zero_count() {
    let mut cpu = Cpu::new();
    cpu.slots[0] = u64::MAX;
    cpu.slots[C as usize..=A as usize].fill(1);
    cpu.run(X86, &[0x48, 0xc1, 0xe8, 64]).unwrap();
    assert_eq!(cpu.slots[0], u64::MAX);
    assert_eq!(&cpu.slots[C as usize..=A as usize], &[1; 6])
}

#[test]
fn high_half_and_overflow() {
    let mut cpu = Cpu::new();
    cpu.slots[0] = u64::MAX;
    cpu.slots[1] = 2;
    cpu.run(X86, &[0x48, 0xf7, 0xe1]).unwrap();
    assert_eq!(
        (cpu.slots[2], cpu.slots[0], cpu.slots[V as usize]),
        (1, u64::MAX - 1, 1)
    );
    cpu.run(X86, &[0x48, 0xf7, 0xe9]).unwrap();
    assert_eq!(
        (cpu.slots[2], cpu.slots[0], cpu.slots[C as usize]),
        (u64::MAX, u64::MAX - 3, 0)
    );
    cpu.run(Arm, &0x9bc17c02u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[2], 1);
}

#[test]
fn arm_division_is_total() {
    for (x, y, expected) in [
        (7, 0, 0),
        (i64::MIN, -1, i64::MIN),
        (-19, 4, -4),
        (10, -3, -3),
    ] {
        let mut cpu = Cpu::new();
        cpu.slots[1] = x as u64;
        cpu.slots[2] = y as u64;
        cpu.run(Arm, &0x9ac20c21u32.to_le_bytes()).unwrap();
        assert_eq!(cpu.slots[1], expected as u64)
    }
}

#[test]
fn carry_in_breaks_ties() {
    let mut cpu = Cpu::new();
    cpu.slots[0] = 8;
    cpu.slots[1] = u64::MAX;
    cpu.slots[C as usize] = 1;
    cpu.run(X86, &[0x48, 0x11, 0xc8]).unwrap();
    assert_eq!((cpu.slots[0], cpu.slots[C as usize]), (8, 1));
    cpu.slots[1] = 8;
    cpu.run(X86, &[0x48, 0x19, 0xc8]).unwrap();
    assert_eq!((cpu.slots[0], cpu.slots[C as usize]), (u64::MAX, 1))
}

#[test]
fn locked_add_and_compare() {
    let mut cpu = Cpu::new();
    cpu.slots[1] = 32;
    cpu.slots[2] = 11;
    cpu.memory[32] = 9;
    // LOCK XADD [RCX],EDX
    cpu.run(X86, &[0xf0, 0x0f, 0xc1, 0x11]).unwrap();
    assert_eq!((cpu.memory[32], cpu.slots[2]), (20, 9));
    for (new, success) in [(20, 0), (9, 1)] {
        // LOCK CMPXCHG [RCX],EDX
        cpu.run(X86, &[0xf0, 0x0f, 0xb1, 0x11]).unwrap();
        assert_eq!(
            (cpu.memory[32], cpu.slots[0], cpu.slots[Z as usize]),
            (new, 20, success)
        )
    }
    assert!(decode(X86, 0, &[0xf0, 0x01, 0xd1]).is_err());
}

#[test]
fn arm_lse_is_optional_on_the_host() {
    let mut cpu = Cpu::new();
    cpu.slots[1] = 32;
    cpu.slots[2] = 5;
    cpu.memory[32] = 17;
    let bytes = 0xf8e20023u32.to_le_bytes();
    cpu.run(Arm, &bytes).unwrap();
    assert_eq!((cpu.memory[32], cpu.slots[3]), (22, 17));
    for lse in [true, false] {
        let block = translate(
            Arm,
            Arm,
            Features {
                lse,
                ..Features::default()
            },
            0,
            &bytes,
        )
        .unwrap();
        let words = block.code.as_chunks::<4>().0;
        assert_eq!(words.contains(&0xf8e20023u32.to_le_bytes()), lse);
        assert_eq!(words.contains(&0xc85ffc23u32.to_le_bytes()), !lse)
    }
}

#[test]
fn exclusive_store_checks_the_reservation() {
    let mut cpu = Cpu::new();
    cpu.memory[32] = 77;
    cpu.slots[1] = 32;
    cpu.slots[5] = 99;
    let load = 0xc85ffc23u32.to_le_bytes();
    let store = 0xc804fc25u32.to_le_bytes();
    cpu.run(Arm, &load).unwrap();
    cpu.run(Arm, &store).unwrap();
    assert_eq!((cpu.memory[32], cpu.slots[3], cpu.slots[4]), (99, 77, 0));
    cpu.slots[1] = 400;
    cpu.run(Arm, &store).unwrap();
    assert_eq!(cpu.slots[4], 1);
    cpu.slots[1] = 32;
    cpu.run(Arm, &load).unwrap();
    cpu.run(Arm, &0xd5033f5fu32.to_le_bytes()).unwrap();
    cpu.run(Arm, &store).unwrap();
    assert_eq!(cpu.slots[4], 1)
}

#[test]
fn bit_string_extends_before_its_base() {
    let mut cpu = Cpu::new();
    cpu.slots[1] = 64;
    cpu.slots[2] = u64::MAX;
    cpu.memory[63] = 128;
    cpu.run(X86, &[0x48, 0x0f, 0xb3, 0x11]).unwrap();
    assert_eq!((cpu.slots[C as usize], cpu.memory[63]), (1, 0))
}

#[test]
fn locked_or_zero_is_still_a_memory_access() {
    let mut cpu = Cpu::new();
    cpu.slots[4] = 32;
    cpu.memory[32] = 255;
    let bytes = [0xf0, 0x83, 0x0c, 0x24, 0];
    cpu.run(X86, &bytes).unwrap();
    assert_eq!((cpu.slots[Z as usize], cpu.memory[32]), (0, 255));
    cpu.slots[4] = 256;
    assert_eq!(cpu.run(X86, &bytes), Err(0))
}

#[test]
fn fault_map_skips_eliminated_instructions() {
    let block = translate(
        X86,
        Arm,
        Features::default(),
        0x8000,
        &[0x90, 0x90, 0x8b, 0x01],
    )
    .unwrap();
    assert_eq!(block.guest_pc(block.sites[0].offset), Some(0x8002));
    assert_eq!(block.guest_pc(block.code.len()), None)
}

#[test]
fn scalar_float_moves_keep_the_right_lanes() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    cpu.slots[first] = (99 << 32) | u64::from(1.25f32.to_bits());
    cpu.slots[first + 1] = 87;
    cpu.slots[first + 2] = u64::from(2.5f32.to_bits());
    cpu.run(X86, &[0xf3, 0x0f, 0x58, 0xc1]).unwrap();
    assert_eq!(cpu.slots[first], (99 << 32) | u64::from(3.75f32.to_bits()));
    assert_eq!(cpu.slots[first + 1], 87);
    cpu.run(Arm, &0x1e210800u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[first], u64::from(9.375f32.to_bits()));
    assert_eq!(cpu.slots[first + 1], 0)
}

#[test]
fn ordered_zeros_and_unordered_nans() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    cpu.slots[first] = (-0.0f64).to_bits();
    cpu.run(X86, &[0x66, 15, 0x2e, 0xc1]).unwrap();
    assert_eq!(&cpu.slots[C as usize..=P as usize], &[0, 1, 0, 0, 0]);
    cpu.run(Arm, &0x1e611800u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[first], 0x7ff8000000000000);
    cpu.run(Arm, &0x1e612000u32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[C as usize..=V as usize], &[1, 0, 0, 1]);
    cpu.run(X86, &[0x66, 15, 0x2e, 0xc1]).unwrap();
    assert_eq!(&cpu.slots[C as usize..=P as usize], &[1, 1, 0, 0, 1]);
}

#[test]
fn packed_bytes_do_not_carry_into_the_next_lane() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    cpu.slots[first..first + 2].fill(u64::MAX);
    cpu.slots[first + 2..first + 4].fill(0x0101010101010101);
    cpu.run(X86, &[0x66, 15, 0xfc, 0xc1]).unwrap();
    assert_eq!(&cpu.slots[first..first + 2], &[0, 0]);
    cpu.run(Arm, &0x6e218400u32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[first..first + 2], &[u64::MAX; 2])
}

#[test]
fn arm_immediate_float_and_conditional_compare() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    for (word, bits) in [
        (0x1e601000u32, 2f64.to_bits()),
        (0x1e2c1000, u64::from(0.5f32.to_bits())),
    ] {
        cpu.run(Arm, &word.to_le_bytes()).unwrap();
        assert_eq!(cpu.slots[first], bits)
    }
    cpu.slots[Z as usize] = 0;
    cpu.run(Arm, &0x1e20042au32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[C as usize..=V as usize], &[1, 0, 1, 0])
}

#[test]
fn wide_division_checks_the_quotient_before_writing_either_register() {
    let divide = |bytes: &[u8], ax, dx, divisor| {
        let mut cpu = Cpu::new();
        cpu.slots[..3].copy_from_slice(&[ax, divisor, dx]);
        let Exit::Divide(op) = cpu.run(X86, bytes).unwrap() else {
            panic!()
        };
        let mut state = State {
            divisor: cpu.slots[DIVISOR as usize],
            ..State::default()
        };
        state.r[..3].copy_from_slice(&cpu.slots[..3]);
        let before = state.clone();
        op.complete(&mut state).map_or_else(
            || {
                assert_eq!(state, before);
                None
            },
            |()| {
                assert_eq!(state.pc, bytes.len() as u64);
                Some((state.r[0], state.r[2]))
            },
        )
    };
    // idiv cl, div cx, idiv ecx, div rcx and idiv rcx respectively.
    assert_eq!(
        divide(&[0xf6, 0xf9], 0x1234_fff9, 8, 3),
        Some((0x1234_fffe, 8))
    );
    assert_eq!(
        divide(&[0x66, 0xf7, 0xf1], 0x10002, 0x20001, 5),
        Some((0x13333, 0x20003))
    );
    assert_eq!(
        divide(&[0xf7, 0xf9], u64::MAX - 8, u64::MAX, 2),
        Some((0xffff_fffc, 0xffff_ffff))
    );
    assert_eq!(divide(&[0x48, 0xf7, 0xf1], 0, 1, 2), Some((1 << 63, 0)));
    assert_eq!(divide(&[0x48, 0xf7, 0xf9], 0, 1 << 63, u64::MAX), None);
    assert_eq!(divide(&[0xf6, 0xf9], 128, 0, 1), None);
    assert_eq!(divide(&[0xf6, 0xf1], 256, 0, 1), None);
    assert_eq!(divide(&[0xf6, 0xf1], 0, 0, 0), None);
}

#[test]
fn cpuid_uses_the_guest_leaf_and_preserves_flags() {
    let mut cpu = Cpu::new();
    cpu.slots[C as usize] = 1;
    cpu.slots[0] = 1 << 32;
    cpu.run(X86, &[0x0f, 0xa2]).unwrap();
    assert_eq!(cpu.slots[0], 1);
    assert_eq!(cpu.slots[3], u32::from_le_bytes(*b"Epit") as u64);
    cpu.run(X86, &[0x0f, 0xa2]).unwrap();
    assert_eq!(cpu.slots[2], 1 << 15);
    assert_eq!(cpu.slots[1], (1 << 13) | (1 << 23));
    assert_eq!(cpu.slots[C as usize], 1);
}

#[test]
fn reverse_four_words_in_place() {
    for (arch, code) in [
        (Arm, &[0x00, 0x08, 0xa0, 0x4e, 0x00, 0x40, 0x00, 0x6e][..]),
        (X86, &[0x66, 0x0f, 0x70, 0xc0, 0x1b][..]),
    ] {
        let mut cpu = Cpu::new();
        let at = VECTOR as usize;
        cpu.slots[at..at + 2].copy_from_slice(&[0x200000001, 0x400000003]);
        cpu.run(arch, code).unwrap();
        assert_eq!(&cpu.slots[at..at + 2], &[0x300000004, 0x100000002]);
    }
}

#[test]
fn arbitrary_input_is_bounded() {
    let mut seed = 0x1234_5678_9012_3456;
    for _ in 0..16384 {
        let mut bytes = [0; 16];
        for byte in &mut bytes {
            *byte = random(&mut seed) as u8;
        }
        for guest in [Arm, X86] {
            let Ok((mut insns, exit)) = decode(guest, u64::MAX - 3, &bytes) else {
                continue;
            };
            ir::prune(&mut insns);
            for host in [Arm, X86] {
                let block = emit::block(host, Features::default(), &insns, exit);
                assert!(!block.code.is_empty());
                assert_eq!(block.sites.len(), insns.len());
            }
        }
    }
}

#[test]
fn x86_accepted_lengths() {
    use iced_x86::{Decoder, DecoderOptions};
    let mut seed = 0xfda6_2bc7;
    for _ in 0..131072 {
        let mut bytes = [0; 15];
        for byte in &mut bytes {
            *byte = random(&mut seed) as u8;
        }
        let b = Builder::new(X86);
        if let Some(len) = x86::read(&b, 0, &bytes) {
            let reference = Decoder::new(64, &bytes, DecoderOptions::NONE).decode();
            assert!(!reference.is_invalid(), "{:02x?}", &bytes[..len]);
            assert_eq!(len, reference.len(), "{:02x?}", bytes);
        }
    }
}

#[test]
fn arm_accepted_encodings() {
    use yaxpeax_arch::{Decoder, U8Reader};
    use yaxpeax_arm::armv8::a64::InstDecoder;
    let mut seed = 0x64ca_f90a;
    for _ in 0..131072 {
        let word = random(&mut seed) as u32;
        let bytes = word.to_le_bytes();
        let b = Builder::new(Arm);
        if arm::read(&b, 0, &bytes).is_some() {
            assert!(
                InstDecoder::default()
                    .decode(&mut U8Reader::new(&bytes))
                    .is_ok(),
                "{word:08x}"
            );
        }
    }
}

#[test]
fn rcpc_orders_aligned_accesses_and_keeps_the_unaligned_fallback() {
    for (prefix, size) in [
        (&[][..], 0),
        (&[0x66][..], 1),
        (&[][..], 2),
        (&[0x48][..], 3),
    ] {
        let mut code = vec![];
        for op in [0x8b, 0x89] {
            code.extend(prefix);
            code.extend([op - u8::from(size == 0), 0x01]);
        }
        let block = translate(
            X86,
            Arm,
            Features {
                rcpc: true,
                ..Features::default()
            },
            0,
            &code,
        )
        .unwrap();
        let words = block.code.as_chunks::<4>().0;
        for base in [0x38bfc021u32, 0x089ffc22] {
            assert!(words.contains(&(base | (size << 30)).to_le_bytes()));
        }
        assert_eq!(words.contains(&0xd5033bbfu32.to_le_bytes()), size != 0);
    }
}

#[test]
fn flag_transfers_and_counted_branches() {
    let mut cpu = Cpu::new();
    cpu.slots[0] = 0x9100;
    cpu.slots[1] = 2;
    // SAHF, CMC, LAHF, LOOPNE -5
    assert_eq!(
        cpu.run(X86, &[0x9e, 0xf5, 0x9f, 0xe0, 0xfb]),
        Ok(Exit::Branch(0, 5))
    );
    assert_eq!(&cpu.slots[..2], &[0x9200, 1]);
    assert_eq!(cpu.slots[PC as usize], 0);
    cpu.slots[2] = 0xbfff_ffff;
    cpu.run(Arm, &[2, 0x42, 0x1b, 0xd5, 3, 0x42, 0x3b, 0xd5])
        .unwrap();
    assert_eq!(cpu.slots[3], 0xb000_0000);
}

#[test]
fn arm_extract_and_signed_pair() {
    let mut cpu = Cpu::new();
    cpu.slots[1] = 0x11223344;
    cpu.slots[2] = 0xfedcba98_76543210;
    cpu.run(Arm, &0x13823420u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[0], (0x11223344_76543210u64 >> 13) as u32 as u64);
    cpu.run(Arm, &0xdac00420u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[0], 0x22114433);
    cpu.slots[2] = 32;
    cpu.memory[32..40].copy_from_slice(&0x00000001_80000000u64.to_le_bytes());
    cpu.run(Arm, &0x68c10440u32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[..3], &[0xffff_ffff_8000_0000, 1, 40]);
}

#[test]
fn register_contract_is_injective_and_reserves_the_runtime() {
    for (host, reserved) in [
        (
            Arm,
            &[0, 1, 2, 3, 4, 5, 18, 23, 24, 25, 26, 27, 28, 29, 30, 31][..],
        ),
        (X86, &[0, 1, 2, 4, 6, 7, 10, 11, 15][..]),
    ] {
        let mut guest = [false; 32];
        let mut used = [false; 32];
        for &(g, h) in registers(host) {
            assert!(!core::mem::replace(&mut guest[g as usize], true));
            assert!(!core::mem::replace(&mut used[h as usize], true));
            assert!(!reserved.contains(&h))
        }
        if host == Arm {
            assert!(guest[..16].iter().all(|x| *x));
            assert_eq!(ARM_VECTOR_BASE, 16)
        }
    }
}

#[test]
fn independent_decoders_accept_unit_text_and_link_patches() {
    use iced_x86::{Decoder as Intel, DecoderOptions};
    use yaxpeax_arch::{Decoder, U8Reader};
    use yaxpeax_arm::armv8::a64::InstDecoder;
    let mut seed = 0x9245eca1;
    for _ in 0..1024 {
        let bytes: [u8; 16] = core::array::from_fn(|_| random(&mut seed) as u8);
        for guest in [X86, Arm] {
            for host in [X86, Arm] {
                let Ok(unit) = unit(guest, host, Features::default(), 0, 0, |p| {
                    bytes.get(p as usize..)
                }) else {
                    continue;
                };
                let check = |code: &[u8]| match host {
                    X86 => {
                        let mut decoder = Intel::new(64, code, DecoderOptions::NONE);
                        while decoder.can_decode() {
                            let start = decoder.position();
                            assert!(
                                !decoder.decode().is_invalid(),
                                "at {start} for {guest:?} {bytes:02x?}"
                            );
                        }
                    }
                    Arm => {
                        let (words, tail) = code.as_chunks::<4>();
                        assert!(tail.is_empty());
                        for word in words {
                            assert!(
                                InstDecoder::default()
                                    .decode(&mut U8Reader::new(word))
                                    .is_ok(),
                                "{word:02x?} for {guest:?} {bytes:02x?}"
                            );
                        }
                    }
                };
                check(&unit.text.code);
                for edge in unit.links {
                    let original = edge.encoding(host, edge.offset, None).unwrap();
                    assert_eq!(
                        original,
                        unit.text.code[edge.offset..edge.offset + original.len()]
                    );
                    check(&edge.encoding(host, edge.offset, Some(unit.entry)).unwrap());
                }
            }
        }
    }
}

#[test]
fn compare_branches_use_host_conditions() {
    use yaxpeax_arch::{Decoder, U8Reader};
    use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode};
    for condition in (0..16).filter(|n| n >> 1 != 5) {
        let bytes = [
            0x48,
            0x39,
            0xd8,
            0x70 | condition,
            0xfb,
            0x31,
            0xc9,
            0x0f,
            0x05,
        ];
        let u = unit(X86, Arm, Features::default(), 0, 0, |p| {
            bytes.get(p as usize..)
        })
        .unwrap();
        let start = u.text.sites[0].offset;
        let branch = u.text.sites[1].offset;
        assert_eq!(branch - start, 4);
        let decode = |at: usize| {
            InstDecoder::default()
                .decode(&mut U8Reader::new(&u.text.code[at..]))
                .unwrap()
                .opcode
        };
        assert_eq!(decode(start), Opcode::SUBS);
        assert!(matches!(decode(branch), Opcode::Bcc(_)));
    }
}

#[test]
fn ordered_displacements_and_scaled_indices() {
    use yaxpeax_arch::{Decoder, U8Reader};
    use yaxpeax_arm::armv8::a64::InstDecoder;
    // MOV EAX,[RSI-1]; MOV [RSI+24],RDX; MOV EDI,[RDX+RCX*4]; ADD EAX,EDX
    let bytes = [
        0x8b, 0x46, 0xff, 0x48, 0x89, 0x56, 0x18, 0x8b, 0x3c, 0x8a, 0x01, 0xd0,
    ];
    let f = Features {
        rcpc: true,
        rcpc2: true,
        flagm: true,
        ..Features::default()
    };
    let u = unit(X86, Arm, f, 0, 0, |p| bytes.get(p as usize..)).unwrap();
    let text = &u.text;
    assert_eq!(u.alignment.len(), 3);
    let decode = |at| {
        let word = &text.code[at..at + 4];
        let inst = InstDecoder::default()
            .decode(&mut U8Reader::new(word))
            .unwrap();
        alloc::format!("{inst}")
    };
    let [load, store, indexed, add, ..] = text.sites.as_slice() else {
        unreachable!()
    };
    assert_eq!(store.offset - load.offset, 4);
    assert_eq!(indexed.offset - store.offset, 4);
    assert_eq!(add.offset - indexed.offset, 8);
    assert!(decode(load.offset).starts_with("ldapur "));
    assert!(decode(store.offset).starts_with("stlur "));
    assert!(decode(indexed.offset).starts_with("add "));
    let instructions: Vec<_> = (add.offset..text.sites[4].offset)
        .step_by(4)
        .map(decode)
        .collect();
    // yaxpeax prints the generic PSTATE spelling of CFINV.
    assert_eq!(instructions[2], "msr pstate.0x0, #0x0");
}

#[test]
fn whole_vector_store_checks_the_complete_range_before_writing() {
    for (guest, code, base) in [
        (X86, [0xf3, 0x0f, 0x7f, 0x06], 6),
        (Arm, 0x3d800020u32.to_le_bytes(), 1),
    ] {
        let mut cpu = Cpu::new();
        cpu.slots[VECTOR as usize] = 0x102030405060708;
        cpu.slots[VECTOR as usize + 1] = u64::MAX;
        for offset in 241..256 {
            cpu.slots[base] = offset;
            let original = cpu.clone();
            assert_eq!(cpu.run(guest, &code), Err(0));
            assert_eq!(cpu, original);
        }
        cpu.slots[base] = 240;
        assert_eq!(cpu.run(guest, &code), Ok(Exit::Direct(4)));
        assert_eq!(&cpu.memory[240..248], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(&cpu.memory[248..], &[255; 8]);
    }
}
