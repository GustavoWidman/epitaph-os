//! The direct path reserves X0 or RDI for its state pointer. X6 or RSI
//! points to the data page. Other operands may coincide, including the
//! destination and an input to a read-modify-write operation.

use super::{Arch, Case, Random, HOST, SEED};

pub(super) fn check() {
    let mut rng = Random(SEED ^ 0x1743);
    conditions(&mut rng);
    strings(&mut rng);
    memory_flags(&mut rng);
    register_shifts(&mut rng);
    vector_transfers(&mut rng);
    shifted_operands(&mut rng);
    bit_strings(&mut rng);
    locked(&mut rng);
    extensions(&mut rng);
    arm_data(&mut rng);
    arm_memory(&mut rng);
    partial_registers(&mut rng);
    counts_and_checksums(&mut rng);
    exclusive_pairs(&mut rng);
    narrow_immediates(&mut rng);
    sse4(&mut rng);
}

fn compare(case: &Case) {
    let result = case.execute(false);
    if HOST == case.arch {
        assert_eq!(result, case.execute(true), "{:02x?}", case.bytes)
    }
}

fn sample(arch: Arch, rng: &mut Random) -> Case {
    let mut c = Case::generate(arch, rng, 0);
    c.bytes.clear();
    c.auxiliary = true;
    c
}

fn conditions(rng: &mut Random) {
    for cc in 0..16u8 {
        for i in 0..16u8 {
            let mut x = sample(Arch::X86, rng);
            let flags = [0, 1, 2, 3].map(|j| u64::from((i >> j) & 1u8));
            x.before.flags[..4].copy_from_slice(&flags);
            let [c, z, n, v] = flags.map(|bit| bit != 0);
            let arm = [z, c, n, v, c && !z, n == v, !z && n == v, true];
            let x86 = [
                v,
                c,
                z,
                c || z,
                n,
                x.before.flags[4] != 0,
                n != v,
                z || n != v,
            ];
            let invert = cc & 1 != 0;
            let index = usize::from(cc / 2);
            let d = (rng.next() & 3) as u8;
            let n = (rng.next() & 3) as u8;
            x.bytes = vec![0x0f, 0x90 | cc, 0xc0 | n];
            compare(&x);
            x.bytes = vec![0x0f, 0x40 | cc, 0xc0 | (d << 3) | n];
            match i % 3 {
                0 => x.bytes.insert(0, 0x66),
                1 => x.bytes.insert(0, 0x48),
                _ => {}
            }
            compare(&x);
            // A taken branch skips MOV EAX,1. Both paths finish at
            // the same PC, where the native wrapper saves the result.
            x.bytes = vec![0x70 | cc, 5, 0xb8, 1, 0, 0, 0];
            let result = x.linked();
            if HOST == Arch::X86 {
                assert_eq!(result, x.execute(true), "Jcc {cc} flags {i}");
            }
            let mut expected = x.before.clone();
            if x86[index] == invert {
                expected.r[0] = 1;
            }
            expected.pc = 7;
            assert_eq!(result, (expected, x.memory));

            let mut a = sample(Arch::Arm, rng);
            a.before.flags[..4].copy_from_slice(&flags);
            let cond = u32::from(cc) << 12;
            let wide = u32::from(i & 1) << 31;
            let m = 1 + rng.next() as u32 % 3;
            let n = 1 + rng.next() as u32 % 3;
            let d = 1 + rng.next() as u32 % 3;
            let select = [0x1a800000u32, 0x1a800400, 0x5a800000, 0x5a800400][(i / 2 % 4) as usize];
            let word = wide | select | (m << 16) | cond | (n << 5) | d;
            a.bytes = word.to_le_bytes().to_vec();
            compare(&a);
            let cmp = [0x3a400000u32, 0x7a400000, 0x3a400800, 0x7a400800][(i / 2 % 4) as usize];
            let rhs = if cmp & 0x800 != 0 {
                rng.next() as u32 & 31
            } else {
                m
            };
            let word = cmp | wide | (rhs << 16) | cond | (n << 5) | (rng.next() as u32 & 15);
            a.bytes = word.to_le_bytes().to_vec();
            compare(&a);
            a.bytes = [0x54000040 | u32::from(cc), 0xd2800023]
                .map(u32::to_le_bytes)
                .concat();
            let result = a.linked();
            if HOST == Arch::Arm {
                assert_eq!(result, a.execute(true), "B.cond {cc} flags {i}");
            }
            let mut expected = a.before.clone();
            if cc < 14 && arm[index] == invert {
                expected.r[3] = 1;
            }
            expected.pc = 8;
            assert_eq!(result, (expected, a.memory));
        }
    }
}

fn bit_strings(rng: &mut Random) {
    for op in [0xa3, 0xab, 0xb3, 0xbb] {
        for bits in [16, 32, 64] {
            for i in 0..24 {
                let mut x = sample(Arch::X86, rng);
                if bits != 32 {
                    x.bytes.push(if bits == 16 { 0x66 } else { 0x48 })
                }
                let reg = rng.next() as u8 & 3;
                let immediate = i % 2 == 0;
                let field = if immediate { op >> 3 & 7 } else { reg };
                x.bytes.extend([0x0f, if immediate { 0xba } else { op }]);
                if i % 3 == 0 {
                    // Index a word on either side of a base in the middle
                    // of the page. Immediate offsets stay inside one word.
                    x.before.r[reg as usize] = rng.next() % 448;
                    x.before.r[reg as usize] = x.before.r[reg as usize].wrapping_sub(224);
                    x.bytes.extend([0x46 | (field << 3), 32]);
                } else {
                    x.bytes.push(0xc0 | (field << 3) | (rng.next() as u8 & 3));
                }
                if immediate {
                    x.bytes.push(rng.next() as u8)
                }
                let mut actual = x.execute(false);
                if HOST == Arch::X86 {
                    let mut expected = x.execute(true);
                    // OF, SF, AF and PF are undefined. ZF and DF are preserved.
                    for j in [2, 3, 4, 5] {
                        actual.0.flags[j] = 0;
                        expected.0.flags[j] = 0;
                    }
                    assert_eq!(actual, expected, "{:02x?}", x.bytes)
                }
            }
        }
    }
}

fn locked(rng: &mut Random) {
    // ADD, OR, AND, SUB, XOR, XCHG, XADD, CMPXCHG, INC and DEC.
    for op in [0x01, 0x09, 0x21, 0x29, 0x31, 0x87, 0xc1, 0xb1, 0xff] {
        for bits in [8, 16, 32, 64] {
            for i in 0..12 {
                let mut x = sample(Arch::X86, rng);
                x.bytes.push(0xf0);
                if bits == 16 {
                    x.bytes.push(0x66)
                }
                if bits == 64 {
                    x.bytes.push(0x48)
                }
                if matches!(op, 0xc1 | 0xb1) {
                    x.bytes.push(0x0f)
                }
                let reg = if op == 0xff {
                    i & 1
                } else {
                    rng.next() as u8 & 3
                };
                let offset = rng.next() as u8 & 7;
                if op == 0xb1 && i % 2 == 0 {
                    x.before.r[0] = x.memory[usize::from(offset)]
                }
                x.bytes
                    .extend([op - u8::from(bits == 8), 0x46 | (reg << 3), offset * 8]);
                // AF is undefined after the three logical operations.
                x.auxiliary = !matches!(op, 0x09 | 0x21 | 0x31);
                compare(&x);
            }
        }
    }
}

fn extensions(rng: &mut Random) {
    for op in [0xb6, 0xb7, 0xbe, 0xbf] {
        for i in 0..48 {
            let mut x = sample(Arch::X86, rng);
            match i % 3 {
                0 if op & 1 == 0 => x.bytes.push(0x66),
                1 => x.bytes.push(0x48),
                _ => {}
            }
            let dst = (rng.next() as u8 & 3) << 3;
            x.bytes.extend([0x0f, op]);
            if i % 2 == 0 {
                let mask = if op & 1 == 0 && i % 3 != 1 { 7 } else { 3 };
                x.bytes.push(0xc0 | dst | (rng.next() as u8 & mask))
            } else {
                x.bytes.extend([0x46 | dst, (rng.next() % 63) as u8]);
            }
            compare(&x);
        }
    }
    for op in [0x98, 0x99, 0x9e, 0x9f, 0xf5, 0xf8, 0xf9] {
        for i in 0..24 {
            let mut x = sample(Arch::X86, rng);
            if op <= 0x99 && i % 3 != 0 {
                x.bytes.push(if i % 3 == 1 { 0x66 } else { 0x48 })
            }
            x.bytes.push(op);
            compare(&x);
        }
    }
}

fn arm_data(rng: &mut Random) {
    for i in 0..256u32 {
        let mut a = sample(Arch::Arm, rng);
        let r = 1 + rng.next() as u32 % 4;
        let wide = i & 1;
        let half = rng.next() as u32 % (2 + 2 * wide);
        let word = 0x72800000 | wide << 31 | half << 21 | (rng.next() as u32 & 65535) << 5 | r;
        a.bytes = word.to_le_bytes().to_vec();
        compare(&a);
        let mut branch = 0x34000040 | wide << 31 | ((i >> 1) & 1) << 24 | r;
        if i & 4 != 0 {
            branch |= 1 << 25 | ((i >> 3) & 31) << 19;
        } else if i & 8 == 0 {
            a.before.r[r as usize] = if wide == 0 { 1 << 32 } else { 0 };
        }
        a.bytes = [branch, 0xd2800023]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let result = a.linked();
        if HOST == Arch::Arm {
            assert_eq!(result, a.execute(true), "{branch:08x}");
        }
        let src = a.before.r[r as usize];
        let set = if i & 4 != 0 {
            (src >> (32 * wide + (i >> 3))) & 1 != 0
        } else if wide != 0 {
            src != 0
        } else {
            src as u32 != 0
        };
        if set != (i & 2 != 0) {
            a.before.r[3] = 1;
        }
        a.before.pc = 8;
        assert_eq!(result, (a.before, a.memory));
    }
    for op in [
        0x5ac00000u32,
        0x5ac00400,
        0x5ac00800,
        0xdac00c00,
        0x5ac01000,
        0xd53b4200,
        0xd51b4200,
    ] {
        for i in 0..24u32 {
            let mut a = sample(Arch::Arm, rng);
            let n = 1 + rng.next() as u32 % 3;
            let d = 1 + rng.next() as u32 % 3;
            let word = if matches!(op, 0xd53b4200 | 0xd51b4200) {
                op | d
            } else {
                op | ((i & 1) << 31) | (n << 5) | d
            };
            a.bytes = word.to_le_bytes().to_vec();
            compare(&a);
        }
    }
    for op in [0x13000000u32, 0x33000000, 0x53000000, 0x13800000] {
        for i in 0..64u32 {
            let mut a = sample(Arch::Arm, rng);
            let n = 1 + rng.next() as u32 % 3;
            let d = 1 + rng.next() as u32 % 3;
            let size = if i & 1 != 0 { 0x80400000 } else { 0 };
            let mask = if i & 1 != 0 { 63 } else { 31 };
            let r = if op == 0x13800000 {
                1 + rng.next() as u32 % 3
            } else {
                rng.next() as u32 & mask
            };
            let s = rng.next() as u32 & mask;
            let word = op | size | (r << 16) | (s << 10) | (n << 5) | d;
            a.bytes = word.to_le_bytes().to_vec();
            compare(&a)
        }
    }
}

fn arm_memory(rng: &mut Random) {
    // X1 points halfway through the page fragment. The signed offsets
    // leave room for the second transfer even for a pair of Q registers.
    let base = super::DATA as u64 + 32;
    for vector in [false, true] {
        for size in 0..=2u32 {
            for mode in 0..=3u32 {
                for load in [false, true] {
                    if !vector && size == 1 && (!load || mode == 0) {
                        continue;
                    }
                    let mut c = sample(Arch::Arm, rng);
                    c.before.r[1] = base;
                    let step = if rng.next() & 1 == 0 { 0x7fu32 } else { 0 };
                    let word = 0x28000000
                        | (size << 30)
                        | (u32::from(vector) << 26)
                        | (mode << 23)
                        | (u32::from(load) << 22)
                        | (step << 15)
                        | (3 << 10)
                        | (1 << 5)
                        | 2;
                    c.bytes = word.to_le_bytes().to_vec();
                    compare(&c)
                }
            }
        }
    }
    for size in 0..=3u32 {
        for opc in 0..=3u32 {
            for vector in [false, true] {
                if opc >= 2 && ((vector && size > 0) || (!vector && size + opc >= 5)) {
                    continue;
                }
                for mode in 0..=5u32 {
                    let mut c = sample(Arch::Arm, rng);
                    c.before.r[1] = base;
                    let form = match mode {
                        0 | 1 | 3 => {
                            let offset = (rng.next() as u32 & 31).wrapping_sub(16);
                            ((offset & 511) << 12) | (mode << 10)
                        }
                        2 => (1 << 24) | (1 << 10),
                        _ => {
                            let shift = mode - 4;
                            c.before.r[3] = if shift == 0 { rng.next() & 15 } else { 1 };
                            let option = [2u32, 3, 6, 7][(rng.next() & 3) as usize];
                            (1 << 21) | (3 << 16) | (option << 13) | (shift << 12) | (2 << 10)
                        }
                    };
                    let word = 0x38000000
                        | (size << 30)
                        | (opc << 22)
                        | (u32::from(vector) << 26)
                        | form
                        | (1 << 5)
                        | 2;
                    c.bytes = word.to_le_bytes().to_vec();
                    compare(&c);
                }
            }
        }
        for op in [0x089ffc00u32, 0x08dffc00] {
            let mut c = sample(Arch::Arm, rng);
            c.bytes = (op | (size << 30) | (6 << 5) | 2).to_le_bytes().to_vec();
            compare(&c)
        }
        // LSE is optional on the reference CPU. The other host still
        // checks the block and unit paths against each other.
        if HOST == Arch::Arm && !super::host::features().lse {
            continue;
        }
        for order in 0..4u32 {
            for op in [0u32, 1, 2, 3, 8] {
                let mut c = sample(Arch::Arm, rng);
                let word = 0x38200000
                    | (size << 30)
                    | (order << 22)
                    | (1 << 16)
                    | (op << 12)
                    | (6 << 5)
                    | 2;
                c.bytes = word.to_le_bytes().to_vec();
                compare(&c);
            }
            for equal in [false, true] {
                let mut c = sample(Arch::Arm, rng);
                c.before.r[1] = c.memory[0] ^ u64::from(!equal);
                let word = 0x08a07c00
                    | (size << 30)
                    | ((order & 2) << 21)
                    | ((order & 1) << 15)
                    | (1 << 16)
                    | (6 << 5)
                    | 2;
                c.bytes = word.to_le_bytes().to_vec();
                compare(&c)
            }
        }
    }
}

/// The native wrapper normally uses RDI for State. Save it and use
/// RDX and RBX to return the final destination and source indices.
fn strings(rng: &mut Random) {
    for size in [1, 2, 4, 8] {
        for copy in [false, true] {
            for backwards in [false, true] {
                for count in [0, 1, 3] {
                    let mut c = sample(Arch::X86, rng);
                    let start = if backwards { 24 } else { 0 };
                    let base = super::DATA as u64 + start;
                    c.before.r[6] = base;
                    c.before.r[7] = base + 32;
                    c.before.r[1] = count;
                    c.before.flags[6] = u64::from(backwards);
                    c.bytes.push(0xf3);
                    match size {
                        2 => c.bytes.push(0x66),
                        8 => c.bytes.push(0x48),
                        _ => {}
                    }
                    c.bytes
                        .push(if copy { 0xa4 } else { 0xaa } | u8::from(size != 1));
                    let mut expected = c.before.clone();
                    expected.pc = c.bytes.len() as u64;
                    expected.r[1] = 0;
                    let mut memory = c.memory;
                    for _ in 0..count {
                        let source = if copy {
                            memory[((expected.r[6] - super::DATA as u64) / 8) as usize]
                        } else {
                            expected.r[0]
                        };
                        let dst = expected.r[7] - super::DATA as u64;
                        let shift = (dst % 8) * 8;
                        let mask = (u64::MAX >> (64 - size * 8)) << shift;
                        let value = if copy { source } else { source << shift };
                        let word = &mut memory[(dst / 8) as usize];
                        *word = (*word & !mask) | (value & mask);
                        let delta = if backwards {
                            0u64.wrapping_sub(size)
                        } else {
                            size
                        };
                        if copy {
                            expected.r[6] = expected.r[6].wrapping_add(delta);
                        }
                        expected.r[7] = expected.r[7].wrapping_add(delta);
                    }
                    let linked = c.linked();
                    assert_eq!(linked, (expected.clone(), memory), "{:02x?}", c.bytes);
                    if HOST == Arch::X86 {
                        c.before.r[2] = base + 32;
                        let mut wrapped =
                            vec![0x57, 0x48, 0x89, 0xd7, if backwards { 0xfd } else { 0xfc }];
                        wrapped.extend(&c.bytes);
                        wrapped.extend([0xfc, 0x48, 0x89, 0xfa, 0x48, 0x89, 0xf3, 0x5f]);
                        c.bytes = wrapped;
                        let (mut native, data) = c.execute(true);
                        native.pc = expected.pc;
                        native.r[7] = native.r[2];
                        native.r[6] = native.r[3];
                        native.r[2..4].copy_from_slice(&expected.r[2..4]);
                        assert_eq!(linked, (native, data));
                    }
                }
            }
        }
    }
}

/// Exercise low and high byte inputs, word comparisons, and flag
/// commits after memory writes. Logic leaves AF undefined.
fn memory_flags(rng: &mut Random) {
    for width in [8, 16, 32, 64] {
        for group in 0..=8 {
            for n in 0..16 {
                let mut x = sample(Arch::X86, rng);
                if width == 16 {
                    x.bytes.push(0x66)
                }
                if width == 64 {
                    x.bytes.push(0x48)
                }
                let reg = rng.next() as u8 & if width == 8 { 7 } else { 3 };
                let byte = u8::from(width == 8);
                let offset = (rng.next() % 56) as u8;
                if n % 2 == 0 {
                    let op = if group == 8 { 0x85 } else { group * 8 + 1 };
                    x.bytes.extend([op - byte, 0x46 | (reg << 3), offset]);
                } else if group == 8 {
                    x.bytes.extend([0xf7 - byte, 0x46, offset]);
                    x.bytes
                        .extend_from_slice(&rng.next().to_le_bytes()[..(width.min(32) / 8)]);
                } else {
                    x.bytes.extend([
                        if width == 8 { 0x80 } else { 0x83 },
                        0x46 | group << 3,
                        offset,
                        rng.next() as u8,
                    ]);
                }
                x.auxiliary = !matches!(group, 1 | 4 | 6 | 8);
                compare(&x);
            }
        }
    }
}

/// Variable counts include RCX as the shifted register. Nonzero shifts
/// leave AF undefined. OF is defined only for counts zero and one.
fn register_shifts(rng: &mut Random) {
    for bits in [32u8, 64] {
        for group in [0, 1, 4, 5, 6, 7] {
            for immediate in [false, true] {
                for n in 0..32 {
                    let mut x = sample(Arch::X86, rng);
                    let r = rng.next() as u8 & 3;
                    let count = match n {
                        0 => 0,
                        1 => 1,
                        2 => bits,
                        3 => bits - 1,
                        _ => rng.next() as u8,
                    };
                    if bits == 64 {
                        x.bytes.push(0x48);
                    }
                    x.bytes
                        .extend([if immediate { 0xc1 } else { 0xd3 }, 0xc0 | (group << 3) | r]);
                    if immediate {
                        x.bytes.push(count);
                    } else {
                        x.before.r[1] = (x.before.r[1] & !255) | u64::from(count);
                    }
                    let masked = count & (bits - 1);
                    x.auxiliary = group < 4 || masked == 0;
                    let mut actual = x.execute(false);
                    if HOST == Arch::X86 {
                        let mut expected = x.execute(true);
                        if masked > 1 {
                            actual.0.flags[3] = 0;
                            expected.0.flags[3] = 0;
                        }
                        assert_eq!(actual, expected, "{:02x?}", x.bytes);
                    }
                }
            }
        }
    }
}

fn vector_transfers(rng: &mut Random) {
    for n in 0..128 {
        let off = (rng.next() % 49) as u8;
        let reg = rng.next() as u8 & 7;
        let load = n % 2 == 0;
        for arch in [Arch::Arm, Arch::X86] {
            let mut c = sample(arch, rng);
            match arch {
                Arch::X86 => {
                    let (prefix, op, aligned) = match n / 2 % 4 {
                        0 => (0xf3, 0x6f, false),
                        1 => (0x66, 0x6f, true),
                        2 => (0, 0x10, false),
                        _ => (0, 0x28, true),
                    };
                    if prefix != 0 {
                        c.bytes.push(prefix);
                    }
                    let op = if load {
                        op
                    } else if op == 0x6f {
                        0x7f
                    } else {
                        op + 1
                    };
                    c.bytes.extend([
                        0x0f,
                        op,
                        0x46 | reg << 3,
                        if aligned { off & !15 } else { off },
                    ]);
                }
                Arch::Arm => {
                    let word =
                        0x3c8000c0 | u32::from(load) << 22 | u32::from(off) << 12 | u32::from(reg);
                    c.bytes.extend(word.to_le_bytes());
                }
            }
            compare(&c);
        }
    }
}

/// Use both widths, aliases, ZR and all legal shift operators.
fn shifted_operands(rng: &mut Random) {
    for base in [
        0x0b000000u32,
        0x2b000000,
        0x4b000000,
        0x6b000000,
        0x0a000000,
        0x2a000000,
        0x4a000000,
        0x6a000000,
        0x0a200000,
        0x2a200000,
        0x4a200000,
        0x6a200000,
    ] {
        for shift in 0..=3 {
            if shift == 3 && base & (1 << 24) != 0 {
                continue;
            }
            for n in 0..24 {
                let mut c = sample(Arch::Arm, rng);
                let wide = n & 1;
                let mask = if wide != 0 { 63 } else { 31 };
                let count = match n {
                    0 | 1 => 0,
                    2 | 3 => mask,
                    _ => rng.next() as u32 & mask,
                };
                let mut reg = || [1, 2, 3, 31][rng.next() as usize & 3];
                let word = base
                    | wide << 31
                    | shift << 22
                    | reg() << 16
                    | count << 10
                    | reg() << 5
                    | reg();
                c.bytes.extend(word.to_le_bytes());
                compare(&c);
            }
        }
    }
}

fn partial_registers(rng: &mut Random) {
    for width in [8, 16] {
        for n in 0..256 {
            let mut x = sample(Arch::X86, rng);
            let d = rng.next() as u8 & if width == 16 { 3 } else { 7 };
            let src = rng.next() as u8 & if width == 16 { 3 } else { 7 };
            if n < 96 {
                let group = [0, 1, 4, 5, 6][n % 5];
                if width == 16 {
                    x.bytes.push(0x66);
                }
                x.bytes
                    .extend([group * 8 + u8::from(width == 16), 0xc0 | src << 3 | d]);
                x.auxiliary = matches!(group, 0 | 5);
                compare(&x);
                x.bytes.clear();
                x.auxiliary = true;
            }
            // ADC produces a new carry. A subsequent INC or DEC must
            // preserve it while committing just the addressed subregister.
            if n % 4 >= 2 {
                x.bytes.extend([0x48, 0x11, 0xc9]);
            }
            if width == 16 {
                x.bytes.push(0x66);
            }
            let word = u8::from(width == 16);
            match n % 4 {
                0 => x.bytes.extend([0x88 | word, 0xc0 | src << 3 | d]),
                1 => x
                    .bytes
                    .extend([0x8a | word, 0x46 | d << 3, rng.next() as u8 % 60]),
                _ => x.bytes.extend([0xfe | word, 0xc0 | (n as u8 & 1) << 3 | d]),
            }
            compare(&x);
        }
    }
}

fn counts_and_checksums(rng: &mut Random) {
    for width in [8u8, 16, 32, 64] {
        for i in 0..128 {
            let mut arm = sample(Arch::Arm, rng);
            let n = 1 + rng.next() as u32 % 4;
            let m = 1 + rng.next() as u32 % 4;
            let d = 1 + rng.next() as u32 % 4;
            let op = 0x1ac04000
                | u32::from(width == 64) << 31
                | (width.trailing_zeros() - 3) << 10
                | (i & 1) << 12
                | m << 16
                | n << 5
                | d;
            arm.bytes.extend(op.to_le_bytes());
            let expected = arm.execute_with(false, Default::default());
            if HOST == Arch::Arm && super::host::features().crc32 {
                assert_eq!(expected, arm.execute(true), "{op:08x}");
            }
            for population in [true, false] {
                if population && width == 8 {
                    continue;
                }
                let mut x = sample(Arch::X86, rng);
                let src = rng.next() as u8 & if width == 8 { 7 } else { 3 };
                let dst = rng.next() as u8 & 3;
                if width == 16 {
                    x.bytes.push(0x66);
                }
                x.bytes.push(if population { 0xf3 } else { 0xf2 });
                if width == 64 || (width == 8 && i & 4 != 0 && src < 4) {
                    x.bytes.push(0x48);
                }
                if population {
                    x.bytes.extend([0x0f, 0xb8]);
                } else {
                    x.bytes.extend([0x0f, 0x38, 0xf0 | u8::from(width != 8)]);
                }
                if i & 1 == 0 {
                    if i % 8 == 0 {
                        x.before.r[usize::from(src & 3)] = 0;
                    }
                    x.bytes.push(0xc0 | dst << 3 | src);
                } else {
                    x.bytes.extend([0x46 | dst << 3, rng.next() as u8 % 56]);
                }
                let expected = x.execute_with(false, Default::default());
                if HOST == Arch::X86 {
                    assert_eq!(expected, x.execute(true), "{:02x?}", x.bytes);
                }
            }
        }
    }
}

/// Compare both exclusive widths, with and without acquire and release.
/// X6 points to aligned data. The direct sequence may lose its monitor
/// on an interrupt, so retry it from the original input on that path.
fn exclusive_pairs(rng: &mut Random) {
    for i in 0..256u32 {
        let mut x = sample(Arch::Arm, rng);
        let wide = i & 1 != 0;
        let clear = i & 8 != 0;
        let pair = 0x88200000 | u32::from(wide) << 30 | 6 << 5;
        let first = 1 + rng.next() as u32 % 3;
        let second = first % 3 + 1;
        let a = 1 + rng.next() as u32 % 3;
        let b = 1 + rng.next() as u32 % 3;
        let offset = (rng.next() as usize % 4) * 2;
        x.before.r[6] += (offset * 8) as u64;
        x.bytes
            .extend((pair | 0x5f0000 | (i & 2) << 14 | second << 10 | first).to_le_bytes());
        if clear {
            x.bytes.extend(0xd5033f5fu32.to_le_bytes());
        }
        x.bytes
            .extend((pair | 4 << 16 | (i & 4) << 13 | b << 10 | a).to_le_bytes());
        let (state, data) = x.execute(false);
        let mut expected = x.before.clone();
        expected.pc = x.bytes.len() as u64;
        let low = x.memory[offset];
        let high = x.memory[offset + 1];
        expected.r[first as usize] = if wide { low } else { low & 0xffff_ffff };
        expected.r[second as usize] = if wide { high } else { low >> 32 };
        expected.r[4] = u64::from(clear);
        let mut output = x.memory;
        if !clear {
            let (left, right) = (expected.r[a as usize], expected.r[b as usize]);
            if wide {
                output[offset..offset + 2].copy_from_slice(&[left, right]);
            } else {
                output[offset] = (left & 0xffff_ffff) | right << 32;
            }
        }
        if HOST == Arch::Arm {
            let mut direct = x.execute(true);
            for _ in 0..8 {
                if clear || direct.0.r[4] == 0 {
                    break;
                }
                direct = x.execute(true);
            }
            assert_eq!(direct, (expected.clone(), output), "{:02x?}", x.bytes);
        }
        expected.exclusive[1] = low;
        if wide {
            expected.expected_high = high;
        }
        assert_eq!((state, data), (expected, output), "{:02x?}", x.bytes);
    }
}

/// Exercise sign-bit masks, high bytes and all low-word source bits.
/// AND and TEST leave AF undefined. SUB and CMP define it.
fn narrow_immediates(rng: &mut Random) {
    for bits in [8u8, 16] {
        for group in [4, 5, 7, 8] {
            for n in 0..64 {
                let mut x = sample(Arch::X86, rng);
                if bits == 16 {
                    x.bytes.push(0x66);
                }
                let test = group == 8;
                x.bytes
                    .push(if test { 0xf6 } else { 0x80 } + u8::from(bits == 16));
                let reg = if test { 0 } else { group << 3 };
                if n % 3 == 1 {
                    x.bytes.extend([0x46 | reg, (rng.next() % 56) as u8]);
                } else {
                    let rm = rng.next() as u8 & if bits == 8 { 7 } else { 3 };
                    x.bytes.push(0xc0 | reg | rm);
                }
                let mask = if matches!(group, 5 | 7) {
                    0
                } else {
                    match n % 5 {
                        0 => 0x1f,
                        1 => 1 << (bits - 1),
                        2 => 1 << (rng.next() % u64::from(bits)),
                        3 => u16::MAX,
                        _ => rng.next() as u16,
                    }
                };
                x.bytes
                    .extend_from_slice(&mask.to_le_bytes()[..usize::from(bits / 8)]);
                x.auxiliary = matches!(group, 5 | 7);
                compare(&x);
            }
        }
    }
}

/// The two legacy three-byte maps use the same vector operand fields.
/// Extract and insert can also address a general register. Include
/// implicit XMM0 aliases, ties and PTEST inputs with only one bit set.
fn sse4(rng: &mut Random) {
    for (map, ops) in [
        (
            0x38,
            &[
                0x10, 0x14, 0x15, 0x17, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x28, 0x29, 0x2a, 0x2b,
                0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e,
                0x3f, 0x40, 0x41,
            ][..],
        ),
        (
            0x3a,
            &[
                0x0c, 0x0d, 0x0e, 0x14, 0x15, 0x16, 0x17, 0x20, 0x21, 0x22, 0x42,
            ][..],
        ),
    ] {
        for &op in ops {
            for i in 0..48 {
                let mut c = sample(Arch::X86, rng);
                let general = map == 0x3a && matches!(op, 0x14..=0x17 | 0x20 | 0x22);
                let d = if i % 7 == 0 { 0 } else { rng.next() as u8 & 7 };
                let r = if general {
                    rng.next() as u8 & 3
                } else if i % 4 == 0 {
                    d
                } else {
                    rng.next() as u8 & 7
                };
                c.bytes.push(0x66);
                if map == 0x3a && matches!(op, 0x16 | 0x22) && i & 1 != 0 {
                    c.bytes.push(0x48);
                }
                c.bytes.extend([0x0f, map, op]);
                if i % 3 == 1 || op == 0x2a {
                    let offset = rng.next() as u8 & 48;
                    if i & 1 == 0 {
                        c.bytes.extend([0x44 | d << 3, 0x26, offset]);
                    } else {
                        c.bytes.extend([0x46 | d << 3, offset]);
                    }
                } else {
                    c.bytes.push(0xc0 | d << 3 | r);
                }
                if map == 0x3a {
                    c.bytes.push(if i < 8 { i } else { rng.next() as u8 });
                } else if op == 0x17 && i % 2 == 0 {
                    c.before.v[r as usize] = [1 << (rng.next() % 64), 0];
                } else if op == 0x41 && i % 2 == 0 {
                    c.before.v[r as usize] = [0x0001_0000_0001_0001; 2];
                }
                compare(&c);
            }
        }
    }
}
