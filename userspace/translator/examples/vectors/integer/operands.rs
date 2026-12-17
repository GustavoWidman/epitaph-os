use super::{compare, sample, Arch, Random, HOST};

/// The native wrapper normally uses RDI for State. Save it and use
/// RDX and RBX to return the final destination and source indices.
pub(super) fn strings(rng: &mut Random) {
    let mut extra = Random(0x514ca82);
    // Compare complete groups, tails, aliases and overlapping copies
    // with one-element-at-a-time execution in both directions.
    for size in [1usize, 2, 4, 8] {
        for (source, dest) in [
            (0, 16),
            (16, 0),
            (0, 0),
            (1, 16),
            (0, 1),
            (1, 17),
            (0, 23),
            (19, 2),
            (5, 20),
        ] {
            for backwards in [false, true] {
                for bytes in [16 - size, 16, 16 + size, 32, 32 + size] {
                    let mut c = sample(Arch::X86, &mut extra);
                    c.before.r[1] = (bytes / size) as u64;
                    let initial = if backwards { bytes - size } else { 0 };
                    c.before.r[6] = (crate::DATA + source + initial) as u64;
                    c.before.r[7] = (crate::DATA + dest + initial) as u64;
                    c.before.flags[6] = u64::from(backwards);
                    c.bytes.push(0xf3);
                    match size {
                        2 => c.bytes.push(0x66),
                        8 => c.bytes.push(0x48),
                        _ => {}
                    }
                    c.bytes.push(0xa4 | u8::from(size != 1));
                    let (state, data) = c.linked();
                    let mut expected = c.memory.map(u64::to_le_bytes).concat();
                    for n in (0..bytes).step_by(size) {
                        let k = if backwards { initial - n } else { n };
                        expected.copy_within(source + k..source + k + size, dest + k);
                    }
                    assert_eq!(data.map(u64::to_le_bytes).concat(), expected);
                    assert_eq!(state.r[1], 0);
                    for reg in [6, 7] {
                        let step = if backwards {
                            -(bytes as i64)
                        } else {
                            bytes as i64
                        };
                        assert_eq!(state.r[reg], c.before.r[reg].wrapping_add_signed(step));
                    }
                    assert_eq!(state.flags, c.before.flags);
                }
            }
        }
    }
    native_strings(rng);
}

fn native_strings(rng: &mut Random) {
    for size in [1, 2, 4, 8] {
        for copy in [false, true] {
            for backwards in [false, true] {
                for count in [0, 1, 3] {
                    let mut c = sample(Arch::X86, rng);
                    let start = if backwards { 24 } else { 0 };
                    let base = crate::DATA as u64 + start;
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
                            memory[((expected.r[6] - crate::DATA as u64) / 8) as usize]
                        } else {
                            expected.r[0]
                        };
                        let dst = expected.r[7] - crate::DATA as u64;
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
pub(super) fn memory_flags(rng: &mut Random) {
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
pub(super) fn register_shifts(rng: &mut Random) {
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
                    x.verify_flags(&x.execute(false), if masked > 1 { &[3] } else { &[] });
                }
            }
        }
    }
}

pub(super) fn vector_transfers(rng: &mut Random) {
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
pub(super) fn shifted_operands(rng: &mut Random) {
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

pub(super) fn partial_registers(rng: &mut Random) {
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

pub(super) fn counts_and_checksums(rng: &mut Random) {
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
            if HOST == Arch::Arm && crate::host::features().crc32 {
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
                x.verify(&expected);
            }
        }
    }
}

/// Compare both exclusive widths, with and without acquire and release.
/// X6 points to aligned data. The direct sequence may lose its monitor
/// on an interrupt, so retry it from the original input on that path.
pub(super) fn exclusive_pairs(rng: &mut Random) {
    // A constrained STXR overlap used by compiled compare-and-set.
    // Verify both emitted paths against the chosen read-then-write
    // behavior without depending on a CPU's choice for this encoding.
    let mut inputs = Random(0xc808_7d0b);
    for clear in [false, true] {
        let mut c = sample(Arch::Arm, &mut inputs);
        c.before.r[8] = c.before.r[6];
        c.before.r[11] = 0x1234_5678_9abc_def0;
        c.bytes.extend(0xc85f7d0au32.to_le_bytes());
        if clear {
            c.bytes.extend(0xd5033f5fu32.to_le_bytes());
        }
        c.bytes.extend(0xc8087d0bu32.to_le_bytes());
        let (s, data) = c.execute(false);
        assert_eq!(s.r[8], u64::from(clear));
        assert_eq!(s.r[10], c.memory[0]);
        assert_eq!(data[0], if clear { c.memory[0] } else { c.before.r[11] });
        assert_eq!(data[1..], c.memory[1..]);
    }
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
pub(super) fn narrow_immediates(rng: &mut Random) {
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
pub(super) fn sse4(rng: &mut Random) {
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

// MOVZX and MOV with base RSI, random destination (possibly the index)
// and every SIB scale. The following branch tests incoming flags.
pub(super) fn indexed(rng: &mut Random) {
    for prefix in [&[0x0f, 0xb6][..], &[0x0f, 0xb7], &[0x8b], &[0x48, 0x8b]] {
        for scale in 0..4 {
            for index in 0..3 {
                for dst in 0..3 {
                    let mut c = sample(Arch::X86, rng);
                    c.before.r[index] = rng.next() % 8;
                    c.bytes.extend(prefix);
                    c.bytes
                        .extend([4 | dst << 3, 6 | (index as u8) << 3 | scale << 6]);
                    compare(&c);
                    c.bytes
                        .extend([0x70 | (rng.next() as u8 & 15), 2, 0x89, 0xd0]);
                    let result = c.linked();
                    c.verify(&result);
                }
            }
        }
    }
}
