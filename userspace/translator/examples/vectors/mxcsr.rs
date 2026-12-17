//! Check observable rounding and sticky status on both hosts. Read back
//! after overwriting the arithmetic result to exercise dead writes.
use super::{integer::sample, Arch, Random, HOST, SEED};

pub(super) fn check() {
    let mut rng = Random(SEED ^ 0x1f80);
    arithmetic_runs(&mut rng);
    arithmetic_branches();
    nan_order(&mut rng);
    for (op, x, y, flags) in [
        (0x58, 1f32.to_bits(), 0x3380_0000, 0x20), // halfway
        (0x5e, 1f32.to_bits(), 0, 4),
        (0x5e, 0, 0, 1),
        (0x59, f32::MAX.to_bits(), 2f32.to_bits(), 0x28),
        (0x59, f32::MIN_POSITIVE.to_bits(), 0.5f32.to_bits(), 0),
        (0x58, 1, 0, 2),
    ] {
        for mode in 0..4 {
            for flush in [0, 0x40, 0x8000, 0x8040] {
                let mut c = sample(Arch::X86, &mut rng);
                let initial = 0x1f80 | mode << 13 | flush | rng.next() & 0x3f;
                c.memory[0] = initial;
                c.before.v[0][0] = u64::from(x);
                c.before.v[1][0] = u64::from(y);
                c.bytes.extend([
                    0x0f, 0xae, 0x16, // LDMXCSR [RSI]
                    0xf3, 0x0f, op, 0xc1, 0x0f, 0xae, 0x5e, 8, // STMXCSR [RSI+8]
                ]);
                let actual = c.execute(false);
                let raised = if flags == 2 && flush & 0x40 != 0 {
                    0
                } else if (flags == 0 || flags == 2) && flush & 0x8000 != 0 {
                    flags | 0x30
                } else {
                    flags
                };
                assert_eq!(
                    actual.0.mxcsr.0,
                    initial | raised,
                    "{op:x}, {x:x}, {initial:x}"
                );
                assert_eq!(actual.1[1] as u32, (initial | raised) as u32);
                if x == 1f32.to_bits() && op == 0x58 {
                    assert_eq!(actual.0.v[0][0], u64::from(x) + u64::from(mode == 2));
                }
                if HOST == Arch::X86 {
                    assert_eq!(actual, c.execute(true));
                }
            }
        }
    }
    let mut c = sample(Arch::X86, &mut rng);
    c.before.v[0] = [0; 2];
    c.bytes
        .extend([0x0f, 0x5e, 0xc0, 0x0f, 0x57, 0xc0, 0x0f, 0xae, 0x1e]);
    let (state, memory) = c.execute(false);
    assert_eq!(state.v[0], [0; 2]);
    assert_eq!(memory[0] as u32, 0x1f81);
    conversions(&mut rng);
    round_and_dot(&mut rng);
    estimates(&mut rng);
}

fn conversions(rng: &mut Random) {
    for (prefix, op) in [
        (0, 0x5a),
        (0x66, 0x5a),
        (0xf2, 0x5a),
        (0xf3, 0x5a),
        (0, 0x5b),
        (0x66, 0x5b),
        (0xf3, 0x5b),
        (0x66, 0xe6),
        (0xf2, 0xe6),
        (0xf3, 0xe6),
        (0xf2, 0x2c),
        (0xf3, 0x2c),
        (0xf2, 0x2d),
        (0xf3, 0x2d),
    ] {
        for n in 0..64 {
            let mut c = sample(Arch::X86, rng);
            c.before.mxcsr.0 |= (n & 3) << 13;
            if prefix != 0 {
                c.bytes.push(prefix);
            }
            if op < 0x50 && n & 4 != 0 {
                c.bytes.push(0x48);
            }
            let reg = rng.next() as u8 & 3;
            let source = match n % 3 {
                0 => 6,
                1 => 0xc0 | reg,
                _ => 0xc0 | rng.next() as u8 & 7,
            };
            c.bytes.extend([0x0f, op, source | (reg << 3)]);
            let actual = c.execute(false);
            if HOST == Arch::X86 {
                assert_eq!(actual, c.execute(true), "{:02x?}", c.bytes);
            }
        }
    }
}

fn round_and_dot(rng: &mut Random) {
    for op in [8, 9, 10, 11, 0x40, 0x41] {
        for n in 0..128 {
            let mut c = sample(Arch::X86, rng);
            let control = rng.next() as u8;
            let source = [0xc0, 0xc1, 6][n % 3];
            c.bytes.extend([0x66, 0x0f, 0x3a, op, source, control]);
            c.before.mxcsr.0 |= (n as u64 & 3) << 13;
            // Exact halves, signed zeros and large odd integers exercise
            // the rounding boundary without depending on the test CPU's
            // choice of a NaN in a horizontal reduction.
            for word in c.before.v[..2].iter_mut().flatten().chain(&mut c.memory) {
                let number = |x: u64| ((x & 0xffff) as i16 as f64) * 0.5;
                *word = if op & 1 == 0 {
                    let a = (number(rng.next()) as f32).to_bits();
                    let b = (number(rng.next()) as f32).to_bits();
                    u64::from(a) | (u64::from(b) << 32)
                } else {
                    number(rng.next()).to_bits()
                };
            }
            let actual = c.execute(false);
            if HOST == Arch::X86 {
                assert_eq!(actual, c.execute(true), "{:02x?}", c.bytes);
            }
        }
    }
}

fn estimates(rng: &mut Random) {
    for op in [0x52, 0x53] {
        for n in 0..192 {
            let mut c = sample(Arch::X86, rng);
            let scalar = n & 1 != 0;
            if scalar {
                c.bytes.push(0xf3);
            }
            let src = [6, 0xc1, 0xc0][n % 3];
            c.bytes.extend([0x0f, op, src]);
            let input = if src == 6 {
                [c.memory[0], c.memory[1]]
            } else {
                c.before.v[usize::from(src & 1)]
            };
            let actual = c.execute(false);
            assert_eq!(actual.0.mxcsr, c.before.mxcsr);
            if HOST == Arch::X86 {
                // TCG applies DAZ to RSQRT only when the bit is set.
                // Hardware estimates always flush, even in gradual mode.
                let saved = c.before.mxcsr;
                c.before.mxcsr.0 |= 0x8040;
                let mut direct = c.execute(true);
                assert_eq!(direct.0.mxcsr, c.before.mxcsr);
                direct.0.mxcsr = saved;
                assert_eq!(actual, direct);
            }
            let lane =
                |pair: [u64; 2], i: usize| f32::from_bits((pair[i / 2] >> (32 * (i % 2))) as u32);
            for i in 0..if scalar { 1 } else { 4 } {
                let x = lane(input, i);
                let value = lane(actual.0.v[0], i);
                let flush = |v: f32| {
                    if v.is_subnormal() {
                        0f32.copysign(v)
                    } else {
                        v
                    }
                };
                let x = flush(x);
                let expected = flush(if op == 0x52 {
                    x.sqrt().recip()
                } else {
                    x.recip()
                });
                if expected.is_nan() {
                    assert!(value.is_nan());
                } else if expected.is_normal() {
                    assert!((value / expected - 1.).abs() <= 1.5 / 4096.);
                } else {
                    assert_eq!(value.to_bits(), expected.to_bits());
                }
            }
        }
    }
}

fn arithmetic_runs(rng: &mut Random) {
    // More live results than scratch registers, with copies before
    // and after arithmetic. The comparison can read a pending result.
    for n in 0..64 {
        let mut c = sample(Arch::X86, rng);
        for pair in &mut c.before.v[..8] {
            pair[0] = (pair[0] & !(2047 << 52)) | ((896 + (rng.next() & 255)) << 52);
        }
        for i in 0..16 {
            let reg = if i < 8 { i } else { rng.next() as u8 & 7 };
            let rm = 0xc0 | reg << 3 | (rng.next() as u8 & 7);
            if i >= 8 && i % 3 == 0 {
                c.bytes.extend([0x66, 0x0f, 0x28, rm]);
            } else {
                c.bytes
                    .extend([0xf2, 0x0f, if i % 2 == 0 { 0x58 } else { 0x5c }, rm]);
            }
        }
        let (reference, output) = c.execute(false);
        let (x, y) = (
            f64::from_bits(reference.v[0][0]),
            f64::from_bits(reference.v[1][0]),
        );
        let mut expected = reference;
        // Terminate both paths with CMP ECX,ECX to kill the flags.
        c.bytes.extend([
            0x66, 0x0f, 0x2e, 0xc1, 0x77, 5, 0xb8, 1, 0, 0, 0, 0x39, 0xc9,
        ]);
        let actual = c.linked();
        if HOST == Arch::X86 {
            assert_eq!(actual, c.execute(true));
        }
        if x <= y {
            expected.r[0] = 1;
        }
        expected.flags[..6].copy_from_slice(&[0, 1, 0, 0, 1, 0]);
        expected.pc = c.bytes.len() as u64;
        assert_eq!(actual, (expected, output), "{n}");
    }
    for n in 0..256 {
        let mut c = sample(Arch::X86, rng);
        c.before.mxcsr.0 |= (rng.next() & 0xe040) | (rng.next() & 63);
        for (lane, pair) in c.before.v[..4].iter_mut().enumerate() {
            let exp = match n % 8 {
                0 => 895,
                1 => 896,
                2 => 1151,
                3 => 1152,
                4 => 0,
                5 => {
                    if lane == 0 {
                        2047
                    } else {
                        1023
                    }
                }
                _ => 896 + (rng.next() & 255),
            };
            pair[0] = (pair[0] & !(2047 << 52)) | exp << 52;
        }
        // The second subtract can cancel exactly, independently of
        // rounding. Exercise copies, aliases and the upper halves.
        c.bytes.extend([0x66, 0x0f, 0x28, 0xd0]);
        for (op, rm) in [
            (0x59, 0xc1),
            (0x5c, 0xd3),
            (0x5c, 0xc9),
            (0x58, 0xc2),
            (0x59, 0xc0),
        ] {
            c.bytes.extend([0xf2, 0x0f, op, rm]);
        }
        let actual = c.execute(false);
        if HOST == Arch::X86 {
            assert_eq!(actual, c.execute(true));
        }
    }
}

// TCG can apply the x87 larger-significand rule even to SSE. Check
// the documented SSE payload independently of the host's selection.
fn nan_order(rng: &mut Random) {
    for wide in [false, true] {
        let quiet = if wide { 1 << 51 } else { 1 << 22 };
        let inf = if wide {
            f64::INFINITY.to_bits()
        } else {
            u64::from(f32::INFINITY.to_bits())
        };
        let sign = if wide { 1 << 63 } else { 1 << 31 };
        for op in [0x58, 0x59, 0x5c, 0x5e] {
            for mode in 0..16 {
                let mut c = sample(Arch::X86, rng);
                let mut payload = |i| {
                    inf | (rng.next() & (quiet - 1))
                        | 1
                        | if mode & (1 << i) != 0 { quiet } else { 0 }
                        | if mode & (4 << i) != 0 { sign } else { 0 }
                };
                let (a, b) = (payload(0), payload(1));
                c.before.v[0][0] = a;
                c.before.v[1][0] = b;
                c.bytes
                    .extend([if wide { 0xf2 } else { 0xf3 }, 0x0f, op, 0xc1]);
                let mut expected = c.before.clone();
                expected.pc = 4;
                expected.v[0][0] |= quiet;
                expected.mxcsr.0 |= u64::from(mode & 3 != 3);
                let actual = c.execute(false);
                if HOST == Arch::X86 {
                    let (native, data) = c.execute(true);
                    assert_eq!(actual, (native.clone(), data));
                    assert_eq!(native.mxcsr, actual.0.mxcsr);
                    assert_eq!(data, actual.1);
                    let tcg = if a & !sign >= b & !sign { a } else { b } | quiet;
                    assert!([a | quiet, tcg].contains(&native.v[0][0]));
                    expected.v[0][0] = native.v[0][0];
                }
                assert_eq!(actual, (expected, c.memory));
            }
        }
    }
}

/// Three straight-line reference fragments share registers. Compare
/// the linked path with executing only the fragments before the exit.
fn arithmetic_branches() {
    let mut rng = Random(SEED ^ 0x3428);
    for n in 0..256 {
        let mut c = sample(Arch::X86, &mut rng);
        for pair in &mut c.before.v[..6] {
            let value = (rng.next() % 63 + 1) as f64;
            pair[0] = value.to_bits();
        }
        if n % 2 == 1 {
            for v in &mut c.before.v[..6] {
                v[1] = 0;
            }
        }
        if n % 8 == 1 {
            c.before.v[0][0] = 0;
            c.before.v[1][0] = 0;
        }
        if matches!(n % 8, 0 | 3 | 4) {
            // A later live-in outside the checked range forces a
            // fallback even when the first fragment qualifies.
            c.before.v[4][0] = 1;
        }
        let mut reference = sample(Arch::X86, &mut rng);
        reference.before = c.before.clone();
        reference.memory = c.memory;
        let copies = n >= 128;
        let length = if copies { 22 } else { 18 };
        for i in 0..3 {
            if copies {
                // The source upper lane survives the following scalar
                // operation. Both operands can read the copied value.
                c.bytes.extend([0x66, 0x0f, 0x28, 0xc1 + i]);
            }
            // ADDSD, SUBSD, MULSD and UCOMISD, then JA to the join.
            c.bytes.extend([
                0xf2,
                0x0f,
                0x58,
                if n >= 192 { 0xc0 } else { 0xc2 + i },
                0xf2,
                0x0f,
                0x5c,
                0xc1,
                0xf2,
                0x0f,
                0x59,
                0xc2,
                0x66,
                0x0f,
                0x2e,
                0xc5,
                0x77,
                (2 - i) * length,
            ]);
        }
        c.bytes.extend([0x39, 0xc9]);
        let len = usize::from(length);
        for block in c.bytes[..3 * len].chunks_exact(len) {
            reference.bytes = block[..len - 2].to_vec();
            reference.before.pc = 0;
            reference.before = reference.execute(false).0;
            if reference.before.flags[..2] == [0, 0] {
                break;
            }
        }
        let mut expected = reference.before;
        expected.flags[..6].copy_from_slice(&[0, 1, 0, 0, 1, 0]);
        expected.pc = c.bytes.len() as u64;
        let actual = c.linked();
        assert_eq!(actual, (expected, c.memory), "{n}");
        if HOST == Arch::X86 {
            assert_eq!(actual, c.execute(true));
        }
    }
}

pub(super) fn half_precision() {
    let mut rng = Random(SEED ^ 0xf16c);
    for daz in [false, true] {
        for (half, single, status) in [
            (0, 0, 0),
            (0x8000, 0x80000000, 0),
            (1, 0x33800000, 0),
            (0x83ff, 0xb87fc000, 0),
            (0x400, 0x38800000, 0),
            (0x3c00, 0x3f800000, 0),
            (0x7bff, 0x477fe000, 0),
            (0x7c00, 0x7f800000, 0),
            (0x7e21, 0x7fc42000, 0),
            (0x7c01, 0x7fc02000, 1),
        ] {
            let mut c = sample(Arch::X86, &mut rng);
            c.before.mxcsr.0 |= u64::from(daz) << 6;
            c.before.v[1] = [half, 0];
            c.bytes.extend([0xc4, 0xe2, 0x79, 0x13, 0xc1]);
            let (after, _) = c.execute(false);
            assert_eq!(after.v[0], [single, 0]);
            assert_eq!(after.v[16], [0, 0]);
            assert_eq!(after.mxcsr.0, c.before.mxcsr.0 | status);
        }
    }

    for mode in 0..4 {
        for control in [mode, 4] {
            for (value, nearest, up, status) in [
                (0x3f801000, 0x3c00, 0x3c01, 32),
                (0x3f803000, 0x3c02, 0x3c02, 32),
                (0x33000000, 0, 1, 48),
                (0x33800000, 1, 1, 0),
                (0x47800000, 0x7c00, 0x7c00, 40),
            ] {
                let mut c = sample(Arch::X86, &mut rng);
                c.before.mxcsr.0 |= (u64::from(mode) << 13) | 0x8000;
                c.before.v[0] = [value, 0];
                c.bytes.extend([0xc4, 0xe3, 0x79, 0x1d, 0xc1, control]);
                let (after, _) = c.execute(false);
                let trunc = if value == 0x47800000 {
                    0x7bff
                } else if value == 0x3f803000 {
                    0x3c01
                } else {
                    nearest
                };
                let result = match mode {
                    0 => nearest,
                    2 => up,
                    _ => trunc,
                };
                assert_eq!(after.v[1], [result, 0], "{value:x} {mode}");
                assert_eq!(after.mxcsr.0, c.before.mxcsr.0 | status);
            }
        }
    }
}
