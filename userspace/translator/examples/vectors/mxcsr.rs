//! Check observable rounding and sticky status on both hosts. Read back
//! after overwriting the arithmetic result to exercise dead writes.
use super::{integer::sample, Arch, Random, HOST, SEED};

pub(super) fn check() {
    let mut rng = Random(SEED ^ 0x1f80);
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
