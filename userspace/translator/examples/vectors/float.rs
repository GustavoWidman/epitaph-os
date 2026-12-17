//! Floating-point predicates and selection operations. The source may
//! alias the destination. Pack single-precision lanes independently.
use super::{float, Arch, Case, Random, HOST, SEED};

pub(super) fn selection() {
    scalar_flags();
    let mut rng = Random(SEED ^ 0x5d5f);
    for (prefix, op) in [
        (0xf2, 0x70),
        (0xf3, 0x70),
        (0, 0x14),
        (0, 0x15),
        (0x66, 0x14),
        (0x66, 0x15),
        (0x66, 0xd1),
        (0x66, 0xd2),
        (0x66, 0xd3),
        (0x66, 0xe1),
        (0x66, 0xe2),
        (0x66, 0xf1),
        (0x66, 0xf2),
        (0x66, 0xf3),
    ] {
        for n in 0..96u64 {
            let mut case = Case::generate(Arch::X86, &mut rng, 0);
            let dst = (rng.next() as u8 & 7) << 3;
            case.bytes.clear();
            if prefix != 0 {
                case.bytes.push(prefix);
            }
            case.bytes.extend([0x0f, op]);
            let source = if n % 3 == 0 {
                let offset = rng.next() as u8 & 48;
                case.bytes.extend([0x46 | dst, offset]);
                &mut case.memory[usize::from(offset / 8)]
            } else {
                let reg = rng.next() as u8 & 7;
                case.bytes.push(0xc0 | dst | reg);
                &mut case.before.v[reg as usize][0]
            };
            if op == 0x70 {
                case.bytes.push(rng.next() as u8);
            } else if op >= 0xd1 && n < 72 {
                *source = n;
            }
            let actual = case.execute(false);
            if HOST == Arch::X86 {
                assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes);
            }
        }
    }
    for form in [0x5e21d800u32, 0x0e21d800, 0x4e21d800] {
        for unsigned in [false, true] {
            for wide in [false, true] {
                if wide && form == 0x0e21d800 {
                    continue;
                }
                for _ in 0..64 {
                    let mut case = Case::generate(Arch::Arm, &mut rng, 0);
                    let src = rng.next() as u32 & 7;
                    let dst = rng.next() as u32 & 7;
                    let word =
                        form | u32::from(unsigned) << 29 | u32::from(wide) << 22 | src << 5 | dst;
                    case.bytes = word.to_le_bytes().to_vec();
                    let actual = case.execute(false);
                    if HOST == Arch::Arm {
                        assert_eq!(actual, case.execute(true), "{word:08x}");
                    }
                }
            }
        }
    }
    for mode in 0..4u32 {
        for wide in [false, true] {
            for n in 0..96 {
                let mut case = Case::generate(Arch::Arm, &mut rng, 0);
                let src = rng.next() as u32 & 7;
                let dst = rng.next() as u32 & 7;
                let word = 0x1e244000 | u32::from(wide) << 22 | mode << 15 | src << 5 | dst;
                let half = (n - 8) as f64 + 0.5;
                case.before.v[src as usize][0] = if n >= 16 {
                    float(&mut rng, wide)
                } else if wide {
                    half.to_bits()
                } else {
                    u64::from((half as f32).to_bits())
                };
                case.bytes = word.to_le_bytes().to_vec();
                let actual = case.execute(false);
                if HOST == Arch::Arm {
                    assert_eq!(actual, case.execute(true), "{word:08x}");
                }
            }
        }
    }
    for (reg, mask) in [(0xd51b4400u32, 0x07c0_0000), (0xd51b4420, 0xf800_009f)] {
        for _ in 0..64 {
            let mut case = Case::generate(Arch::Arm, &mut rng, 0);
            case.before.r[1] &= mask;
            // Write a random control or status word, read it back, and
            // restore the default before the test function returns.
            case.bytes = [reg | 1, reg | (1 << 21) | 2, reg | 31]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect();
            let actual = case.execute(false);
            assert_eq!(actual.0.r[2], case.before.r[1] & 0x0fff_ffff);
            if HOST == Arch::Arm {
                assert_eq!(actual, case.execute(true), "{reg:08x}");
            }
        }
    }
    for n in 0..128u32 {
        let mut case = Case::generate(Arch::Arm, &mut rng, 0);
        let r = 1 + rng.next() as u32 % 4;
        let v = rng.next() as u32 & 7;
        let op = if n & 1 == 0 {
            0x9eae0000 | v << 5 | r
        } else {
            0x9eaf0000 | r << 5 | v
        };
        case.bytes = op.to_le_bytes().to_vec();
        let actual = case.execute(false);
        if HOST == Arch::Arm {
            assert_eq!(actual, case.execute(true), "{op:08x}");
        }
    }
    for opcode in [
        0x1e20c000u32,
        0x1e214000,
        0x1e21c000,
        0x2ea1f800,
        0x6ea1f800,
    ] {
        for wide in [false, true] {
            if wide && opcode == 0x2ea1f800 {
                continue;
            }
            for _ in 0..96 {
                let mut case = Case::generate(Arch::Arm, &mut rng, 0);
                let src = rng.next() as u32 & 7;
                let dst = rng.next() as u32 & 7;
                let word = opcode | u32::from(wide) << 22 | src << 5 | dst;
                for half in &mut case.before.v[src as usize] {
                    *half = float(&mut rng, wide);
                    if !wide {
                        *half = (*half & 0xffff_ffff) | (float(&mut rng, false) << 32);
                    }
                }
                case.bytes = word.to_le_bytes().to_vec();
                let actual = case.execute(false);
                if HOST == Arch::Arm {
                    let expected = case.execute(true);
                    assert_eq!(actual, expected, "{word:08x}");
                }
            }
        }
    }
    for (prefix, op) in [
        (0xf2, 0x12),
        (0xf3, 0x12),
        (0xf3, 0x16),
        (0xf2, 0xf0),
        (0xf2, 0x7c),
        (0x66, 0x7c),
        (0xf2, 0x7d),
        (0x66, 0x7d),
        (0xf2, 0xd0),
        (0x66, 0xd0),
    ] {
        let wide = prefix == 0x66 || op == 0x12 && prefix == 0xf2;
        for n in 0..96 {
            let mut case = Case::generate(Arch::X86, &mut rng, 0);
            let dst = (rng.next() as u8 & 7) << 3;
            case.bytes = vec![prefix, 0x0f, op];
            if n & 1 != 0 && op != 0xf0 {
                case.bytes.push(0xc0 | dst | rng.next() as u8 & 7);
            } else {
                let offset = match op {
                    0xf0 => rng.next() as u8 % 49,
                    0x12 if wide => rng.next() as u8 % 57,
                    _ => rng.next() as u8 & 48,
                };
                case.bytes.extend([0x46 | dst, offset]);
            }
            for word in case.before.v[..8]
                .iter_mut()
                .flatten()
                .chain(&mut case.memory)
            {
                *word = float(&mut rng, wide);
                if !wide {
                    *word = (*word & 0xffff_ffff) | (float(&mut rng, false) << 32);
                }
            }
            let actual = case.execute(false);
            if HOST == Arch::X86 {
                assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes);
            }
        }
    }
    for prefix in [0, 0x66, 0xf2, 0xf3] {
        let wide = matches!(prefix, 0x66 | 0xf2);
        for op in [0x5d, 0x5f, 0xc2, 0x51] {
            for n in 0..96 {
                let mut case = Case::generate(Arch::X86, &mut rng, 0);
                case.auxiliary = true;
                case.bytes.clear();
                if prefix != 0 {
                    case.bytes.push(prefix);
                }
                let d = (rng.next() as u8 & 7) << 3;
                case.bytes.extend([0x0f, op]);
                if n & 8 == 0 {
                    case.bytes.push(0xc0 | d | rng.next() as u8 & 7);
                } else {
                    let offset = if prefix == 0xf2 || prefix == 0xf3 {
                        rng.next() as u8 % 56
                    } else {
                        rng.next() as u8 & 48
                    };
                    case.bytes.extend([0x46 | d, offset]);
                }
                if op == 0xc2 {
                    case.bytes.push((rng.next() as u8 & !7) | (n & 7));
                }
                for word in case.before.v[..8]
                    .iter_mut()
                    .flatten()
                    .chain(&mut case.memory)
                {
                    *word = float(&mut rng, wide);
                    if !wide {
                        *word = (*word & 0xffff_ffff) | (float(&mut rng, false) << 32);
                    }
                }
                let actual = case.execute(false);
                if HOST == Arch::X86 {
                    assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes);
                }
            }
        }
    }
}

/// A pair of arithmetic instructions may take either NaN branch. ADC
/// consumes the incoming carry while ADD overwrites every status flag.
fn scalar_flags() {
    let mut rng = Random(SEED ^ 0xfc09);
    for wide in [false, true] {
        for n in 0..256 {
            let mut case = Case::generate(Arch::X86, &mut rng, 0);
            case.auxiliary = true;
            let prefix = if wide { 0xf2 } else { 0xf3 };
            case.bytes.clear();
            for lane in &mut case.before.v[..3] {
                lane[0] = float(&mut rng, wide);
            }
            for dst in 0..2 {
                let op = [0x51, 0x58, 0x59, 0x5c, 0x5e][rng.next() as usize % 5];
                let src = rng.next() as u8 % 3;
                case.bytes.extend([prefix, 0x0f, op, 0xc0 | dst << 3 | src]);
            }
            case.bytes
                .extend([0x48, if n & 1 == 0 { 0x11 } else { 0x01 }, 0xc8]);
            let actual = case.execute(false);
            if HOST == Arch::X86 {
                assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes);
            }
        }
    }
}

#[cfg(all(test, target_arch = "aarch64"))]
#[test]
fn arm_environment() {
    use crate::{Code, State};
    let mut rng = Random(SEED);
    for word in [
        0x1e622820u32,
        0x1e621820,
        0x1e620820,
        0x1e61c020,
        0x9e620021,
        0x1e624020,
        0x1e22c020,
        0x1e625820,
        0x1e67c020,
        0x1e622030,
        0x1e622020,
        0x9e780021,
        0x4e22d420,
        0x6e62dc20,
        0x6ea2e420,
    ] {
        let mut case = Case::generate(Arch::Arm, &mut rng, 0);
        case.bytes = word.to_le_bytes().to_vec();
        let native = Code::new(&case.original());
        let translated = Code::new(
            &translate::translate(Arch::Arm, HOST, Default::default(), 0, &case.bytes)
                .unwrap()
                .code,
        );
        for mode in 0..16 {
            for [a, b] in [
                [1.0f64.to_bits(), (2f64).powi(-60).to_bits()],
                [1.0f64.to_bits(), 0],
                [1, 0x8000_0000_0000_0000],
                [0xfff0_0000_0000_0001, 0x7ff8_0000_0000_0002],
                [1 << 52, 0.25f64.to_bits()],
                [f64::MAX.to_bits(), 2f64.to_bits()],
                [rng.next(), rng.next()],
            ] {
                let mut input = State {
                    fpcr: mode << 22,
                    fpsr: 1 << 27,
                    ..Default::default()
                };
                input.r[1] = rng.next();
                input.v[1] = [a, b];
                input.v[2] = [b, a];
                let mut expected = input.clone();
                // SAFETY: These are register-only instructions. Both
                // wrappers preserve the host ABI and floating environment.
                unsafe {
                    native.run(&mut expected);
                    translated.run(&mut input);
                }
                expected.pc = 4;
                for (n, bit) in crate::NZCV.iter().enumerate() {
                    expected.flags[n] = (expected.r[5] >> bit) & 1;
                }
                expected.r[5] = 0;
                assert_eq!(input, expected, "{word:08x} {mode:x} {a:x} {b:x}");
            }
        }
    }
}
