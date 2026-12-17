//! Lane conversions, selection and rearrangement checks.

use super::*;

pub(super) fn check() {
    truncate();
    shift_and_duplicate();
    shuffle_narrow();
    permute();
    table_lookup();
    lane_widths();
    rotates();
    reductions();
    compare_zero();
    int_float();
    fixed_float();
    compare_float();
    floating::selection();
}

fn int_float() {
    let mut rng = Random(SEED ^ 0x2a);
    for arch in [Arch::Arm, Arch::X86] {
        for i in 0..160u32 {
            let mut case = Case::generate(arch, &mut rng, 0);
            let double = i & 1;
            let long = (i >> 1) & 1;
            let unsigned = (i >> 2) & 1;
            let d = (rng.next() & 7) as u32;
            let n = i % 3 + 1;
            let x = match i / 8 {
                0 => 0,
                1 => u64::MAX,
                2 => 1 << 63,
                3 => 1 << 31,
                4..=8 => (1 << 63) + (1 << 10) + u64::from(i / 8) - 6,
                _ => rng.next(),
            };
            case.before.r[n as usize] = x;
            case.bytes.clear();
            match arch {
                Arch::X86 => {
                    case.bytes.push(if double == 1 { 0xf2 } else { 0xf3 });
                    if long == 1 {
                        case.bytes.push(0x48)
                    }
                    case.bytes
                        .extend([0x0f, 0x2a, 0xc0 | (d as u8) << 3 | n as u8]);
                }
                Arch::Arm => {
                    let word = 0x1e220000 | long << 31 | double << 22 | unsigned << 16 | n << 5 | d;
                    case.bytes.extend(word.to_le_bytes())
                }
            }
            let actual = case.execute(false);
            if HOST == arch {
                let mut expected = case.execute(true);
                // The IR does not expose the inexact exception.
                expected.0.fpsr &= 1 << 27;
                assert_eq!(actual, expected, "{:02x?}", case.bytes)
            }
        }
    }
}

fn truncate() {
    let mut rng = Random(SEED ^ 0x2c);
    for arch in [Arch::Arm, Arch::X86] {
        for i in 0..192u32 {
            let mut case = Case::generate(arch, &mut rng, 0);
            let double = i & 1;
            let long = (i >> 1) & 1;
            let unsigned = (i >> 2) & 1;
            let v = (rng.next() & 7) as u32;
            let r = i % 3 + 1;
            case.before.v[v as usize][0] = float(&mut rng, double != 0);
            case.bytes.clear();
            match arch {
                Arch::X86 => {
                    case.bytes.push(if double == 1 { 0xf2 } else { 0xf3 });
                    if long == 1 {
                        case.bytes.push(0x48)
                    }
                    case.bytes
                        .extend([0x0f, 0x2c, 0xc0 | (r as u8) << 3 | v as u8]);
                }
                Arch::Arm => {
                    let word = if i & 8 == 0 {
                        0x1e380000 | long << 31 | double << 22 | unsigned << 16 | v << 5 | r
                    } else {
                        0x1e202010 | double << 22 | r << 16 | v << 5
                    };
                    case.bytes.extend(word.to_le_bytes())
                }
            }
            let actual = case.execute(false);
            if HOST == arch {
                let mut expected = case.execute(true);
                // The floating-point status comparison only covers QC.
                expected.0.fpsr &= 1 << 27;
                assert_eq!(actual, expected, "{:02x?}", case.bytes)
            }
        }
    }
    for (op, groups) in [
        (0x71, &[2, 4, 6][..]),
        (0x72, &[2, 4, 6][..]),
        (0x73, &[2, 3, 6, 7][..]),
    ] {
        for group in groups {
            for imm in [0, 1, 7, 8, 9, 15, 16, 31, 32, 63, 64, 255] {
                let mut case = Case::generate(Arch::X86, &mut rng, 0);
                case.bytes = vec![
                    0x66,
                    0x0f,
                    op,
                    0xc0 | group << 3 | (rng.next() as u8 & 7),
                    imm,
                ];
                let actual = case.execute(false);
                if HOST == Arch::X86 {
                    assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes)
                }
            }
        }
    }
}

fn shift_and_duplicate() {
    let mut rng = Random(SEED ^ 0x18);
    for i in 0..144u32 {
        let mut case = Case::generate(Arch::Arm, &mut rng, 0);
        let size = i % 4;
        let width = 8 << size;
        let imm = width | (rng.next() as u32 & (width - 1));
        let q = u32::from(size == 3 || i & 4 != 0) << 30;
        let scalar = if size == 3 && i & 4 != 0 { 1 << 28 } else { 0 };
        let regs = rng.next() as u32 & 0xe7;
        let word = match (i / 8) % 4 {
            0 => 0x0f000400 | q | scalar | imm << 16,
            1 => 0x2f000400 | q | scalar | imm << 16,
            2 => 0x0f005400 | q | scalar | imm << 16,
            _ => {
                let index = (rng.next() as u32) % (16 >> size);
                0x0e000400 | q | ((2 * index + 1) << size) << 16
            }
        } | regs;
        case.bytes = word.to_le_bytes().to_vec();
        let actual = case.execute(false);
        if HOST == Arch::Arm {
            assert_eq!(actual, case.execute(true), "{word:08x}")
        }
    }
    for i in 0..4u8 {
        for arch in [Arch::Arm, Arch::X86] {
            let mut case = Case::generate(arch, &mut rng, 0);
            case.before.r[1] = 8;
            case.bytes = match arch {
                Arch::X86 => vec![0x0f, 0x18, 0x46 | i << 3, rng.next() as u8 & 63],
                Arch::Arm => [0xf98000c0u32, 0xf8a168c0, 0xf88000c0, 0xd8000000][i as usize]
                    .to_le_bytes()
                    .to_vec(),
            };
            let actual = case.execute(false);
            if HOST == arch {
                assert_eq!(actual, case.execute(true))
            }
        }
    }
}

fn shuffle_narrow() {
    let mut rng = Random(SEED ^ 0xc6);
    for i in 0..96u32 {
        for arch in [Arch::Arm, Arch::X86] {
            let mut case = Case::generate(arch, &mut rng, 0);
            let d = rng.next() as u32 & 7;
            let n = rng.next() as u32 & 7;
            case.bytes.clear();
            match arch {
                Arch::Arm => {
                    let word = 0x0e212800 | (i % 3) << 22 | (i & 1) << 30 | n << 5 | d;
                    case.bytes.extend(word.to_le_bytes())
                }
                Arch::X86 => {
                    if i & 1 != 0 {
                        case.bytes.push(0x66)
                    }
                    case.bytes.extend([
                        0x0f,
                        0xc6,
                        0xc0 | (d as u8) << 3 | n as u8,
                        rng.next() as u8,
                    ])
                }
            }
            let actual = case.execute(false);
            if arch == HOST {
                assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes)
            }
        }
    }
}

fn permute() {
    let mut rng = Random(SEED ^ 0x7e);
    for op in [0x0e001800, 0x0e005800, 0x0e002800, 0x0e006800, 0x5e000400] {
        for i in 0..32u32 {
            let mut case = Case::generate(Arch::Arm, &mut rng, 0);
            let size = i % 4;
            let regs = rng.next() as u32 & 0xe7;
            let word = if op == 0x5e000400 {
                let index = (rng.next() as u32) % (16 >> size);
                op | regs | ((index * 2 + 1) << size) << 16
            } else {
                let q = u32::from(size == 3 || i & 4 != 0);
                op | regs | size << 22 | q << 30 | (rng.next() as u32 & 7) << 16
            };
            case.bytes = word.to_le_bytes().to_vec();
            let actual = case.execute(false);
            if HOST == Arch::Arm {
                assert_eq!(actual, case.execute(true), "{word:08x}")
            }
        }
    }
}

fn table_lookup() {
    let mut rng = Random(SEED ^ 0x7f);
    for i in 0..64u32 {
        let mut case = Case::generate(Arch::Arm, &mut rng, 0);
        let n = (rng.next() as u32) % 5;
        let d = rng.next() as u32 & 7;
        let m = rng.next() as u32 & 7;
        if i & 16 == 0 {
            for word in &mut case.before.v[m as usize] {
                *word &= 0x3f3f3f3f3f3f3f3f;
            }
        }
        let word = 0x0e000000 | (i & 1) << 30 | (i & 14) << 11 | n << 5 | d | m << 16;
        case.bytes = word.to_le_bytes().to_vec();
        let actual = case.execute(false);
        if HOST == Arch::Arm {
            assert_eq!(actual, case.execute(true), "{word:08x}")
        }
    }
}

fn lane_widths() {
    let mut rng = Random(SEED ^ 0x55);
    for op in [
        0x2e205800, 0x0e204000, 0x0e206000, 0x2e204000, 0x2e206000, 0x0f008400, 0x0f008c00,
        0x2e213800, 0x0f00a400, 0x2f00a400, 0x0e201000, 0x2e201000, 0x0e203000, 0x2e203000,
        0x2f004400, 0x2f005400,
    ] {
        for i in 0..18u32 {
            let mut case = Case::generate(Arch::Arm, &mut rng, 0);
            let size = i % 3;
            let width = 8 << size;
            let mut word = op | (i & 1) << 30 | (rng.next() as u32 & 0xe7);
            if op & 0x01000000 != 0 {
                let count = if i < 6 { 0 } else { rng.next() as u32 % width };
                word |= (width + count) << 16;
            } else if op != 0x2e205800 {
                word |= size << 22;
                if op != 0x2e213800 {
                    word |= (rng.next() as u32 & 7) << 16
                }
            }
            case.bytes = word.to_le_bytes().to_vec();
            let actual = case.execute(false);
            if HOST == Arch::Arm {
                assert_eq!(actual, case.execute(true), "{word:08x}")
            }
        }
    }
}

fn reductions() {
    let mut rng = Random(SEED ^ 0x65);
    for op in [
        0x0e30a800, 0x0e31a800, 0x2e30a800, 0x2e31a800, 0x0e31b800, 0x2e204800, 0x2e601c00,
        0x2ea01c00, 0x2ee01c00, 0x0e203c00, 0x2e203c00, 0x0e204400, 0x2e204400, 0x0e208c00,
    ] {
        for i in 0..16u32 {
            let mut case = Case::generate(Arch::Arm, &mut rng, 0);
            let mut word = op | (rng.next() as u32 & 0xe7);
            if op & 0x100000 != 0 || op == 0x2e204800 {
                let size = i % 3;
                word |= size << 22 | u32::from(size == 2 || i & 4 != 0) << 30;
            } else {
                let size = if op & 0xfc00 == 0x1c00 { 0 } else { i % 4 };
                word |= size << 22
                    | u32::from(size == 3 || i & 4 != 0) << 30
                    | (rng.next() as u32 & 7) << 16;
            }
            case.bytes = word.to_le_bytes().to_vec();
            let actual = case.execute(false);
            if HOST == Arch::Arm {
                assert_eq!(actual, case.execute(true), "{word:08x}")
            }
        }
    }
}

fn rotates() {
    let mut rng = Random(SEED ^ 0x47);
    for i in 0..128u32 {
        let mut case = Case::generate(Arch::Arm, &mut rng, 0);
        let wide = i & 1;
        let count = (i / 2) & (31 | wide << 5);
        // EXTR W1,W2,W2,#n aliases an immediate rotate.
        let word = 0x13820041 | wide << 31 | wide << 22 | count << 10;
        case.bytes = word.to_le_bytes().to_vec();
        let actual = case.execute(false);
        if HOST == Arch::Arm {
            assert_eq!(actual, case.execute(true), "{word:08x}")
        }
    }
}

fn compare_zero() {
    let mut rng = Random(SEED ^ 0x98);
    for op in [0x0e209800, 0x0e208800, 0x2e208800, 0x2e209800, 0x0e20a800] {
        for i in 0..16u32 {
            let mut case = Case::generate(Arch::Arm, &mut rng, 0);
            let size = i % 4;
            let n = (rng.next() as u32) & 7;
            let word = op
                | size << 22
                | u32::from(size == 3 || i & 4 != 0) << 30
                | n << 5
                | (rng.next() as u32 & 7);
            if i & 8 != 0 {
                case.before.v[n as usize][0] = 0
            }
            case.bytes = word.to_le_bytes().to_vec();
            let actual = case.execute(false);
            if HOST == Arch::Arm {
                assert_eq!(actual, case.execute(true), "{word:08x}")
            }
        }
    }
}

fn compare_float() {
    let mut rng = Random(SEED ^ 0xc0a);
    for arch in [Arch::X86, Arch::Arm] {
        for i in 0..512 {
            let mut case = Case::generate(arch, &mut rng, 0);
            case.auxiliary = true;
            let wide = i & 1 != 0;
            let x = (rng.next() & 7) as u8;
            let y = (rng.next() & 7) as u8;
            case.bytes = match arch {
                Arch::X86 => {
                    let mut bytes = Vec::new();
                    if wide {
                        bytes.push(0x66)
                    }
                    bytes.extend([0x0f, 0x2e | ((i >> 1) & 1) as u8, 0xc0 | x << 3 | y]);
                    bytes
                }
                Arch::Arm => {
                    let operand = if i & 4 != 0 { 8 } else { u32::from(y) << 16 };
                    (0x1e202000
                        | (u32::from(wide) << 22)
                        | ((i & 2) << 3)
                        | (u32::from(x) << 5)
                        | operand)
                        .to_le_bytes()
                        .to_vec()
                }
            };
            for v in &mut case.before.v[..8] {
                v[0] = float(&mut rng, wide);
            }
            let actual = case.execute(false);
            if arch == HOST {
                let (mut expected, memory) = case.execute(true);
                // The comparison produces NZCV or EFLAGS. Only QC is
                // represented in the guest floating-point status here.
                expected.fpsr &= 1 << 27;
                assert_eq!(actual, (expected, memory), "{:02x?}", case.bytes);
            }
        }
    }
}

fn fixed_float() {
    let mut rng = Random(SEED ^ 0xf1ced);
    for width in [32, 64] {
        for fractional in 1..=width {
            for variant in 0..4u32 {
                let mut case = Case::generate(Arch::Arm, &mut rng, 0);
                let n = 1 + rng.next() as u32 % 3;
                let dst = rng.next() as u32 & 7;
                let word = 0x1e020000
                    | (u32::from(width == 64) << 31)
                    | (variant & 1) << 22
                    | (variant >> 1) << 16
                    | (64 - fractional) << 10
                    | n << 5
                    | dst;
                case.bytes = word.to_le_bytes().to_vec();
                let actual = case.execute(false);
                if HOST == Arch::Arm {
                    let (mut expected, memory) = case.execute(true);
                    expected.fpsr &= 1 << 27;
                    assert_eq!(actual, (expected, memory), "{word:08x}");
                }
            }
        }
    }
}
