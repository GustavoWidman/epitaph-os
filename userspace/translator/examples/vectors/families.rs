//! Every row runs even for a short check. The original instruction and
//! its translation use the same initial state, including aliased lanes.

use super::{Arch, Case, Random, HOST, SEED};

#[path = "float.rs"]
mod floating;

const SSE2: &[u8] = &[
    0x60, 0x61, 0x62, 0x68, 0x69, 0x6a, 0x6c, 0x6d, 0x64, 0x65, 0x66, 0xd5, 0xd8, 0xd9, 0xda, 0xdc,
    0xdd, 0xde, 0xe0, 0xe3, 0xe4, 0xe5, 0xe8, 0xe9, 0xea, 0xec, 0xed, 0xee, 0x10, 0x11, 0x28, 0x29,
    0x54, 0x55, 0x56, 0x57, 0x6f, 0x70, 0x74, 0x75, 0x76, 0x7f, 0xd4, 0xdb, 0xdf, 0xeb, 0xef, 0xf8,
    0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe,
];
const SIMD: &[u32] = &[
    0x5ee08400, 0x7ee08400, 0x7ee08c00, 0x0e20a400, 0x0e60a400, 0x0ea0a400, 0x2e20a400, 0x2e60a400,
    0x2ea0a400, 0x0e20ac00, 0x0e60ac00, 0x0ea0ac00, 0x2e20ac00, 0x2e60ac00, 0x2ea0ac00, 0x0e20bc00,
    0x0e60bc00, 0x0ea0bc00, 0x4ee0bc00, 0x0e003800, 0x0e403800, 0x0e803800, 0x4ec03800, 0x0e007800,
    0x0e407800, 0x0e807800, 0x4ec07800, 0x0e203400, 0x0e603400, 0x0ea03400, 0x4ee03400, 0x2e203400,
    0x2e603400, 0x2ea03400, 0x6ee03400, 0x0e206400, 0x0e606400, 0x0ea06400, 0x2e206400, 0x2e606400,
    0x2ea06400, 0x0e206c00, 0x0e606c00, 0x0ea06c00, 0x2e206c00, 0x2e606c00, 0x2ea06c00, 0x0e209c00,
    0x0e609c00, 0x0ea09c00, 0x0e201c00, 0x0ea01c00, 0x2e201c00, 0x0e601c00, 0x0e208400, 0x2e208400,
    0x2e208c00, 0x7e202c00, 0x7e602c00, 0x7ea02c00, 0x7ee02c00,
];

fn float(rng: &mut Random, wide: bool) -> u64 {
    let v = rng.next();
    let bits = if wide { 64 } else { 32 };
    let sign = 1 << (bits - 1);
    let infinity = if wide {
        f64::INFINITY.to_bits()
    } else {
        u64::from(f32::INFINITY.to_bits())
    };
    let quiet = if wide { 1 << 51 } else { 1 << 22 };
    let values = [
        0,
        sign,
        1,
        sign | 1,
        infinity,
        sign | infinity,
        infinity | quiet | 123,
        infinity | 456,
        v,
        v,
        v,
        v,
    ];
    values[rng.next() as usize % values.len()]
}

pub(super) fn check(count: usize) {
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
    move_lanes();
    packed_reductions();
    structures();
    compare_pairs();
    products();
    carry_chains();
    double_shifts();
    carry_rotates();
    indexed_products();
    load_loop();
    packed_arithmetic();
    let mut rng = Random(SEED ^ 1234);
    for arch in [Arch::X86, Arch::Arm] {
        let rows = match arch {
            Arch::X86 => SSE2.len() + 12,
            Arch::Arm => SIMD.len() + 8,
        };
        for index in 0..count.max(rows) {
            let row = index % rows;
            let mut case = Case::generate(arch, &mut rng, 0);
            case.auxiliary = true;
            let d = (rng.next() & 7) as u8;
            let n = (rng.next() & 7) as u8;
            let m = (rng.next() & 7) as u8;
            let mut fp = None;
            let mut scan = false;
            match arch {
                Arch::X86 => {
                    let (prefix, op, rm) = if let Some(&op) = SSE2.get(row) {
                        (0x66, op, 0xc0 | d << 3 | n)
                    } else if row < SSE2.len() + 8 {
                        let slot = row - SSE2.len();
                        fp = Some(slot >= 4);
                        (
                            if slot >= 4 { 0xf2 } else { 0xf3 },
                            [0x58, 0x59, 0x5c, 0x5e][slot % 4],
                            0xc0 | d << 3 | n,
                        )
                    } else {
                        scan = true;
                        (0xf3, 0xbc | (row & 1) as u8, 0xc0 | (d % 3) << 3 | (n % 3))
                    };
                    case.bytes = vec![prefix, 0x0f, op, rm];
                    if op == 0x70 {
                        case.bytes.push(rng.next() as u8)
                    }
                    if scan {
                        case.before.r[n as usize % 3] |= 1 << (rng.next() % 32);
                    }
                }
                Arch::Arm => {
                    let op = if let Some(&op) = SIMD.get(row) {
                        case.before.fpsr = (rng.next() & 1) << 27;
                        if op & (1 << 28) == 0 {
                            op | ((rng.next() as u32 & 1) << 30)
                        } else {
                            op
                        }
                    } else {
                        let slot = row - SIMD.len();
                        fp = Some(slot >= 4);
                        0x1e200800 | ((slot as u32 % 4) << 12) | (u32::from(slot >= 4) << 22)
                    };
                    case.bytes = (op | u32::from(m) << 16 | u32::from(n) << 5 | u32::from(d))
                        .to_le_bytes()
                        .to_vec()
                }
            }
            if let Some(wide) = fp {
                for v in &mut case.before.v[..8] {
                    v[0] = float(&mut rng, wide)
                }
            }
            let (mut actual, data) = case.execute(false);
            if arch != HOST {
                continue;
            }
            let bytes = case.bytes.clone();
            // On a BMI1/ABM CPU REP selects a different instruction. Execute
            // the baseline spelling to obtain BSF/BSR semantics on every CPU.
            if scan {
                case.bytes.remove(0);
            }
            let (mut expected, reference) = case.execute(true);
            if scan {
                expected.pc += 1;
                // Only ZF is defined. The source above is nonzero so that
                // the destination has an architectural value.
                for i in [0, 2, 3, 4, 5] {
                    actual.flags[i] = 0;
                    expected.flags[i] = 0
                }
            }
            // Floating exception status is outside the scalar IR. QC is
            // checked for every saturating operation.
            if fp.is_some() {
                expected.fpsr &= 1 << 27;
            }
            assert_eq!(
                (actual, data),
                (expected, reference),
                "family {row} {bytes:02x?}"
            );
        }
    }
}

fn compare_pairs() {
    let mut rng = Random(SEED ^ 16);
    for wide in [false, true] {
        for locked in [false, true] {
            for mismatch in [None, Some(0), Some(2)] {
                for offset in (0..super::MEMORY).step_by(if wide { 2 } else { 1 }) {
                    let mut case = Case::generate(Arch::X86, &mut rng, 0);
                    case.bytes.clear();
                    case.auxiliary = true;
                    if locked {
                        case.bytes.push(0xf0)
                    }
                    if wide {
                        case.bytes.push(0x48)
                    }
                    case.bytes.extend([0x0f, 0xc7, 0x4e, (offset * 8) as u8]);
                    let mask = if wide { u64::MAX } else { u64::from(u32::MAX) };
                    let low = case.memory[offset] & mask;
                    let high = if wide {
                        case.memory[offset + 1]
                    } else {
                        case.memory[offset] >> 32
                    };
                    case.before.r[0] = (case.before.r[0] & !mask) | low;
                    case.before.r[2] = (case.before.r[2] & !mask) | high;
                    if let Some(r) = mismatch {
                        case.before.r[r] ^= 1 << (rng.next() % if wide { 64 } else { 32 });
                    }
                    let mut state = case.before.clone();
                    let mut memory = case.memory;
                    state.pc = case.bytes.len() as u64;
                    state.flags[1] = u64::from(mismatch.is_none());
                    if mismatch.is_some() {
                        state.r[0] = low;
                        state.r[2] = high;
                    } else if wide {
                        memory[offset] = state.r[3];
                        memory[offset + 1] = state.r[1];
                    } else {
                        memory[offset] = (state.r[3] & mask) | (state.r[1] << 32);
                    }
                    let actual = case.execute(false);
                    if HOST == Arch::X86 {
                        assert_eq!(actual, case.execute(true))
                    }
                    assert_eq!(actual, (state, memory))
                }
            }
        }
    }
}

fn products() {
    let mut rng = Random(SEED ^ 0xafe);
    for wide in [false, true] {
        for i in 0..96 {
            let mut case = Case::generate(Arch::X86, &mut rng, 0);
            case.bytes.clear();
            if wide {
                case.bytes.push(0x48)
            }
            case.bytes
                .extend([0x0f, 0xaf, 0xc0 | (i % 3) << 3 | ((i / 3) % 3)]);
            if i % 2 == 0 {
                for r in &mut case.before.r[..3] {
                    *r = (*r as i8) as u64
                }
            }
            let actual = case.execute(false);
            if HOST == Arch::X86 {
                let mut expected = case.execute(true);
                // IMUL defines CF and OF. ZF, SF, PF and AF are undefined.
                for f in [1, 2, 4, 5] {
                    expected.0.flags[f] = actual.0.flags[f]
                }
                assert_eq!(actual, expected)
            }
        }
    }
}

fn indexed_products() {
    let mut rng = Random(SEED ^ 0xac);
    for i in 0..96u32 {
        let mut case = Case::generate(Arch::Arm, &mut rng, 0);
        let d = i % 3 + 1;
        let n = (rng.next() % 3 + 1) as u32;
        let a = (rng.next() % 3 + 1) as u32;
        let m = (rng.next() % 3 + 1) as u32;
        let wide = (i / 4) & 1;
        let madd = 0x1b000000 | (wide << 31) | (m << 16) | (a << 10) | (n << 5) | d;
        let scale = i % 4;
        let scaled = (i / 8) & 1;
        let load = 0x386368c0 | (scale << 30) | (scaled << 12) | d;
        case.before.r[3] = rng.next() % 8;
        case.bytes = [load, madd].map(u32::to_le_bytes).concat();
        let actual = case.execute(false);
        if HOST == Arch::Arm {
            assert_eq!(actual, case.execute(true))
        }
    }
}

fn packed_arithmetic() {
    let mut rng = Random(SEED ^ 0xdead);
    for arch in [Arch::X86, Arch::Arm] {
        for (op, arm) in [
            (0x58, 0x0e20d400u32),
            (0x59, 0x2e20dc00),
            (0x5c, 0x0ea0d400),
            (0x5e, 0x2e20fc00),
        ] {
            for i in 0..36 {
                let wide = i % 3 == 0;
                let mut case = Case::generate(arch, &mut rng, 0);
                let d = (rng.next() & 7) as u8;
                let m = (rng.next() & 7) as u8;
                let n = (rng.next() & 7) as u32;
                for v in case.before.v[..8].iter_mut().flatten() {
                    *v = float(&mut rng, wide);
                    if !wide {
                        *v = (*v & 0xffff_ffff) | (float(&mut rng, false) << 32)
                    }
                }
                case.bytes.clear();
                match arch {
                    Arch::X86 => {
                        if wide {
                            case.bytes.push(0x66)
                        }
                        case.bytes.extend([0x0f, op, 0xc0 | d << 3 | m]);
                    }
                    Arch::Arm => {
                        let q = u32::from(i % 3 != 1);
                        let word = arm
                            | q << 30
                            | u32::from(wide) << 22
                            | u32::from(m) << 16
                            | n << 5
                            | u32::from(d);
                        case.bytes.extend(word.to_le_bytes())
                    }
                }
                let actual = case.execute(false);
                if arch == HOST {
                    let mut expected = case.execute(true);
                    // Only QC is modeled in the guest FPSR.
                    expected.0.fpsr &= 1 << 27;
                    assert_eq!(actual, expected, "{:02x?}", case.bytes)
                }
            }
        }
    }
}

fn carry_chains() {
    let mut rng = Random(SEED ^ 0xca);
    for op in [0x11, 0x19, 0xff] {
        for i in 0..96 {
            let mut case = Case::generate(Arch::X86, &mut rng, 0);
            case.auxiliary = true;
            case.bytes.clear();
            let wide = i % 2 == 1;
            let mut emit = |op, reg: u8, rm: u8| {
                if wide {
                    case.bytes.push(0x48)
                }
                case.bytes.extend([op, 0xc0 | reg << 3 | rm]);
            };
            if i % 3 == 0 {
                emit(0x01, 1, 0)
            }
            let reg = if op == 0xff { (i / 2) % 2 } else { i % 3 };
            emit(op, reg, (i / 3) % 3);
            if i % 4 == 0 {
                emit(0x19, 1, 2)
            }
            if i % 3 == 1 {
                case.before.r[..3].copy_from_slice(&[u64::MAX, 1, 0x80000000]);
            }
            let actual = case.execute(false);
            if HOST == Arch::X86 {
                assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes)
            }
        }
    }
}

fn move_lanes() {
    let mut rng = Random(SEED ^ 0x50);
    for arch in [Arch::Arm, Arch::X86] {
        for i in 0..128u32 {
            let mut case = Case::generate(arch, &mut rng, 0);
            case.bytes.clear();
            let v = (rng.next() & 7) as u32;
            let r = i % 3 + 1;
            match arch {
                Arch::Arm => {
                    let size = i % 4;
                    let index = (rng.next() as u32) % (16 >> size);
                    let imm = ((index * 2 + 1) << size) << 16;
                    let word = if i & 4 == 0 {
                        0x0e003c00 | u32::from(size == 3) << 30 | imm | v << 5 | r
                    } else {
                        0x4e001c00 | imm | r << 5 | v
                    };
                    case.bytes.extend(word.to_le_bytes());
                }
                Arch::X86 => {
                    let op = [0x12, 0x13, 0x16, 0x17][i as usize % 4];
                    let reg = i & 4 != 0 && op & 1 == 0;
                    if i & 8 != 0 && !reg {
                        case.bytes.push(0x66)
                    }
                    let rm = if reg {
                        0xc0 | (rng.next() as u8 & 7)
                    } else {
                        6
                    };
                    case.bytes.extend([0x0f, op, (v as u8) << 3 | rm]);
                }
            }
            let actual = case.execute(false);
            if arch == HOST {
                assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes)
            }
        }
    }
}

fn structures() {
    let mut rng = Random(SEED ^ 0x51);
    for op in [0x0, 0x2, 0x4, 0x6, 0x7, 0x8, 0xa] {
        for i in 0..32u32 {
            let q = i & 1;
            let size = (i >> 1) & 3;
            if q == 0 && size == 3 && matches!(op, 0 | 4 | 8) {
                continue;
            }
            let load = (i >> 3) & 1;
            let post = if i & 16 != 0 { 0x009f0000 } else { 0 };
            let d = (rng.next() as u32) % 5;
            let mut case = Case::generate(Arch::Arm, &mut rng, 0);
            case.before.r[3] = super::DATA as u64;
            let word = 0x0c000060 | q << 30 | size << 10 | op << 12 | post | load << 22 | d;
            case.bytes = word.to_le_bytes().to_vec();
            let actual = case.execute(false);
            if HOST == Arch::Arm {
                assert_eq!(actual, case.execute(true), "{word:08x}")
            }
        }
    }
    for i in 0..96u8 {
        let mut case = Case::generate(Arch::X86, &mut rng, 0);
        let v = rng.next() as u8 & 7;
        let general = i % 3;
        let rm = if i & 1 == 0 {
            v << 3 | general
        } else {
            general << 3 | v
        };
        case.bytes = vec![0x66, 0x0f, 0xc4 | (i & 1), 0xc0 | rm, rng.next() as u8];
        let actual = case.execute(false);
        if HOST == Arch::X86 {
            assert_eq!(actual, case.execute(true))
        }
    }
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

fn packed_reductions() {
    let mut rng = Random(SEED ^ 0x67);
    for (prefix, op) in [
        (false, 0x50),
        (true, 0x50),
        (true, 0xd7),
        (true, 0x63),
        (true, 0x67),
        (true, 0x6b),
        (true, 0xf4),
        (true, 0xf5),
        (true, 0xf6),
    ] {
        for i in 0..32 {
            let mut case = Case::generate(Arch::X86, &mut rng, 0);
            let mask = matches!(op, 0x50 | 0xd7);
            let dst = if mask { i % 3 } else { i % 8 };
            let n = if i % 4 == 1 {
                dst
            } else {
                rng.next() as u8 & 7
            };
            case.bytes.clear();
            if prefix {
                case.bytes.push(0x66);
            }
            case.bytes.extend([0x0f, op]);
            if !mask && i % 4 == 0 {
                case.bytes.extend([0x46 | (dst << 3), (i / 4 % 4) * 16]);
            } else {
                case.bytes.push(0xc0 | (dst << 3) | n);
            }
            if i == 1 {
                // PMADDWD wraps only for four copies of the most negative word.
                case.before.v[n as usize] = [0x8000800080008000, 0x0080ff7f7fff0001];
            }
            let actual = case.execute(false);
            if HOST == Arch::X86 {
                assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes);
            }
        }
    }
}

fn load_loop() {
    let mut rng = Random(SEED ^ 0xb1);
    for start in (0..64).step_by(4) {
        let mut case = Case::generate(Arch::Arm, &mut rng, 0);
        case.before.r[1] = start;
        // LDR W2,[X6,X1]; ADD X1,X1,#4; CMP X1,#64; B.NE start
        case.bytes = [0xb86168c2u32, 0x91001021, 0xf101003f, 0x54ffffa1]
            .map(u32::to_le_bytes)
            .concat();
        let actual = case.linked();
        if HOST == Arch::Arm {
            assert_eq!(actual, case.execute(true));
        }
        let mut state = case.before.clone();
        state.pc = 16;
        state.r[1] = 64;
        state.r[2] = case.memory[7] >> 32;
        state.flags[..4].copy_from_slice(&[1, 1, 0, 0]);
        assert_eq!(actual, (state, case.memory));
    }
}

fn double_shifts() {
    let mut rng = Random(SEED ^ 0xa4);
    for op in [0xa4, 0xa5, 0xac, 0xad] {
        for bits in [16, 32, 64] {
            for i in 0..24 {
                let mut case = Case::generate(Arch::X86, &mut rng, 0);
                case.auxiliary = true;
                case.bytes.clear();
                match bits {
                    16 => case.bytes.push(0x66),
                    64 => case.bytes.push(0x48),
                    _ => {}
                }
                // Counts above 16 are undefined on word operands.
                let n = match i % 6 {
                    0 => 0,
                    1 => 1,
                    2 => bits - 1,
                    3 if bits == 16 => 16,
                    _ => rng.next() as u8 % bits,
                };
                let count = n | (rng.next() as u8 & if bits == 64 { 0xc0 } else { 0xe0 });
                let r = rng.next() as u8 % 3;
                let mem = i >= 12;
                let dest = if mem { 0x46 } else { 0xc0 | (i % 3) };
                case.bytes.extend([0x0f, op, dest | (r << 3)]);
                if mem {
                    case.bytes.push((rng.next() % 57) as u8)
                }
                if op & 1 == 0 {
                    case.bytes.push(count)
                } else {
                    case.before.r[1] = (case.before.r[1] & !255) | u64::from(count)
                }
                let mut actual = case.execute(false);
                if HOST == Arch::X86 {
                    let mut expected = case.execute(true);
                    // AF is undefined on a shift. OF is defined only for
                    // count one. A zero count preserves all flags.
                    if n != 0 {
                        actual.0.flags[5] = 0;
                        expected.0.flags[5] = 0;
                    }
                    if n > 1 {
                        actual.0.flags[3] = 0;
                        expected.0.flags[3] = 0;
                    }
                    assert_eq!(actual, expected, "{:02x?} n={n}", case.bytes);
                }
            }
        }
    }
}

fn carry_rotates() {
    let mut rng = Random(SEED ^ 0x1c1);
    for width in [8, 16, 32, 64] {
        for group in [2, 3] {
            for i in 0..48 {
                let mut case = Case::generate(Arch::X86, &mut rng, 0);
                case.auxiliary = true;
                case.bytes.clear();
                match width {
                    16 => case.bytes.push(0x66),
                    64 => case.bytes.push(0x48),
                    _ => {}
                }
                let op = [0xc0, 0xd0, 0xd2][i % 3] + u8::from(width != 8);
                let rm = if i >= 24 {
                    0x46
                } else {
                    0xc0 | (rng.next() as u8 & if width == 8 { 7 } else { 3 })
                };
                case.bytes.extend([op, rm | (group << 3)]);
                if i >= 24 {
                    case.bytes.push((rng.next() % 57) as u8)
                }
                let mut count = [0, 1, width, width + 1, 2, 31, 63, rng.next() as u8][i / 3 % 8];
                match op & !1 {
                    0xc0 => case.bytes.push(count),
                    0xd0 => count = 1,
                    _ => case.before.r[1] = (case.before.r[1] & !255) | u64::from(count),
                }
                let mut actual = case.execute(false);
                if HOST == Arch::X86 {
                    let mut expected = case.execute(true);
                    // OF is undefined for masked counts above one.
                    if count & (if width == 64 { 63 } else { 31 }) > 1 {
                        expected.0.flags[3] = 0;
                        actual.0.flags[3] = 0;
                    }
                    assert_eq!(actual, expected, "{:02x?} count={count}", case.bytes);
                }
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
