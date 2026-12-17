//! Exercise the register stack between independent dispatcher entries.
//! FSTP m80 stores every significand bit for comparison with the CPU.

use super::{dispatch::Cache, host, Arch, Case, Exit, Random, State, DATA, HOST, MEMORY, SEED};
use std::ptr;

pub(super) fn translated(case: &Case, cache: &mut Cache) -> (State, [u64; MEMORY]) {
    let mut state = case.before.clone();
    let mut data = case.memory;
    // SAFETY: The test process exclusively owns the page at DATA.
    unsafe { ptr::copy_nonoverlapping(data.as_ptr(), DATA as *mut u64, MEMORY) };

    while (state.pc as usize) < case.bytes.len() {
        let pc = state.pc;
        let unit = translate::unit(Arch::X86, HOST, host::features(), pc, cache.base(), |p| {
            case.bytes.get(p as usize..)
        })
        .unwrap();
        let index = cache.insert(pc, unit).unwrap();
        match cache.enter(index, &mut state) {
            Exit::X87(op) => op.complete(&mut state),
            Exit::Fma(op) => op.complete(&mut state),
            Exit::Indirect => {}
            other => panic!("{other:?}"),
        }
        assert!(state.pc > pc);
    }
    cache.flush();
    // SAFETY: Execution returned and the entire data array fits in the page.
    unsafe { ptr::copy_nonoverlapping(DATA as *const u64, data.as_mut_ptr(), MEMORY) };
    (state, data)
}

fn compare(case: &Case, cache: &mut Cache) {
    let (state, data) = translated(case, cache);
    case.verify(&(state.clone(), data));
    if HOST == Arch::X86 {
        let (mut reference, output) = case.execute(true);
        assert_eq!(
            data, output,
            "{:02x?} input {:016x?}",
            case.bytes, case.memory
        );
        // TCG can return zero quotient bits for a completed FPREM1.
        // Compute the exact nearest-even quotient for this integer-input
        // sequence, and require agreement on every other status bit.
        if case.bytes.get(10..12) == Some(&[0xd9, 0xf5]) {
            let x = (case.memory[1] as i64).unsigned_abs();
            let d = case.memory[0];
            let mut q = x / d;
            let rem = x % d;
            q += u64::from(2 * rem > d || (2 * rem == d && q & 1 != 0));
            let bits = (q & 4) << 6 | (q & 2) << 13 | (q & 1) << 9;
            assert_eq!(state.r[0] & 0x4700, bits);
            if reference.r[0] as u16 == 0x3000 {
                reference.r[0] |= bits;
            }
        }
        assert_eq!(
            state.r, reference.r,
            "{:02x?} input {:016x}",
            case.bytes, case.memory[0]
        );
        assert_eq!(state.flags, reference.flags, "{:02x?}", case.bytes);
    }
}

fn legacy_stack(cache: &mut Cache) {
    let mut rng = Random(SEED ^ 0x87d9);
    for body in [
        &[0xd9, 0xe9, 0xdb, 0x7e, 16][..], // FLDL2T
        &[0xd9, 0xea, 0xdb, 0x7e, 16],     // FLDL2E
        &[0xd9, 0xeb, 0xdb, 0x7e, 16],     // FLDPI
        &[0xd9, 0xec, 0xdb, 0x7e, 16],     // FLDLG2
        &[0xd9, 0xed, 0xdb, 0x7e, 16],     // FLDLN2
        &[
            0xd9, 0xe8, 0xd9, 0xf6, 0xdf, 0xe0, 0xd9, 0xf7, 0xdb, 0x7e, 16,
        ], // Rotate TOP in both directions.
        &[0xd9, 0xe8, 0xdd, 0xc0, 0xd9, 0xe5, 0xdf, 0xe0], // FFREE and FXAM
        &[0xd9, 0xee, 0xd9, 0xe0, 0xd9, 0xe5, 0xdf, 0xe0], // FXAM on negative zero
        &[0xdf, 0x2e, 0xd9, 0xf4, 0xd9, 0xfd, 0xdb, 0x7e, 16], // FILD, FXTRACT, FSCALE
        &[0xdf, 0x26, 0xdf, 0x76, 16],     // FBLD and FBSTP
        // Keep the processor-specific instruction pointers of the saved
        // environment outside the bytes compared by the recorder.
        &[
            0xd9, 0xeb, 0xdd, 0x76, 64, 0x9b, 0xdd, 0x66, 64, 0xdb, 0x7e, 16,
        ],
    ] {
        let mut case = super::integer::sample(Arch::X86, &mut rng);
        case.memory[0] = 0x1234_5678;
        case.memory[1] = 0x8000;
        case.bytes.extend([0xdb, 0xe3]);
        case.bytes.extend(body);
        case.bytes.extend([0xdb, 0xe3]);
        compare(&case, cache);
    }
}

pub(super) fn check() {
    let mut rng = Random(SEED ^ 0x87);
    let mut cache = Cache::default();
    legacy_stack(&mut cache);
    mmx(&mut rng, &mut cache);
    conversions(&mut rng, &mut cache);
    mmx_lanes(&mut rng, &mut cache);
    fx_state(&mut rng, &mut cache);
    supplemental(&mut cache);
    // FNINIT, FLD1, FLDZ. The two nonempty tags are in physical
    // registers 7 and 6. Save the environment, empty the stack, then
    // reload it and read the status word.
    let mut env = Case::generate(Arch::X86, &mut rng, 0);
    env.bytes = vec![
        0xdb, 0xe3, 0xd9, 0xe8, 0xd9, 0xee, 0xd9, 0x36, 0xdb, 0xe3, 0xd9, 0x26, 0xdf, 0xe0,
    ];
    let (state, data) = translated(&env, &mut cache);
    assert_eq!(data[0] & 0xffff0000ffff, 0x30000000037f);
    assert_eq!(data[1] as u16, 0x1fff);
    assert_eq!(state.r[0] as u16, 0x3000);
    for i in 0..384 {
        let mut case = Case::generate(Arch::X86, &mut rng, 0);
        case.auxiliary = true;
        // FNINIT, FLDCW, FILD qword, FILD qword. The two inputs
        // routinely need more than a binary64 significand.
        case.memory[2] = (case.memory[2] & !0xffff) | 0x037f | ((i % 4) << 10);
        case.bytes = vec![0xdb, 0xe3, 0xd9, 0x6e, 16, 0xdf, 0x2e, 0xdf, 0x6e, 8];
        let group = [0, 1, 4, 5, 6, 7][(i / 4 % 6) as usize];
        match (i / 24) % 4 {
            0 => case.bytes.extend([0xde, 0xc1 | group << 3]),
            1 => case.bytes.extend([0xd8, 0xc1 | group << 3]),
            2 => case.bytes.extend([0xdc, 0xc1 | group << 3, 0xd9, 0xc9]),
            _ => case.bytes.extend([0xda, 0x46 | group << 3, 8]),
        }
        case.bytes.extend([0xdb, 0x7e, 24, 0xdb, 0xe3]);
        compare(&case, &mut cache);
    }
    for i in 0..256 {
        let mut case = Case::generate(Arch::X86, &mut rng, 0);
        case.auxiliary = true;
        case.bytes = vec![0xdb, 0xe3];
        let input = match i % 8 {
            0 => 0,
            1 => 1u64 << 63,
            2 => f64::INFINITY.to_bits(),
            3 => 0x7ff8_0000_0000_0042,
            _ => rng.next(),
        };
        case.memory[0] = input;
        case.bytes.extend([0xdd, 0x06, 0xd9, 0xe8]);
        match (i / 8) % 8 {
            0 => case.bytes.extend([0xdb, 0xf1]),
            1 => case.bytes.extend([0xdf, 0xe9]),
            2 => case.bytes.extend([0xdd, 0xe1, 0xdf, 0xe0]),
            3 => case.bytes.extend([0xde, 0xd9, 0xdd, 0x7e, 40]),
            4 => case.bytes.extend([0xd9, 0xc9, 0xd9, 0xe0, 0xdd, 0x5e, 24]),
            5 => case.bytes.extend([0xd9, 0xc9, 0xd9, 0xe1, 0xd9, 0x5e, 24]),
            6 => case.bytes.extend([0xd9, 0xc9, 0xdf, 0x7e, 24]),
            _ => case
                .bytes
                .extend([0xd9, 0xc1, 0xd9, 0xee, 0xde, 0xc1, 0xdb, 0x7e, 24]),
        }
        case.bytes.extend([0xdb, 0xe3]);
        compare(&case, &mut cache);
    }

    for i in 0..256 {
        let mut case = Case::generate(Arch::X86, &mut rng, 0);
        case.auxiliary = true;
        case.bytes = vec![0xdb, 0xe3, 0xd9, 0x7e, 48, 0xdb, 0xe2];
        let input = [0xd9, 0xdd, 0xdb, 0xdf][i % 4];
        case.bytes
            .extend([input, 0x06, 0xdb, 0x7e, 16, 0xdb, 0x6e, 16]);
        // Save and reload the unrounded value, then exercise each
        // memory format with an independent operand.
        let opcode = [0xd8, 0xdc, 0xda, 0xde][i / 4 % 4];
        let group = (i / 16 % 8) as u8;
        case.bytes.extend([opcode, 0x46 | group << 3, 8]);
        if matches!(group, 2 | 3) {
            case.bytes.extend([0xdf, 0xe0]);
        } else {
            let out = [0xdf, 0xdb, 0xdd, 0xd9][i / 4 % 4];
            case.bytes.extend([out, 0x56, 32, out, 0x5e, 40]);
        }
        case.bytes.extend([0xdb, 0xe3]);
        compare(&case, &mut cache);
    }
    for op in [
        [0xdd, 0xd1],
        [0xdd, 0xd9],
        [0xd9, 0xe4],
        [0xda, 0xe9],
        [0xdd, 0xe9],
        [0xd8, 0xd1],
        [0xd8, 0xd9],
        [0xdb, 0xe9],
        [0xdf, 0xf1],
    ] {
        for _ in 0..16 {
            let mut case = Case::generate(Arch::X86, &mut rng, 0);
            case.auxiliary = true;
            case.bytes = vec![0xdb, 0xe3, 0xdf, 0x2e, 0xdf, 0x6e, 8];
            case.bytes.extend(op);
            if op[0] == 0xdd && op[1] < 0xe0 {
                if op[1] == 0xd1 {
                    case.bytes.extend([0xd9, 0xc9]);
                }
                case.bytes.extend([0xdb, 0x7e, 24]);
            } else {
                case.bytes.extend([0xdf, 0xe0]);
            }
            case.bytes.extend([0xdb, 0xe3]);
            compare(&case, &mut cache);
        }
    }

    for op in [0xdf, 0xdb, 0xdd] {
        for i in 0..96 {
            let mut case = Case::generate(Arch::X86, &mut rng, 0);
            case.auxiliary = true;
            if i < 32 {
                case.memory[0] = ((i as f64 - 16.) + 0.75).to_bits();
            }
            case.memory[2] = 0x037f | ((i % 4) << 10);
            case.bytes = vec![
                0xdb, 0xe3, 0xd9, 0x6e, 16, 0xdd, 0x06, op, 0x4e, 24, 0xdb, 0xe3,
            ];
            compare(&case, &mut cache);
        }
    }
    for i in 0..320 {
        let mut case = Case::generate(Arch::X86, &mut rng, 0);
        case.auxiliary = true;
        case.memory[2] = 0x037f | ((i % 4) << 10);
        case.bytes = vec![0xdb, 0xe3, 0xd9, 0x6e, 16];
        match i / 4 % 4 {
            0 | 1 => {
                case.memory[0] = 1 + rng.next() % 4096;
                case.bytes.extend([0xdf, 0x2e, 0xdf, 0x6e, 8]);
                let op = if i / 4 % 4 == 0 { 0xf5 } else { 0xf8 };
                case.bytes.extend([0xd9, op, 0xdf, 0xe0]);
            }
            _ => {
                let op = if i / 4 % 4 == 2 { 0xfa } else { 0xfc };
                case.bytes.extend([0xdd, 0x06, 0xd9, op]);
            }
        }
        case.bytes.extend([0xdb, 0x7e, 24, 0xdb, 0xe3]);
        compare(&case, &mut cache);
    }
    for op in [0xf8, 0xf5] {
        for _ in 0..8 {
            let mut case = Case::generate(Arch::X86, &mut rng, 0);
            case.auxiliary = true;
            case.memory[0] = (rng.next() >> 12) | (1023 << 52);
            case.memory[1] = (rng.next() >> 12) | (1200 << 52);
            case.bytes = vec![0xdb, 0xe3, 0xdd, 0x06, 0xdd, 0x46, 8];
            for _ in 0..8 {
                case.bytes.extend([0xd9, op]);
            }
            case.bytes.extend([0xdf, 0xe0, 0xdb, 0x7e, 24, 0xdb, 0xe3]);
            compare(&case, &mut cache);
        }
    }
}

fn mmx(rng: &mut Random, cache: &mut Cache) {
    for op in [
        0x60..=0x6b,
        0x6e..=0x6f,
        0x71..=0x76,
        0x7e..=0x7f,
        0xd1..=0xd5,
        0xd8..=0xdf,
        0xe0..=0xe5,
        0xe8..=0xef,
        0xf1..=0xf6,
        0xf8..=0xfe,
    ]
    .into_iter()
    .flatten()
    {
        for i in 0..24 {
            let mut case = Case::generate(Arch::X86, rng, 0);
            case.auxiliary = true;
            let dst = rng.next() as u8 & 7;
            let src = (dst + 1) & 7;
            case.bytes = vec![
                0xdb,
                0xe3,
                0x0f,
                0x6f,
                0x06 | dst << 3,
                0x0f,
                0x6f,
                0x46 | src << 3,
                8,
            ];
            if matches!(op,0xd1..=0xd3 | 0xe1 | 0xe2 | 0xf1..=0xf3) && i < 20 {
                case.memory[1] %= 65;
            }
            if matches!(op, 0x6e | 0x7e) && i & 2 != 0 {
                case.bytes.push(0x48);
            }
            case.bytes.extend([0x0f, op]);
            if (0x71..=0x73).contains(&op) {
                let group = if op == 0x73 {
                    [2, 6][i % 2]
                } else {
                    [2, 4, 6][i % 3]
                };
                case.bytes
                    .extend([0xc0 | group << 3 | dst, (rng.next() % 80) as u8]);
            } else if i & 1 == 0 {
                let rm = if matches!(op, 0x6e | 0x7e) {
                    1
                } else if i % 6 == 0 {
                    dst
                } else {
                    src
                };
                case.bytes.push(0xc0 | dst << 3 | rm);
            } else {
                case.bytes.extend([0x46 | dst << 3, 8]);
            }
            // Snapshot both registers and return the x87 stack to the
            // empty state expected by the calling convention.
            case.bytes.extend([
                0x0f,
                0x7f,
                0x46 | dst << 3,
                24,
                0x0f,
                0x7f,
                0x46 | src << 3,
                32,
                0x0f,
                0x77,
            ]);
            compare(&case, cache);
        }
    }
    for _ in 0..32 {
        let mut case = Case::generate(Arch::X86, rng, 0);
        case.auxiliary = true;
        // FILD puts its significand in physical register seven.
        // MOVQ sees that same register despite the nonzero x87 TOP.
        case.bytes = vec![
            0xdb, 0xe3, 0xdf, 0x2e, 0x0f, 0x7f, 0x7e, 8, 0x0f, 0x77, 0xdb, 0xe3,
        ];
        compare(&case, cache);
    }
}

/// The same byte permutation and pair operations run on both register files.
/// Compare MMX results through memory and XMM results in the register frame.
fn supplemental(cache: &mut Cache) {
    let mut rng = Random(SEED ^ 0x380f);
    for op in (0..=11).chain([0x0f, 0x1c, 0x1d, 0x1e]) {
        for wide in [false, true] {
            for n in 0..64 {
                let mut case = Case::generate(Arch::X86, &mut rng, 0);
                case.auxiliary = true;
                let dst = rng.next() as u8 & 7;
                let src = if n % 4 == 0 {
                    dst
                } else {
                    rng.next() as u8 & 7
                };
                if n % 8 == 0 {
                    case.memory[0] = 0x8000_8000_7fff_7fff;
                    case.before.v[dst as usize] = [case.memory[0], 0x00ff_8001_0000_00ff];
                }
                case.bytes.clear();
                if wide {
                    case.bytes.push(0x66);
                } else {
                    case.bytes.extend([
                        0xdb,
                        0xe3,
                        0x0f,
                        0x6f,
                        0x46 | src << 3,
                        8,
                        0x0f,
                        0x6f,
                        6 | dst << 3,
                    ]);
                }
                case.bytes
                    .extend([0x0f, if op == 0x0f { 0x3a } else { 0x38 }, op]);
                if n % 3 == 1 {
                    case.bytes.extend([0x46 | dst << 3, rng.next() as u8 & 48]);
                } else {
                    case.bytes.push(0xc0 | dst << 3 | src);
                }
                if op == 0x0f {
                    case.bytes.push(if n < 33 { n } else { rng.next() as u8 });
                }
                if wide {
                    let actual = case.execute(false);
                    if HOST == Arch::X86 {
                        assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes);
                    }
                } else {
                    case.bytes.extend([
                        0x0f,
                        0x7f,
                        0x46 | dst << 3,
                        24,
                        0x0f,
                        0x7f,
                        0x46 | src << 3,
                        32,
                        0x0f,
                        0x77,
                    ]);
                    compare(&case, cache);
                }
            }
        }
    }
}

fn conversions(rng: &mut Random, cache: &mut Cache) {
    for op in [0x2a, 0x2c, 0x2d, 0xe7] {
        for i in 0..48 {
            let mut c = super::integer::sample(Arch::X86, rng);
            // FNINIT empties the stack but does not set the register bits.
            // Seed both registers before observing a preserved MM0.
            c.bytes
                .extend([0xdb, 0xe3, 0x0f, 0x6f, 0x0e, 0x0f, 0x6f, 0x46, 8]);
            if op == 0xe7 {
                c.bytes.extend([0x0f, 0xe7, 0x4e, 16, 0x0f, 0xae, 0xf8]);
            } else {
                if i & 1 != 0 {
                    c.bytes.push(0x66);
                }
                c.bytes
                    .extend([0x0f, op, if i & 2 == 0 { 0xc1 } else { 6 }]);
                c.bytes.extend([0x0f, 0x7f, 0x46, 16]); // MM0
            }
            c.bytes.extend([0x0f, 0x77]);
            let (state, data) = translated(&c, cache);
            c.verify(&(state.clone(), data));
            if HOST == Arch::X86 {
                let (expected, memory) = c.execute(true);
                assert_eq!(state.v, expected.v);
                assert_eq!(state.mxcsr, expected.mxcsr);
                assert_eq!(data, memory, "{:02x?}", c.bytes);
            }
        }
    }
}

fn mmx_lanes(rng: &mut Random, cache: &mut Cache) {
    for (prefix, op) in [
        (0, 0x70),
        (0, 0xc4),
        (0, 0xc5),
        (0, 0xd7),
        (0xf2, 0xd6),
        (0xf3, 0xd6),
    ] {
        for n in 0..32 {
            let mut c = super::integer::sample(Arch::X86, rng);
            c.bytes
                .extend([0xdb, 0xe3, 0x0f, 0x6f, 0x06, 0x0f, 0x6f, 0x4e, 8]);
            if prefix != 0 {
                c.bytes.push(prefix);
            }
            let src = if n % 3 == 0 && matches!(op, 0x70 | 0xc4) {
                6
            } else {
                0xc0 | (n & 1)
            };
            c.bytes.extend([0x0f, op, src]);
            if matches!(op, 0x70 | 0xc4 | 0xc5) {
                c.bytes.push(rng.next() as u8);
            }
            c.bytes.extend([0x0f, 0x7f, 0x46, 16, 0x0f, 0x77]);
            let (state, data) = translated(&c, cache);
            c.verify(&(state.clone(), data));
            if HOST == Arch::X86 {
                let (expected, memory) = c.execute(true);
                assert_eq!(state.r, expected.r);
                assert_eq!(state.v, expected.v);
                assert_eq!(data, memory, "{:02x?}", c.bytes);
            }
        }
    }
    for wide in [false, true] {
        for _ in 0..64 {
            let mut c = super::integer::sample(Arch::X86, rng);
            c.before.r[7] = DATA as u64 + 33;
            c.bytes = if wide {
                vec![0x66, 0x0f, 0xf7, 0xc1]
            } else {
                vec![
                    0xdb, 0xe3, 0x0f, 0x6f, 0x06, 0x0f, 0x6f, 0x4e, 8, 0x0f, 0xf7, 0xc1, 0x0f, 0x77,
                ]
            };
            let mut expected = c.memory.map(u64::to_le_bytes).concat();
            let source = |i: usize| {
                if wide {
                    c.before.v[i].map(u64::to_le_bytes).concat()
                } else {
                    c.memory[i].to_le_bytes().to_vec()
                }
            };
            for (i, (byte, mask)) in source(0).into_iter().zip(source(1)).enumerate() {
                if mask & 128 != 0 {
                    expected[33 + i] = byte;
                }
            }
            let (_, data) = translated(&c, cache);
            assert_eq!(data.map(u64::to_le_bytes).concat(), expected);
            if HOST == Arch::X86 {
                // RDI belongs to the native wrapper. Temporarily point
                // it at the same unaligned destination using RSI.
                c.bytes.splice(..0, [0x57, 0x48, 0x8d, 0x7e, 33]);
                c.bytes.extend([0x0f, 0xae, 0xf8, 0x5f]);
                assert_eq!(data, c.execute(true).1);
            }
        }
    }
}

fn fx_state(rng: &mut Random, cache: &mut Cache) {
    for n in 0..32 {
        let mut c = super::integer::sample(Arch::X86, rng);
        c.memory[0] = 0x1f80 | (rng.next() & 0xe07f);
        c.bytes.extend([0xdb, 0xe3, 0x0f, 0xae, 0x16]);
        for _ in 0..=n % 7 {
            c.bytes.extend([0xdf, 0x6e, 8]); // FILD qword [RSI+8]
        }
        // Put the full save area beyond the observed 64 bytes. The
        // wrapper owns a complete page, including the save area.
        for restore in [false, true] {
            if restore {
                c.bytes.extend([0xdb, 0xe3, 0x66, 0x0f, 0xef, 0xc0]);
            }
            if n & 1 != 0 {
                c.bytes.push(0x48);
            }
            c.bytes
                .extend([0x0f, 0xae, if restore { 0x4e } else { 0x46 }, 64]);
        }
        c.bytes
            .extend([0x0f, 0xae, 0x5e, 16, 0xdf, 0x7e, 24, 0xdb, 0xe3]);
        let (state, data) = translated(&c, cache);
        c.verify(&(state.clone(), data));
        assert_eq!(state.v, c.before.v);
        assert_eq!(data[2] as u32, c.memory[0] as u32);
        assert_eq!(data[3], c.memory[1]);
        if HOST == Arch::X86 {
            let (expected, memory) = c.execute(true);
            assert_eq!(state.mxcsr, expected.mxcsr);
            assert_eq!(state.v, expected.v);
            assert_eq!(data, memory);
        }
    }
}

#[test]
fn environment_decimal_and_stack_operations() {
    let mut state = State::default();
    let mut bytes = [0u8; 128];
    state.r[6] = bytes.as_mut_ptr() as u64;
    let mut cache = Cache::default();
    let mut step = |state: &mut State, code: &[u8]| {
        state.pc = 0;
        let unit = translate::unit(
            Arch::X86,
            HOST,
            translate::Features {
                private_memory: true,
                ..Default::default()
            },
            0,
            0,
            |pc| code.get(pc as usize..),
        )
        .unwrap();
        let index = cache.insert(0, unit).unwrap();
        match cache.enter(index, state) {
            Exit::X87(op) => op.complete(state),
            Exit::Indirect => {}
            result => panic!("{result:?}"),
        }
        assert_eq!(state.pc, code.len() as u64);
        cache.flush();
    };
    step(&mut state, &[0xd9, 0xeb]); // FLDPI
    step(&mut state, &[0xdd, 0x36]); // FNSAVE
    assert_eq!(
        u64::from_le_bytes(bytes[28..36].try_into().unwrap()),
        0xc90fdaa22168c235
    );
    assert_eq!(
        u16::from_le_bytes(bytes[36..38].try_into().unwrap()),
        0x4000
    );
    let status = |s: &State| s.x87.save(&mut [0; 32]).1;
    assert_eq!(status(&state), 0);
    step(&mut state, &[0xdd, 0x26]); // FRSTOR
    step(&mut state, &[0xd9, 0xe5]); // FXAM
    assert_eq!(status(&state) & 0x7f00, 0x3c00);
    step(&mut state, &[0xd9, 0xf4]); // FXTRACT
    step(&mut state, &[0xd9, 0xfd]); // FSCALE
    step(&mut state, &[0xdb, 0x3e]); // FSTP tbyte
    assert_eq!(&bytes[..10], &bytes[28..38]);
    step(&mut state, &[0xdd, 0xc0]); // FFREE
    step(&mut state, &[0xd9, 0xe5]);
    assert_eq!(status(&state) & 0x4500, 0x4100);
    step(&mut state, &[0xd9, 0xf7]); // FINCSTP
    assert_eq!(status(&state) & 0x3800, 0);
    step(&mut state, &[0xd9, 0xf6]); // FDECSTP
    assert_eq!(status(&state) & 0x3800, 0x3800);
    let packed = [0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78, 0x80];
    bytes[..10].copy_from_slice(&packed);
    step(&mut state, &[0xdf, 0x26]); // FBLD
    bytes[..10].fill(0);
    step(&mut state, &[0xdf, 0x36]); // FBSTP
    assert_eq!(bytes[..10], packed);
}

#[test]
#[cfg(target_arch = "aarch64")]
fn register_stack_continuations() {
    let mut cache = Cache::default();
    for r in 1..8 {
        for add in [false, true] {
            let code: &[u8] = if add {
                &[0xdc, 0xc0 | r]
            } else {
                &[0x0f, 0x6f, 0xc0 | r << 3]
            };
            for fallback in [false, true] {
                let mut state = State::default();
                let mut words = [0u32; 32];
                words[1] = 0x8000_0000;
                words[2] = 0x3fff;
                let dest = usize::from(r) * 4;
                words[dest + 1] = 0xc000_0000;
                words[dest + 2] = 0x3fff;
                state.x87.restore(
                    &words,
                    if add && fallback { 0x27f } else { 0x37f },
                    0x200,
                    if !add && fallback { 0 } else { 0xff },
                );
                let unit =
                    translate::unit(Arch::X86, HOST, host::features(), 0, cache.base(), |pc| {
                        code.get(pc as usize..)
                    })
                    .unwrap();
                let index = cache.insert(0, unit).unwrap();
                let exit = cache.enter(index, &mut state);
                assert_eq!(state.pc, code.len() as u64);
                if fallback {
                    assert!(matches!(exit, Exit::X87(_)));
                } else {
                    assert!(matches!(exit, Exit::Indirect));
                    let (_, status, tags) = state.x87.save(&mut words);
                    assert_eq!(tags, 255);
                    assert_eq!(status, if add { 0 } else { 0x200 });
                    let expected = if add {
                        [0, 0xa000_0000, 0x4000]
                    } else {
                        [0, 0x8000_0000, 0xffff]
                    };
                    assert_eq!(words[dest..dest + 3], expected);
                }
                cache.flush();
            }
        }
    }
}
