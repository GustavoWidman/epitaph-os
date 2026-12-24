//! Faults behind a way back whose flags are not calculated, and in the
//! middle of a repeated move.
use super::*;

const SETTERS: usize = 160;

pub(crate) fn check() {
    flags_behind_a_loop();
    move_faults();
    moves_onto_themselves();
    comparison_behind_a_branch();
}

/// Arithmetic on RAX and RDX in any width, with a register or an immediate.
fn setter(rng: &mut Random) -> Vec<u8> {
    let mut code = Vec::new();
    let width = rng.next() & 3;
    match width {
        1 => code.push(0x66),
        3 => code.push(0x48),
        _ => {}
    }
    let wide = u8::from(width != 0);
    let register = (rng.next() & 1) as u8 * 2;
    match rng.next() % 4 {
        0 => {
            // ADD, OR, ADC, SBB, AND, SUB, XOR and CMP.
            let source = (rng.next() & 1) as u8 * 2;
            let op = (rng.next() & 7) as u8 * 8;
            code.extend([op | wide, 0xc0 | source << 3 | register]);
        }
        1 => {
            let source = (rng.next() & 1) as u8 * 2;
            code.extend([0x84 | wide, 0xc0 | source << 3 | register]); // TEST
        }
        2 => {
            let op = (rng.next() & 7) as u8 * 8;
            code.extend([0x82 | wide, 0xc0 | op | register, rng.next() as u8]);
            if wide == 0 {
                let at = code.len() - 3;
                code[at] = 0x80;
            }
        }
        _ => {
            let decrement = (rng.next() & 1) as u8 * 8;
            code.extend([0xfe | wide, 0xc0 | decrement | register]);
        }
    }
    code
}

/// Where a loop changes the operands of the arithmetic at its end.
#[derive(Clone, Copy, PartialEq)]
enum Change {
    Never,
    /// Before the instruction that faults.
    First,
    /// Between the arithmetic and the way back.
    Last,
}

/// LEA RAX,[RAX+17]; LEA RDX,[RDX+35]
const CHANGE: [u8; 8] = [0x48, 0x8d, 0x40, 17, 0x48, 0x8d, 0x52, 35];

fn changed(r: &mut [u64; 32]) {
    r[0] = r[0].wrapping_add(17);
    r[2] = r[2].wrapping_add(35);
}

/// The first round ends with the arithmetic and the second one faults at
/// its load, where the flags have to be those of the arithmetic alone. They
/// have to be the same on the way out of the loop.
fn flags_behind_a_loop() {
    for change in [Change::Never, Change::First, Change::Last] {
        flags_behind(change);
    }
}

fn flags_behind(change: Change) {
    if HOST != Arch::Arm {
        return;
    }
    let mut rng = Random(SEED ^ 0x1009);
    let sentinel = u64::from_le_bytes([SENTINEL; 8]);
    let mut faults = 0;
    for n in 0..SETTERS {
        let mut c = crate::integer::sample(Arch::X86, &mut rng);
        if n % 4 == 0 {
            c.before.r[2] = c.before.r[0];
        }
        c.before.r[1] = 2;
        c.before.r[3] = (PAGE / 8 - 1) as u64;
        let arithmetic = setter(&mut rng);
        let mut alone = crate::integer::sample(Arch::X86, &mut rng);
        alone.before = c.before.clone();
        if change == Change::First {
            changed(&mut alone.before.r);
        }
        // The carry that the instruction may read comes from the comparison.
        alone.bytes = [&[0x4c, 0x39, 0xc8][..], &arithmetic].concat();
        let expected = alone.execute(false).0;
        let condition = (0..16u8).find(|cc| cc & 14 != 10 && taken(*cc, &expected.flags));
        let condition = condition.unwrap();
        for (leave, jump) in [
            (false, 0x70 | condition),
            (false, 0xeb),
            (true, 0x71 ^ condition),
        ] {
            let head: &[u8] = if change == Change::First {
                &CHANGE
            } else {
                &[]
            };
            let tail: &[u8] = if change == Change::Last { &CHANGE } else { &[] };
            c.bytes = head.to_vec();
            c.bytes.extend([
                0x48,
                0x8b,
                0x3c,
                0xde, // MOV RDI,[RSI+8*RBX]
                0x4c,
                0x39,
                0xc8, // CMP RAX,R9
                0x48,
                0x8d,
                0x5b,
                1, // LEA RBX,[RBX+1]
                0x48,
                0x8d,
                0x49,
                0xff, // LEA RCX,[RCX-1]
                0xe3, // JRCXZ out
                (arithmetic.len() + tail.len() + 2) as u8,
            ]);
            c.bytes.extend(&arithmetic);
            c.bytes.extend(tail);
            let back = -(c.bytes.len() as i64 + 2);
            c.bytes.extend([jump, back as u8]);
            for private_memory in [false, true] {
                let features = translate::Features {
                    private_memory,
                    ..host::features()
                };
                let mut snapshot = State::default();
                // Only a fault opens the page again.
                if !leave {
                    protect(&mut snapshot);
                }
                let (after, _) = c.linked_with(features);
                if leave {
                    let mut last = expected.clone();
                    last.r[1] = 1;
                    last.r[3] += 1;
                    last.r[7] = after.r[7];
                    if change == Change::Last {
                        changed(&mut last.r);
                    }
                    last.pc = c.bytes.len() as u64;
                    assert_eq!(after, last, "{:02x?}", c.bytes);
                    continue;
                }
                completed(8, [sentinel; 2]);
                faults += 1;
                let mut middle = expected.clone();
                middle.pc = head.len() as u64;
                if change != Change::Never {
                    changed(&mut middle.r);
                }
                middle.r[1] = 1;
                middle.r[3] += 1;
                middle.r[7] = snapshot.r[7];
                assert_eq!(snapshot, middle, "{:02x?}", c.bytes);
                assert_eq!(after.r[1], 0);
                assert_eq!(after.r[7], sentinel);
            }
        }
    }
    assert_eq!(faults, 4 * SETTERS);
    fault::install().unwrap();
}

/// Whether Jcc jumps with these CF, ZF, SF and OF. Not for parity.
fn taken(cc: u8, flags: &[u64]) -> bool {
    let [c, z, s, o] = [0, 1, 2, 3].map(|n| flags[n] != 0);
    let positive = match cc >> 1 {
        0 => o,
        1 => c,
        2 => z,
        3 => c || z,
        4 => s,
        6 => s != o,
        _ => z || s != o,
    };
    positive != (cc & 1 != 0)
}

/// REP MOVS of elements with 1 << `shift` bytes.
fn repeated_move(shift: u32) -> Vec<u8> {
    match shift {
        0 => vec![0xf3, 0xa4],
        1 => vec![0x66, 0xf3, 0xa5],
        2 => vec![0xf3, 0xa5],
        _ => vec![0xf3, 0x48, 0xa5],
    }
}

/// A repeated move stops with the registers at the element that faults,
/// whether the groups before it had 64 bytes or 16.
fn move_faults() {
    if HOST != Arch::Arm {
        return;
    }
    let mut rng = Random(SEED ^ 0x6e5);
    let mut faults = 0;
    for shift in 0..4u32 {
        let size = 1u64 << shift;
        for before in [16u64, 48, 64, 72, 112, 128, 192, 248, 256, 1000, 1024] {
            for other in [0u64, 8, 16, 48, 64, 72] {
                for fault_at_source in [false, true] {
                    let mut c = crate::integer::sample(Arch::X86, &mut rng);
                    let guarded = GUARD as u64 - before;
                    let free = DATA as u64 + other;
                    let (source, target) = if fault_at_source {
                        (guarded, free)
                    } else {
                        (free, guarded)
                    };
                    c.before.r[1] = (before + 160) >> shift;
                    c.before.r[6] = source;
                    c.before.r[7] = target;
                    c.before.flags[6] = 0;
                    c.bytes = repeated_move(shift);
                    let mut snapshot = State::default();
                    protect(&mut snapshot);
                    let (after, _) = c.linked_with(translate::Features {
                        private_memory: true,
                        ..host::features()
                    });
                    assert!(FAULTED.load(Ordering::Acquire));
                    faults += 1;
                    let mut expected = c.before;
                    expected.r[1] -= before / size;
                    expected.r[6] += before;
                    expected.r[7] += before;
                    assert_eq!(snapshot, expected, "{size} {before} {other}");
                    assert_eq!(after.r[1], 0);
                }
            }
        }
    }
    assert_eq!(faults, 4 * 11 * 6 * 2);
    fault::install().unwrap();
}

/// A forward move onto itself repeats the bytes before its target.
fn moves_onto_themselves() {
    if HOST != Arch::Arm {
        return;
    }
    const START: usize = 128;
    const BYTES: usize = 640;
    let mut rng = Random(SEED ^ 0xa4);
    for shift in 0..4u32 {
        let size = 1usize << shift;
        for distance in 0..=80usize {
            let mut page: Vec<u8> = (0..PAGE).map(|_| rng.next() as u8).collect();
            // SAFETY: The page is private and no guest is active.
            unsafe { ptr::copy_nonoverlapping(page.as_ptr(), DATA as *mut u8, PAGE) };
            let mut c = crate::integer::sample(Arch::X86, &mut rng);
            c.memory = std::array::from_fn(|n| {
                u64::from_le_bytes(page[n * 8..n * 8 + 8].try_into().unwrap())
            });
            c.before.r[1] = (BYTES >> shift) as u64;
            c.before.r[6] = (DATA + START) as u64;
            c.before.r[7] = (DATA + START + distance) as u64;
            c.before.flags[6] = 0;
            c.bytes = repeated_move(shift);
            c.linked_with(translate::Features {
                private_memory: true,
                ..host::features()
            });
            for at in (START..START + BYTES).step_by(size) {
                page.copy_within(at..at + size, at + distance);
            }
            let mut after = vec![0u8; PAGE];
            // SAFETY: The guest has returned and the page is readable.
            unsafe { ptr::copy_nonoverlapping(DATA as *const u8, after.as_mut_ptr(), PAGE) };
            assert!(after == page, "{size} bytes over {distance}");
        }
    }
}

const DOUBLES: [u64; 10] = [
    0,
    1 << 63,
    0x3ff0000000000000,
    0xc008000000000000,
    0x0010000000000000,
    0x0000000000000001,
    0x7fefffffffffffff,
    0x7ff0000000000000,
    0x7ff8000000000000,
    0x7ff0000000000001,
];
const SINGLES: [u64; 10] = [
    0,
    1 << 31,
    0x3f800000,
    0xc0400000,
    0x00800000,
    1,
    0x7f7fffff,
    0x7f800000,
    0x7fc00000,
    0x7f800001,
];

/// A comparison and a branch of which one side changes the flags and the
/// other side faults, with and without arithmetic that makes the two sides
/// one run. The fault finds the flags of the comparison.
fn comparison_behind_a_branch() {
    if HOST != Arch::Arm {
        return;
    }
    // ADDSD XMM2,XMM3; MULSD XMM3,XMM2; SUBSD XMM4,XMM2
    const RUN: [u8; 12] = [
        0xf2, 0x0f, 0x58, 0xd3, 0xf2, 0x0f, 0x59, 0xda, 0xf2, 0x0f, 0x5c, 0xe2,
    ];
    const LOAD: [u8; 4] = [0x48, 0x8b, 0x3c, 0xde]; // MOV RDI,[RSI+8*RBX]
    let mut rng = Random(SEED ^ 0xf10a7);
    let sentinel = u64::from_le_bytes([SENTINEL; 8]);
    // Every pair of values, and every mix of the rest, in some of its cases.
    let cases = (0..100 * 32).step_by(3);
    let (count, mut met) = (cases.len(), 0);
    for n in cases {
        let [double, signaling, run, zeros, taken] = [0, 1, 2, 3, 4].map(|bit| n >> bit & 1 == 0);
        let pair = n / 32;
        let condition = 0x72 | (rng.next() & 5) as u8; // JB, JAE, JBE or JA
        let mut c = crate::integer::sample(Arch::X86, &mut rng);
        c.before.r[3] = (PAGE / 8) as u64;
        let values = if double { DOUBLES } else { SINGLES };
        c.before.v[0][0] = values[pair / 10];
        c.before.v[1][0] = values[pair % 10];
        for (register, value) in [(2, 1.5f64), (3, -2.25), (4, 3.0)] {
            c.before.v[register] = [value.to_bits(), rng.next() * (pair as u64 % 2)];
        }
        c.before.mxcsr.0 = 0x1f80 | if zeros { 1 << 6 } else { 0 };
        let run = if run { &RUN[..] } else { &[] };
        let mut compare = run.to_vec();
        if double {
            compare.push(0x66);
        }
        compare.extend([0x0f, 0x2e | u8::from(signaling), 0xc1]);
        // CMP EDX,EDX; JNE next; XOR EDX,EDX
        let dead = [run, &[0x39, 0xd2, 0x75, 0, 0x31, 0xd2]].concat();
        let (first, second) = if taken {
            (&dead[..], &LOAD[..])
        } else {
            (&LOAD[..], &dead[..])
        };
        c.bytes = compare.clone();
        c.bytes.extend([condition, first.len() as u8 + 2]);
        let load = c.bytes.len() + if taken { first.len() + 2 } else { 0 };
        c.bytes.extend(first);
        c.bytes.extend([0xeb, second.len() as u8]);
        c.bytes.extend(second);

        let mut alone = crate::integer::sample(Arch::X86, &mut rng);
        alone.before = c.before.clone();
        alone.bytes = compare.clone();
        let mut middle = alone.execute(false).0;
        alone.bytes.extend([run, &[0x31, 0xd2]].concat());
        let mut last = alone.execute(false).0;

        let faults = self::taken(condition & 15, &middle.flags) == taken;
        let mut snapshot = State::default();
        // Only a fault opens the page again.
        if faults {
            protect(&mut snapshot);
        }
        let (after, _) = c.linked_with(host::features());
        if faults {
            assert!(FAULTED.load(Ordering::Acquire), "{:02x?}", c.bytes);
            met += 1;
            middle.pc = load as u64;
            assert_eq!(snapshot, middle, "{:02x?}", c.bytes);
            assert_eq!(after.r[7], sentinel);
        } else {
            last.pc = c.bytes.len() as u64;
            assert_eq!(after, last, "{:02x?}", c.bytes);
        }
    }
    assert!(met > count / 3, "{met} faults in {count} cases");
    fault::install().unwrap();
}
