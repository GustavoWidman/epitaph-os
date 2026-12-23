//! Faults behind a way back whose flags are not calculated.
use super::*;

const SETTERS: usize = 512;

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
pub(crate) fn flags_behind_a_loop() {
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
