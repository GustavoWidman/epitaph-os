//! Random operand aliases, masks, oversized counts and memory sources.
//! Use a bit-at-a-time oracle independent of the parallel bit network.
use super::{integer::sample, Arch, Case, Random, State, SEED};

fn scatter(data: u64, mut mask: u64, deposit: bool) -> u64 {
    let mut out = 0;
    let mut packed = 1u64;
    while mask != 0 {
        let sparse = mask.isolate_lowest_one();
        let (source, destination) = if deposit {
            (packed, sparse)
        } else {
            (sparse, packed)
        };
        if data & source != 0 {
            out |= destination;
        }
        packed <<= 1;
        mask &= mask - 1;
    }
    out
}

#[derive(Clone, Copy)]
enum Flags {
    Unchanged,
    Result,
    Extract,
    Count,
}

fn compare(c: &Case, mut expected: State, flags: Flags, available: bool) {
    expected.pc = c.bytes.len() as u64;
    let actual = if matches!(flags, Flags::Count) {
        c.linked_with(translate::Features {
            guest_bit_counts: true,
            ..super::host::features()
        })
    } else {
        c.execute(false)
    };
    assert_eq!(actual, (expected.clone(), c.memory), "{:02x?}", c.bytes);
    if available {
        let (mut native, data) = c.execute(true);
        // The CPU does not define AF or PF for these flag writers.
        // BEXTR also leaves SF undefined, and counts leave SF and OF.
        if !matches!(flags, Flags::Unchanged) {
            native.flags[4..6].copy_from_slice(&expected.flags[4..6]);
            if matches!(flags, Flags::Extract | Flags::Count) {
                native.flags[2] = expected.flags[2];
            }
            if matches!(flags, Flags::Count) {
                native.flags[3] = expected.flags[3];
            }
        }
        assert_eq!((native, data), actual, "{:02x?}", c.bytes);
    }
}

pub(super) fn check() {
    #[cfg(target_arch = "x86_64")]
    let [bmi1, bmi2, lzcnt] = [
        std::arch::is_x86_feature_detected!("bmi1"),
        std::arch::is_x86_feature_detected!("bmi2"),
        std::arch::is_x86_feature_detected!("lzcnt"),
    ];
    #[cfg(not(target_arch = "x86_64"))]
    let [bmi1, bmi2, lzcnt] = [false; 3];
    let mut rng = Random(SEED ^ 0xb812);
    for bits in [32, 64] {
        let mask = u64::MAX >> (64 - bits);
        for (op, p, group) in [
            (0xf2, 0, 0),
            (0xf3, 0, 1),
            (0xf3, 0, 2),
            (0xf3, 0, 3),
            (0xf7, 0, 0),
            (0xf5, 0, 0),
            (0xf5, 2, 0),
            (0xf5, 3, 0),
            (0xf6, 3, 0),
            (0xf7, 1, 0),
            (0xf7, 2, 0),
            (0xf7, 3, 0),
            (0xf0, 3, 0),
        ] {
            for n in 0..48 {
                let mut c = sample(Arch::X86, &mut rng);
                let r = if group != 0 {
                    group
                } else {
                    rng.next() as usize & 3
                };
                let v = if op == 0xf0 {
                    0
                } else {
                    rng.next() as usize & 3
                };
                let src = rng.next() as usize & 3;
                let input = match n / 2 {
                    0 => 0,
                    1 => mask,
                    2 => 1,
                    3 => 1 << (bits - 1),
                    _ => rng.next(),
                };
                let mem = n % 2 == 0;
                if mem {
                    c.memory[0] = input;
                } else {
                    c.before.r[src] = input;
                }
                if op == 0xf7 || (op == 0xf5 && p == 0) {
                    c.before.r[v] = match n / 2 {
                        0 => 0,
                        1 => bits,
                        2 => bits - 1,
                        3 => bits + 1,
                        4 => 0xff01,
                        _ => rng.next(),
                    };
                }
                let x = if mem { c.memory[0] } else { c.before.r[src] } & mask;
                let y = c.before.r[v] & mask;
                let mut expected = c.before.clone();
                let rm = if mem { 6 } else { 0xc0 | src as u8 };
                let control = ((bits == 64) as u8) << 7 | ((!v as u8 & 15) << 3) | p;
                c.bytes.extend([
                    0xc4,
                    if op == 0xf0 { 0xe3 } else { 0xe2 },
                    control,
                    op,
                    rm | (r as u8) << 3,
                ]);
                let mut carry = false;
                let count = (y & (bits - 1)) as u32;
                let mut dst = r;
                let result = match (op, p) {
                    (0xf2, _) => !y & x,
                    (0xf3, _) => {
                        dst = v;
                        carry = (x == 0) ^ (group == 3);
                        match group {
                            1 => x & x.wrapping_sub(1),
                            2 => x ^ x.wrapping_sub(1),
                            _ => x.isolate_lowest_one(),
                        }
                    }
                    (0xf5, 0) => {
                        let n = y as u8 as u32;
                        carry = u64::from(n) >= bits;
                        if carry {
                            x
                        } else {
                            x & ((1u64 << n) - 1)
                        }
                    }
                    (0xf5, _) => scatter(y, x, p == 3),
                    (0xf6, _) => {
                        let product = u128::from(x) * u128::from(c.before.r[2] & mask);
                        expected.r[v] = product as u64 & mask;
                        (product >> bits) as u64
                    }
                    (0xf7, 0) => {
                        let start = y as u8 as u32;
                        let len = (y >> 8) as u8 as u32;
                        x.checked_shr(start).unwrap_or(0)
                            & 1u64.checked_shl(len).unwrap_or(0).wrapping_sub(1)
                    }
                    (0xf7, 1) => x << count,
                    (0xf7, 2) if bits == 32 => ((x as i32) >> count) as u64,
                    (0xf7, 2) => ((x as i64) >> count) as u64,
                    (0xf7, 3) => x >> count,
                    _ => {
                        let n = rng.next() as u8;
                        c.bytes.push(n);
                        if bits == 32 {
                            u64::from((x as u32).rotate_right(n.into()))
                        } else {
                            x.rotate_right(n.into())
                        }
                    }
                } & mask;
                expected.r[dst] = result;
                let flags = if p == 0 {
                    expected.flags[..4].copy_from_slice(&[
                        u64::from(carry),
                        u64::from(result == 0),
                        result >> (bits - 1),
                        0,
                    ]);
                    if op == 0xf7 {
                        Flags::Extract
                    } else {
                        Flags::Result
                    }
                } else {
                    Flags::Unchanged
                };
                compare(
                    &c,
                    expected,
                    flags,
                    if p == 0 && op != 0xf5 { bmi1 } else { bmi2 },
                );
            }
        }
    }
    for bits in [16, 32, 64] {
        for leading in [false, true] {
            for n in 0..48 {
                let mut c = sample(Arch::X86, &mut rng);
                if bits == 16 {
                    c.bytes.push(0x66);
                }
                c.bytes.push(0xf3);
                if bits == 64 {
                    c.bytes.push(0x48);
                }
                c.bytes.extend([
                    0x0f,
                    if leading { 0xbd } else { 0xbc },
                    if n % 2 == 0 { 0xc1 } else { 6 },
                ]);
                let x = if n < 2 { 0 } else { rng.next() >> (64 - bits) };
                c.before.r[1] = x;
                c.memory[0] = x;
                let mut expected = c.before.clone();
                let count = if leading {
                    x.leading_zeros() - (64 - bits)
                } else {
                    x.trailing_zeros().min(bits)
                };
                let high = if bits == 16 {
                    expected.r[0] & !0xffff
                } else {
                    0
                };
                expected.r[0] = high | u64::from(count);
                expected.flags[0] = u64::from(x == 0);
                expected.flags[1] = u64::from(count == 0);
                compare(
                    &c,
                    expected,
                    Flags::Count,
                    if leading { lzcnt } else { bmi1 },
                );
            }
        }
    }
}
