//! A slice-based reference for the four SSE4.2 string instructions.
//! Truncate first so the aggregation code only sees valid elements.

use super::{integer::sample, Arch, Random, SEED};

fn unpack(bytes: &[u8], control: u8, length: Option<u64>) -> Vec<i32> {
    let mut values = Vec::new();
    for b in bytes.chunks_exact(1 << (control & 1)) {
        let value = match control & 3 {
            0 => i32::from(b[0]),
            1 => i32::from(u16::from_le_bytes([b[0], b[1]])),
            2 => i32::from(b[0] as i8),
            _ => i32::from(i16::from_le_bytes([b[0], b[1]])),
        };
        if length.map_or(value == 0, |len| values.len() as u64 >= len) {
            break;
        }
        values.push(value);
    }
    values
}

fn matches(x: &[i32], y: &[i32], control: u8, count: usize) -> u64 {
    let mut mask = 0;
    for j in 0..count {
        let found = match (control >> 2) & 3 {
            0 => y.get(j).is_some_and(|b| x.contains(b)),
            1 => y.get(j).is_some_and(|b| {
                x.as_chunks::<2>()
                    .0
                    .iter()
                    .any(|p| (p[0]..=p[1]).contains(b))
            }),
            2 => x.get(j) == y.get(j),
            _ => {
                let prefix = &x[..x.len().min(count - j)];
                prefix.is_empty() || y.get(j..).is_some_and(|s| s.starts_with(prefix))
            }
        };
        let invert = control & 16 != 0 && (control & 32 == 0 || j < y.len());
        mask |= u64::from(found ^ invert) << j;
    }
    mask
}

pub(super) fn check() {
    let mut rng = Random(SEED ^ 0x631e);
    for op in 0x60..=0x63 {
        for control in 0..128u8 {
            let mut c = sample(Arch::X86, &mut rng);
            let wide = rng.next() & 1 != 0;
            let word = control & 1 != 0;
            let count = if word { 8 } else { 16 };
            let offset = rng.next() as usize % 49;
            let mem = rng.next() & 1 != 0;
            let src = rng.next() as u8 & 3;
            let dst = rng.next() as u8 & 3;
            let mut bytes = c.memory.map(u64::to_le_bytes).concat();
            for value in &mut c.before.v[..4] {
                for half in value {
                    // Include terminators, repeated elements, and
                    // negative bytes or words in a small alphabet.
                    *half = rng.next() & 0x8383_8383_8383_8383;
                    if word {
                        *half &= 0x8003_8003_8003_8003;
                    }
                }
            }
            if mem && rng.next() & 1 != 0 {
                bytes[offset..offset + 16]
                    .copy_from_slice(&c.before.v[src as usize].map(u64::to_le_bytes).concat());
                for (word, b) in c.memory.iter_mut().zip(bytes.as_chunks::<8>().0) {
                    *word = u64::from_le_bytes(*b);
                }
            }
            for reg in [0, 2] {
                let n = [
                    0,
                    1,
                    -1,
                    7,
                    -8,
                    15,
                    16,
                    17,
                    if wide { i64::MIN } else { i64::from(i32::MIN) },
                    rng.next() as i64,
                ];
                let length = n[rng.next() as usize % n.len()] as u64;
                c.before.r[reg] = if wide {
                    length
                } else {
                    (rng.next() << 32) | (length & 0xffff_ffff)
                };
            }
            c.bytes.push(0x66);
            if wide {
                c.bytes.push(0x48);
            }
            c.bytes.extend([0x0f, 0x3a, op]);
            if mem {
                c.bytes.extend([0x46 | dst << 3, offset as u8]);
            } else {
                c.bytes.push(0xc0 | dst << 3 | src);
            }
            c.bytes.push(control | (rng.next() as u8 & 0x80));
            let length = |r: usize| {
                (op & 2 == 0).then(|| {
                    let n = c.before.r[r];
                    if wide {
                        (n as i64).unsigned_abs()
                    } else {
                        u64::from((n as i32).unsigned_abs())
                    }
                })
            };
            let vector = |reg: u8| c.before.v[reg as usize].map(u64::to_le_bytes).concat();
            let x = unpack(&vector(dst), control, length(0));
            let y = if mem {
                unpack(&bytes[offset..offset + 16], control, length(2))
            } else {
                unpack(&vector(src), control, length(2))
            };
            let mask = matches(&x, &y, control, count);
            let mut state = c.before.clone();
            state.pc = c.bytes.len() as u64;
            state.flags[..6].copy_from_slice(&[
                u64::from(mask != 0),
                u64::from(y.len() < count),
                u64::from(x.len() < count),
                mask & 1,
                0,
                0,
            ]);
            if op & 1 != 0 {
                state.r[1] = if mask == 0 {
                    count as u64
                } else if control & 64 == 0 {
                    u64::from(mask.trailing_zeros())
                } else {
                    u64::from(63 - mask.leading_zeros())
                };
            } else if control & 64 == 0 {
                state.v[0] = [mask, 0];
            } else {
                let lanes: [u8; 16] = std::array::from_fn(|i| {
                    if mask & (1 << (i * count / 16)) == 0 {
                        0
                    } else {
                        255
                    }
                });
                state.v[0] =
                    [0, 8].map(|i| u64::from_le_bytes(lanes[i..i + 8].try_into().unwrap()));
            }
            let actual = c.execute(false);
            assert_eq!(actual, (state, c.memory), "{:02x?}", c.bytes);
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("sse4.2") {
                // TCG reports an empty prefix for i64::MIN. Compare
                // the same saturated prefix on the CPU. The independent
                // check above always uses the original register bits.
                let mut expected = actual;
                if op & 2 == 0 {
                    for r in [0, 2] {
                        let n = c.before.r[r];
                        if (wide && n as i64 == i64::MIN) || (!wide && n as i32 == i32::MIN) {
                            c.before.r[r] = count as u64;
                            expected.0.r[r] = count as u64;
                        }
                    }
                }
                assert_eq!(expected, c.execute(true), "{:02x?}", c.bytes);
            }
        }
    }
}
