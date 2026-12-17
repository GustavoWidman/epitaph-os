//! Compare both emitters and the scalar expansion. The reference uses
//! digest order for SHA-1 and the little-endian schedule for SHA-256.

use super::{host, integer::sample, Arch, Random, HOST, SEED};

fn words(pair: [u64; 2]) -> [u32; 4] {
    std::array::from_fn(|i| (pair[i / 2] >> ((i % 2) * 32)) as u32)
}

pub(super) fn check() {
    let mut rng = Random(SEED ^ 0x5a1);
    chains(&mut rng);
    for op in 0xc8..=0xce {
        for n in 0..128 {
            let mut c = sample(Arch::X86, &mut rng);
            let dst = (rng.next() & 3) as usize;
            let src = [Some(0), Some(dst), Some((dst + 1) % 4), None][n % 4];
            let rhs = src.map_or([c.memory[0], c.memory[1]], |i| c.before.v[i]);
            let control = rng.next() as u8;
            let modrm = src.map_or(6, |i| 0xc0 | i as u8) | (dst as u8) << 3;
            c.bytes = if op == 0xce {
                vec![0x0f, 0x3a, 0xcc, modrm, control]
            } else {
                vec![0x0f, 0x38, op, modrm]
            };
            let mut expected = c.before.clone();
            let x = words(c.before.v[dst]);
            let y = words(rhs);
            let result = if matches!(op, 0xc8..=0xca | 0xce) {
                sha1(op, control, x, y)
            } else {
                sha256(op, x, y, words(c.before.v[0]))
            };
            for (slot, pair) in expected.v[dst].iter_mut().zip(result.as_chunks::<2>().0) {
                *slot = u64::from(pair[0]) | (u64::from(pair[1]) << 32);
            }
            expected.pc = c.bytes.len() as u64;
            let actual = c.execute(false);
            assert_eq!(actual, (expected, c.memory), "{:02x?}", c.bytes);
            let mut features = host::features();
            if features.sha {
                features.sha = false;
                assert_eq!(actual, c.linked_with(features));
                if HOST == Arch::X86 {
                    assert_eq!(actual, c.execute(true));
                }
            }
        }
    }
}

fn sha1(op: u8, control: u8, mut x: [u32; 4], mut y: [u32; 4]) -> [u32; 4] {
    x.reverse();
    y.reverse();
    match op {
        0xc8 => {
            y[0] = y[0].wrapping_add(x[0].rotate_left(30));
            x = y;
        }
        0xc9 => {
            let w = [x, y].concat();
            x = std::array::from_fn(|i| w[i] ^ w[i + 2]);
        }
        0xca => {
            for i in 0..4 {
                let next = if i == 3 { x[0] } else { y[i + 1] };
                x[i] = (x[i] ^ next).rotate_left(1);
            }
        }
        _ => {
            let mut e = 0;
            for word in y {
                let [a, b, c, d] = x;
                let (f, k) = match control & 3 {
                    0 => ((b & c) | (!b & d), 0x5a827999u32),
                    1 => (b ^ c ^ d, 0x6ed9eba1),
                    2 => ((b & c) | (c & d) | (b & d), 0x8f1bbcdc),
                    _ => (b ^ c ^ d, 0xca62c1d6),
                };
                let next = [a.rotate_left(5), f, e, word, k]
                    .into_iter()
                    .fold(0, u32::wrapping_add);
                x = [next, a, b.rotate_left(30), c];
                e = d;
            }
        }
    }
    x.reverse();
    x
}

fn sha256(op: u8, mut x: [u32; 4], y: [u32; 4], wk: [u32; 4]) -> [u32; 4] {
    if op == 0xcc {
        let w = [x, y].concat();
        for i in 0..4 {
            let v = w[i + 1];
            x[i] = x[i].wrapping_add(v.rotate_right(7) ^ v.rotate_right(18) ^ (v >> 3));
        }
    } else if op == 0xcd {
        for i in 0..4 {
            let v = if i < 2 { y[i + 2] } else { x[i - 2] };
            x[i] = x[i].wrapping_add(v.rotate_right(17) ^ v.rotate_right(19) ^ (v >> 10));
        }
    } else {
        let mut state = [y[3], y[2], x[3], x[2], y[1], y[0], x[1], x[0]];
        for word in &wk[..2] {
            let [a, b, c, d, e, f, g, h] = state;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t = h
                .wrapping_add(s1)
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(*word);
            let u = s0.wrapping_add((a & b) ^ (b & c) ^ (a & c));
            state = [t.wrapping_add(u), a, b, c, d.wrapping_add(t), e, f, g];
        }
        x = [state[5], state[4], state[1], state[0]];
    }
    x
}

fn chains(rng: &mut Random) {
    for n in 0..96 {
        let mut c = sample(Arch::X86, rng);
        let x = 1 + rng.next() as u8 % 6;
        let y = x + 1;
        let round = |a: u8, b: u8| [0x0f, 0x38, 0xcb, 0xc0 | a << 3 | b];
        for _ in 0..3 {
            c.bytes.extend(round(x, y));
            // A schedule operation can clobber the message or either
            // state register. A different shuffle can change round three.
            let dst = match n % 6 {
                0 => x,
                1 => y,
                2 => 0,
                _ => (y % 7) + 1,
            };
            c.bytes.extend([0x0f, 0x38, 0xcd, 0xc0 | dst << 3 | y]);
            let control = if n % 6 == 3 {
                rng.next() as u8
            } else if n % 2 == 0 {
                0x0e
            } else {
                0x4e
            };
            c.bytes.extend([0x66, 0x0f, 0x70, 0xc0, control]);
            c.bytes.extend(round(y, x));
            c.bytes.extend([0x66, 0x0f, 0xfe, 0x06]);
        }
        let actual = c.execute(false);
        let mut fallback = host::features();
        if fallback.sha {
            fallback.sha = false;
            assert_eq!(actual, c.linked_with(fallback), "{:02x?}", c.bytes);
            if HOST == Arch::X86 {
                assert_eq!(actual, c.execute(true));
            }
        }
    }
}
