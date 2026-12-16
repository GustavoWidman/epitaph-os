//! Independent byte and polynomial references also run on machines
//! where the native instruction would trap.

use super::{integer::sample, Arch, Random, SEED};

pub(super) fn check() {
    super::program::shift_faults();
    byte_swaps(&mut Random(SEED ^ 0x5ac0));
    movbe(&mut Random(SEED ^ 0xf038));
    float_branches(&mut Random(SEED ^ 0x2e2f));
    carryless(&mut Random(SEED ^ 0x443a));
}

fn movbe(rng: &mut Random) {
    for bytes in [2, 4, 8] {
        for store in [false, true] {
            for offset in [0, 1, 7, 16, 41, 56] {
                let mut c = sample(Arch::X86, rng);
                let r = rng.next() as usize % 4;
                match bytes {
                    2 => c.bytes.push(0x66),
                    8 => c.bytes.push(0x48),
                    _ => {}
                }
                c.bytes.extend([
                    0x0f,
                    0x38,
                    0xf0 | u8::from(store),
                    0x46 | (r as u8) << 3,
                    offset as u8,
                ]);
                let mut state = c.before.clone();
                state.pc = c.bytes.len() as u64;
                let mut data = c.memory.map(u64::to_le_bytes).concat();
                let mut reg = state.r[r].to_le_bytes();
                let mem = &mut data[offset..offset + bytes];
                if store {
                    mem.copy_from_slice(&reg[..bytes]);
                    mem.reverse();
                } else {
                    if bytes == 4 {
                        reg.fill(0);
                    }
                    reg[..bytes].copy_from_slice(mem);
                    reg[..bytes].reverse();
                    state.r[r] = u64::from_le_bytes(reg);
                }
                let actual = c.execute(false);
                assert_eq!(actual.0, state);
                assert_eq!(actual.1.map(u64::to_le_bytes).concat(), data);
                #[cfg(target_arch = "x86_64")]
                if std::arch::is_x86_feature_detected!("movbe") {
                    assert_eq!(actual, c.execute(true));
                }
            }
        }
    }
}

fn carryless(rng: &mut Random) {
    for select in [0u8, 1, 0x10, 0x11] {
        for source in [0xc0, 0xc1, 0x06] {
            for iteration in 0..8 {
                let mut c = sample(Arch::X86, rng);
                let control = select | (rng.next() as u8 & !0x11);
                c.bytes = vec![0x66, 0x0f, 0x3a, 0x44, source, control];
                if iteration == 0 {
                    // Exercise the largest possible coefficient.
                    c.before.v[0] = [u64::MAX; 2];
                    c.before.v[1] = [u64::MAX; 2];
                    c.memory.fill(u64::MAX);
                }
                let lhs = c.before.v[0][usize::from(select & 1)];
                let index = usize::from(select >> 4);
                let rhs = if source == 6 {
                    c.memory[index]
                } else {
                    c.before.v[usize::from(source & 1)][index]
                };
                let mut product = 0u128;
                for bit in 0..64 {
                    if lhs & (1 << bit) != 0 {
                        product ^= u128::from(rhs) << bit;
                    }
                }
                let mut expected = c.before.clone();
                expected.v[0] = [product as u64, (product >> 64) as u64];
                expected.pc = c.bytes.len() as u64;
                let result = c.execute(false);
                assert_eq!(result, (expected, c.memory));
                let mut features = super::host::features();
                if features.carryless {
                    features.carryless = false;
                    assert_eq!(result, c.linked_with(features));
                    #[cfg(target_arch = "x86_64")]
                    assert_eq!(result, c.execute(true));
                }
            }
        }
    }
}

fn float_branches(rng: &mut Random) {
    for wide in [false, true] {
        for op in [0x2e, 0x2f] {
            for code in [2, 3, 6, 7] {
                for (x, y) in [
                    (0., -0.),
                    (-1., 0.),
                    (1., 0.),
                    (f64::NAN, 1.),
                    (1., f64::NAN),
                ] {
                    let mut c = sample(Arch::X86, rng);
                    let bits = |n: f64| {
                        if wide {
                            n.to_bits()
                        } else {
                            u64::from((n as f32).to_bits())
                        }
                    };
                    c.before.v[0][0] = bits(x);
                    c.before.v[1][0] = bits(y);
                    if wide {
                        c.bytes.push(0x66);
                    }
                    // Skip MOV EAX,1 on a taken branch. Both paths
                    // then kill every comparison flag with CMP ECX,ECX.
                    c.bytes
                        .extend([0x0f, op, 0xc1, 0x70 | code, 5, 0xb8, 1, 0, 0, 0, 0x39, 0xc9]);
                    let actual = c.linked();
                    if super::HOST == Arch::X86 {
                        assert_eq!(actual, c.execute(true));
                    }
                    let taken = match code {
                        2 => x < y || x.is_nan() || y.is_nan(),
                        3 => x >= y,
                        6 => x <= y || x.is_nan() || y.is_nan(),
                        _ => x > y,
                    };
                    let mut state = c.before.clone();
                    state.pc = c.bytes.len() as u64;
                    if !taken {
                        state.r[0] = 1;
                    }
                    state.flags[..6].copy_from_slice(&[0, 1, 0, 0, 1, 0]);
                    assert_eq!(actual, (state, c.memory));
                }
            }
        }
    }
}

fn byte_swaps(rng: &mut Random) {
    for arch in [Arch::X86, Arch::Arm] {
        for wide in [false, true] {
            for _ in 0..32 {
                let mut c = sample(arch, rng);
                let src = 1 + rng.next() as usize % 3;
                let dst = if arch == Arch::X86 {
                    if wide {
                        c.bytes.push(0x48);
                    }
                    c.bytes.extend([0x0f, 0xc8 | src as u8]);
                    src
                } else {
                    let dst = 1 + rng.next() as usize % 3;
                    let rev = if wide { 0xdac00c00 } else { 0x5ac00800 };
                    c.bytes
                        .extend((rev | (src as u32) << 5 | dst as u32).to_le_bytes());
                    dst
                };
                let mut state = c.before.clone();
                state.pc = c.bytes.len() as u64;
                state.r[dst] = if wide {
                    state.r[src].swap_bytes()
                } else {
                    u64::from((state.r[src] as u32).swap_bytes())
                };
                let actual = c.execute(false);
                assert_eq!(actual, (state, c.memory));
                if super::HOST == arch {
                    assert_eq!(actual, c.execute(true));
                }
            }
        }
    }
}
