//! Independent byte and polynomial references also run on machines
//! where the native instruction would trap.

use super::{integer::sample, Arch, Random, SEED};

pub(super) fn check() {
    super::mxcsr::check();
    super::bmi::check();
    super::sha::check();
    loop_calls(&mut Random(SEED ^ 0x9400));
    super::program::shift_faults();
    super::program::product_faults();
    super::program::promotions();
    super::program::indirect_links();
    super::program::vector::upper_fault();
    super::program::vector::masked_faults();
    super::program::vector::half_faults();
    super::program::vector::gather_faults();
    super::program::vector::store_faults();
    super::program::vector::fused_faults();
    super::mxcsr::half_precision();
    super::program::string_faults();
    register_shuffles(&mut Random(SEED ^ 0xa16));
    wide_runs(&mut Random(SEED ^ 0x2f0));
    super::program::stack_runs();
    addresses(&mut Random(SEED ^ 0xc5e));
    jump_targets(&mut Random(SEED ^ 0x3a9));
    adjacent_words(&mut Random(SEED ^ 0xabe));
    immediate_comparisons(&mut Random(SEED ^ 0x86));
    streaming_stores(&mut Random(SEED ^ 0x2be7));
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
                    if op == 0x2f && (x.is_nan() || y.is_nan()) {
                        state.mxcsr.0 |= 1;
                    }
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

fn loop_calls(rng: &mut Random) {
    use super::{dispatch::Cache, host, memory::Arena, HOST};
    use translate::{unit, Exit, State};
    for call in [0x94000003, 0xd63f0040] {
        // X4 is hot in the loop. Its callee must see the accumulated
        // value and its update must reach the return continuation.
        let words = [
            0x91000484u32, // ADD X4,X4,#1
            0xf1000421,    // SUBS X1,X1,#1
            0x54ffffc1,    // B.NE start
            call,          // BL 24 or BLR X2
            0xaa0403e0,    // MOV X0,X4
            0xd4000001,    // SVC #0
            0x91001c84,    // ADD X4,X4,#7
            0xd65f03c0,    // RET
        ];
        let bytes = words.map(u32::to_le_bytes).concat();
        let mut cache = Cache::default();
        for pc in [0, 16, 24] {
            let u = unit(Arch::Arm, HOST, host::features(), pc, cache.base(), |at| {
                bytes.get(at as usize..)
            })
            .unwrap();
            if pc == 0 && HOST == Arch::X86 {
                assert!(u.locals.contains(&Some(4)));
            }
            cache.insert(pc, u).unwrap();
        }
        assert!(cache.get(24).is_some());
        for n in 1..=32 {
            let mut state = State::default();
            state.r[1] = n;
            state.r[2] = 24;
            state.r[4] = rng.next();
            let result = state.r[4].wrapping_add(n + 7);
            assert_eq!(cache.enter(0, &mut state, &mut Arena::new()), Exit::Trap);
            assert_eq!(state.r[0], result);
            assert_eq!(state.r[4], result);
            assert_eq!(state.r[1], 0);
            assert_eq!(state.r[30], 16);
            assert_eq!(state.pc, 24);
        }
    }
}

fn streaming_stores(rng: &mut Random) {
    for (prefix, op, bytes) in [
        (0, 0x2b, 16),
        (0x66, 0x2b, 16),
        (0x66, 0xe7, 16),
        (0, 0xc3, 4),
        (0x48, 0xc3, 8),
    ] {
        for _ in 0..32 {
            let mut c = sample(Arch::X86, rng);
            let r = rng.next() as u8 & 3;
            let offset = (rng.next() as u8 & 3) * 16;
            if prefix != 0 {
                c.bytes.push(prefix);
            }
            // SFENCE before the wrapper reads the test page.
            c.bytes
                .extend([0x0f, op, 0x46 | r << 3, offset, 0x0f, 0xae, 0xf8]);
            let mut data = c.memory.map(u64::to_le_bytes).concat();
            let src = if bytes == 16 {
                c.before.v[r as usize]
            } else {
                [c.before.r[r as usize], 0]
            };
            data[offset as usize..][..bytes]
                .copy_from_slice(&src.map(u64::to_le_bytes).concat()[..bytes]);
            let actual = c.execute(false);
            assert_eq!(actual.1.map(u64::to_le_bytes).concat(), data);
            if super::HOST == Arch::X86 {
                assert_eq!(actual, c.execute(true));
            }
        }
    }
}

fn addresses(rng: &mut Random) {
    for _ in 0..128 {
        let mut c = sample(Arch::X86, rng);
        c.before.r[0] = rng.next() % 49;
        for dst in 0..4 {
            if dst == 2 {
                c.bytes.extend([0xb8, (rng.next() % 49) as u8, 0, 0, 0]);
            }
            c.bytes.extend([0x0f, 0x10, 0x04 | dst << 3, 0x06]);
        }
        let expected = c.execute(false);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(expected, c.execute(true));
        assert_eq!(
            c.linked_with(translate::Features {
                private_memory: true,
                ..super::host::features()
            }),
            expected
        );
    }
}

fn jump_targets(rng: &mut Random) {
    for r in 0..16 {
        let mut c = sample(Arch::X86, rng);
        if r >= 8 {
            c.bytes.push(0x41);
        }
        c.bytes.extend([0xff, 0xe0 | (r & 7) as u8]);
        let mut expected = c.before.clone();
        expected.pc = expected.r[r];
        assert_eq!(c.linked_with(super::host::features()), (expected, c.memory));
    }
    for index in 0..8 {
        let mut c = sample(Arch::X86, rng);
        c.before.r[0] = index as u64;
        c.bytes.extend([0xff, 0x24, 0xc6]); // JMP [RSI+8*RAX]
        let mut expected = c.before.clone();
        expected.pc = c.memory[index];
        assert_eq!(c.linked_with(super::host::features()), (expected, c.memory));
    }
}

fn adjacent_words(rng: &mut Random) {
    let features = translate::Features {
        private_memory: true,
        ..super::host::features()
    };
    for _ in 0..64 {
        for op in [0x8b, 0x89] {
            let mut c = sample(Arch::X86, rng);
            let shift = (rng.next() % 4) as u8;
            for n in 0..8u8 {
                let reg = (shift + n) % 4;
                c.bytes.extend([0x48, op, 0x46 | reg << 3, n * 8]);
            }
            let reference = c.execute(false);
            #[cfg(target_arch = "x86_64")]
            assert_eq!(reference, c.execute(true));
            assert_eq!(c.linked_with(features), reference);
        }
    }
}

fn immediate_comparisons(rng: &mut Random) {
    for k in 0..=255 {
        let mut c = sample(Arch::X86, rng);
        // Test both register and memory forms with sparse masks.
        c.auxiliary = false; // TEST leaves AF undefined on the CPU.
        for rm in [0xc0, 0x06] {
            c.bytes = vec![0xf6, rm, k];
            let reference = c.execute(false);
            if super::HOST == Arch::X86 {
                assert_eq!(reference, c.execute(true));
            }
        }
        c.auxiliary = true;
        c.bytes = vec![0x3c, k];
        if k % 2 == 1 {
            c.bytes = vec![0x66, 0x3d, k, rng.next() as u8];
        }
        let reference = c.execute(false);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(reference, c.execute(true));
        assert_eq!(c.linked_with(super::host::features()), reference);
    }
}

/// Run past the upper-lane register budget with aliases, alternating
/// VEX lengths, and destinations that are reused after eviction.
fn wide_runs(rng: &mut Random) {
    for _ in 0..128 {
        let mut c = sample(Arch::X86, rng);
        let mut expected = c.before.clone();
        for _ in 0..24 {
            let (d, x, y) = (
                (rng.next() & 15) as usize,
                (rng.next() & 15) as usize,
                (rng.next() & 15) as usize,
            );
            let p = 0xe1 ^ ((d as u8 & 8) << 4) ^ ((y as u8 & 8) << 2);
            let long = rng.next() & 3 != 0;
            let q = (!x as u8 & 15) << 3 | (u8::from(long) << 2) | 1;
            c.bytes
                .extend([0xc4, p, q, 0xd4, 0xc0 | (d as u8 & 7) << 3 | (y as u8 & 7)]);
            for h in [0, 16] {
                expected.v[d + h] = if h == 0 || long {
                    std::array::from_fn(|i| expected.v[x + h][i].wrapping_add(expected.v[y + h][i]))
                } else {
                    [0; 2]
                };
            }
        }
        expected.pc = c.bytes.len() as u64;
        assert_eq!(c.execute(false), (expected, c.memory));
    }
}

fn register_shuffles(rng: &mut Random) {
    for control in 0..=255 {
        for encoding in [
            &[0x66, 0x0f, 0x70][..],   // PSHUFD
            &[0x0f, 0xc6],             // SHUFPS
            &[0x66, 0x0f, 0x3a, 0x0f], // PALIGNR
            &[0x66, 0x0f, 0x38, 0],    // PSHUFB
        ] {
            let mut c = sample(Arch::X86, rng);
            let dst = rng.next() as u8 & 7;
            let src = if control % 2 == 0 {
                dst
            } else {
                rng.next() as u8 & 7
            };
            c.bytes.extend(encoding);
            c.bytes.push(0xc0 | dst << 3 | src);
            if encoding.last() != Some(&0) {
                c.bytes.push(control);
            }
            let actual = c.execute(false);
            #[cfg(target_arch = "x86_64")]
            assert_eq!(actual, c.execute(true), "{:02x?}", c.bytes);
            #[cfg(target_arch = "aarch64")]
            assert_eq!(actual.0.pc, c.bytes.len() as u64);
        }
    }
}
