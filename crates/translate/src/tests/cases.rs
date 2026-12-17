//! Memory ordering, vector results, fault recovery and emitted encodings.

use super::*;

#[test]
fn arm_lse_is_optional_on_the_host() {
    let mut cpu = Cpu::new();
    cpu.slots[1] = 32;
    cpu.slots[2] = 5;
    cpu.memory[32] = 17;
    let bytes = 0xf8e20023u32.to_le_bytes();
    cpu.run(Arm, &bytes).unwrap();
    assert_eq!((cpu.memory[32], cpu.slots[3]), (22, 17));
    for lse in [true, false] {
        let block = translate(
            Arm,
            Arm,
            Features {
                lse,
                ..Features::default()
            },
            0,
            &bytes,
        )
        .unwrap();
        let words = block.code.as_chunks::<4>().0;
        assert_eq!(words.contains(&0xf8e20023u32.to_le_bytes()), lse);
        assert_eq!(words.contains(&0xc85ffc23u32.to_le_bytes()), !lse)
    }
}

#[test]
fn exclusive_store_checks_the_reservation() {
    let mut cpu = Cpu::new();
    cpu.memory[32] = 77;
    cpu.slots[1] = 32;
    cpu.slots[5] = 99;
    let load = 0xc85ffc23u32.to_le_bytes();
    let store = 0xc804fc25u32.to_le_bytes();
    cpu.run(Arm, &load).unwrap();
    cpu.run(Arm, &store).unwrap();
    assert_eq!((cpu.memory[32], cpu.slots[3], cpu.slots[4]), (99, 77, 0));
    cpu.slots[1] = 400;
    cpu.run(Arm, &store).unwrap();
    assert_eq!(cpu.slots[4], 1);
    cpu.slots[1] = 32;
    cpu.run(Arm, &load).unwrap();
    cpu.run(Arm, &0xd5033f5fu32.to_le_bytes()).unwrap();
    cpu.run(Arm, &store).unwrap();
    assert_eq!(cpu.slots[4], 1)
}

#[test]
fn bit_string_extends_before_its_base() {
    let mut cpu = Cpu::new();
    cpu.slots[1] = 64;
    cpu.slots[2] = u64::MAX;
    cpu.memory[63] = 128;
    cpu.run(X86, &[0x48, 0x0f, 0xb3, 0x11]).unwrap();
    assert_eq!((cpu.slots[C as usize], cpu.memory[63]), (1, 0))
}

#[test]
fn locked_or_zero_is_still_a_memory_access() {
    let mut cpu = Cpu::new();
    cpu.slots[4] = 32;
    cpu.memory[32] = 255;
    let bytes = [0xf0, 0x83, 0x0c, 0x24, 0];
    cpu.run(X86, &bytes).unwrap();
    assert_eq!((cpu.slots[Z as usize], cpu.memory[32]), (0, 255));
    cpu.slots[4] = 256;
    assert_eq!(cpu.run(X86, &bytes), Err(0))
}

#[test]
fn fault_map_skips_eliminated_instructions() {
    let block = translate(
        X86,
        Arm,
        Features::default(),
        0x8000,
        &[0x90, 0x90, 0x8b, 0x01],
    )
    .unwrap();
    assert_eq!(block.guest_pc(block.sites[0].offset), Some(0x8002));
    assert_eq!(block.guest_pc(block.code.len()), None)
}

#[test]
fn scalar_float_moves_keep_the_right_lanes() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    cpu.slots[first] = (99 << 32) | u64::from(1.25f32.to_bits());
    cpu.slots[first + 1] = 87;
    cpu.slots[first + 2] = u64::from(2.5f32.to_bits());
    cpu.run(X86, &[0xf3, 0x0f, 0x58, 0xc1]).unwrap();
    assert_eq!(cpu.slots[first], (99 << 32) | u64::from(3.75f32.to_bits()));
    assert_eq!(cpu.slots[first + 1], 87);
    cpu.run(Arm, &0x1e210800u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[first], u64::from(9.375f32.to_bits()));
    assert_eq!(cpu.slots[first + 1], 0)
}

#[test]
fn ordered_zeros_and_unordered_nans() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    cpu.slots[first] = (-0.0f64).to_bits();
    cpu.run(X86, &[0x66, 15, 0x2e, 0xc1]).unwrap();
    assert_eq!(&cpu.slots[C as usize..=P as usize], &[0, 1, 0, 0, 0]);
    cpu.run(Arm, &0x1e611800u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[first], 0x7ff8000000000000);
    cpu.run(Arm, &0x1e612000u32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[C as usize..=V as usize], &[1, 0, 0, 1]);
    cpu.run(X86, &[0x66, 15, 0x2e, 0xc1]).unwrap();
    assert_eq!(&cpu.slots[C as usize..=P as usize], &[1, 1, 0, 0, 1]);
}

#[test]
fn packed_bytes_do_not_carry_into_the_next_lane() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    cpu.slots[first..first + 2].fill(u64::MAX);
    cpu.slots[first + 2..first + 4].fill(0x0101010101010101);
    cpu.run(X86, &[0x66, 15, 0xfc, 0xc1]).unwrap();
    assert_eq!(&cpu.slots[first..first + 2], &[0, 0]);
    cpu.run(Arm, &0x6e218400u32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[first..first + 2], &[u64::MAX; 2])
}

#[test]
fn arm_immediate_float_and_conditional_compare() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    for (word, bits) in [
        (0x1e601000u32, 2f64.to_bits()),
        (0x1e2c1000, u64::from(0.5f32.to_bits())),
    ] {
        cpu.run(Arm, &word.to_le_bytes()).unwrap();
        assert_eq!(cpu.slots[first], bits)
    }
    cpu.slots[Z as usize] = 0;
    cpu.run(Arm, &0x1e20042au32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[C as usize..=V as usize], &[1, 0, 1, 0])
}

#[test]
fn wide_division_checks_the_quotient_before_writing_either_register() {
    let divide = |bytes: &[u8], ax, dx, divisor| {
        let mut cpu = Cpu::new();
        cpu.slots[..3].copy_from_slice(&[ax, divisor, dx]);
        let Exit::Divide(op) = cpu.run(X86, bytes).unwrap() else {
            panic!()
        };
        let mut state = State {
            divisor: cpu.slots[DIVISOR as usize],
            ..State::default()
        };
        state.r[..3].copy_from_slice(&cpu.slots[..3]);
        let before = state.clone();
        op.complete(&mut state).map_or_else(
            || {
                assert_eq!(state, before);
                None
            },
            |()| {
                assert_eq!(state.pc, bytes.len() as u64);
                Some((state.r[0], state.r[2]))
            },
        )
    };
    // idiv cl, div cx, idiv ecx, div rcx and idiv rcx respectively.
    assert_eq!(
        divide(&[0xf6, 0xf9], 0x1234_fff9, 8, 3),
        Some((0x1234_fffe, 8))
    );
    assert_eq!(
        divide(&[0x66, 0xf7, 0xf1], 0x10002, 0x20001, 5),
        Some((0x13333, 0x20003))
    );
    assert_eq!(
        divide(&[0xf7, 0xf9], u64::MAX - 8, u64::MAX, 2),
        Some((0xffff_fffc, 0xffff_ffff))
    );
    assert_eq!(divide(&[0x48, 0xf7, 0xf1], 0, 1, 2), Some((1 << 63, 0)));
    assert_eq!(divide(&[0x48, 0xf7, 0xf9], 0, 1 << 63, u64::MAX), None);
    assert_eq!(divide(&[0xf6, 0xf9], 128, 0, 1), None);
    assert_eq!(divide(&[0xf6, 0xf1], 256, 0, 1), None);
    assert_eq!(divide(&[0xf6, 0xf1], 0, 0, 0), None);
}

#[test]
fn cpuid_uses_the_guest_leaf_and_preserves_flags() {
    let mut cpu = Cpu::new();
    cpu.slots[C as usize] = 1;
    cpu.slots[0] = 1 << 32;
    cpu.run(X86, &[0x0f, 0xa2]).unwrap();
    assert_eq!(cpu.slots[0], 7);
    assert_eq!(cpu.slots[3], u32::from_le_bytes(*b"Genu") as u64);
    for (leaf, subleaf, registers) in [
        (1, 0, [0, 0x02d8_2203, 0x0788_8111, 8 << 8]),
        (7, 1 << 32, [0, 0, 0, 1 << 29]),
        (7, 1, [0; 4]),
        (0x8000_0000, 0, [0x8000_0001, 0, 0, 0]),
        (0x8000_0001, 0, [0, 1, 0x2000_0800, 0]),
        (8, 0, [0; 4]),
    ] {
        cpu.slots[0] = leaf;
        cpu.slots[1] = subleaf;
        cpu.run(X86, &[0x0f, 0xa2]).unwrap();
        assert_eq!(cpu.slots[..4], registers);
    }
    assert_eq!(cpu.slots[C as usize], 1);
}

#[test]
fn reverse_four_words_in_place() {
    for (arch, code) in [
        (Arm, &[0x00, 0x08, 0xa0, 0x4e, 0x00, 0x40, 0x00, 0x6e][..]),
        (X86, &[0x66, 0x0f, 0x70, 0xc0, 0x1b][..]),
    ] {
        let mut cpu = Cpu::new();
        let at = VECTOR as usize;
        cpu.slots[at..at + 2].copy_from_slice(&[0x200000001, 0x400000003]);
        cpu.run(arch, code).unwrap();
        assert_eq!(&cpu.slots[at..at + 2], &[0x300000004, 0x100000002]);
    }
}

#[test]
fn arbitrary_input_is_bounded() {
    let mut seed = 0x1234_5678_9012_3456;
    for _ in 0..16384 {
        let mut bytes = [0; 16];
        for byte in &mut bytes {
            *byte = random(&mut seed) as u8;
        }
        for guest in [Arm, X86] {
            let Ok((mut insns, exit)) = decode(guest, u64::MAX - 3, &bytes) else {
                continue;
            };
            ir::prune(&mut insns);
            for host in [Arm, X86] {
                let block = emit::block(guest, host, Features::default(), &insns, exit);
                assert!(!block.code.is_empty());
                assert_eq!(block.sites.len(), insns.len());
            }
        }
    }
}

#[test]
fn x86_accepted_lengths() {
    use iced_x86::{Decoder, DecoderOptions};
    let mut seed = 0xfda6_2bc7;
    for _ in 0..131072 {
        let mut bytes = [0; 15];
        for byte in &mut bytes {
            *byte = random(&mut seed) as u8;
        }
        let b = Builder::new(X86);
        if let Some(len) = x86::read(&b, 0, &bytes) {
            let reference = Decoder::new(64, &bytes, DecoderOptions::NONE).decode();
            assert!(!reference.is_invalid(), "{:02x?}", &bytes[..len]);
            assert_eq!(len, reference.len(), "{:02x?}", bytes);
        }
    }
}

#[test]
fn arm_accepted_encodings() {
    use yaxpeax_arch::{Decoder, U8Reader};
    use yaxpeax_arm::armv8::a64::InstDecoder;
    let mut seed = 0x64ca_f90a;
    for _ in 0..131072 {
        let word = random(&mut seed) as u32;
        let bytes = word.to_le_bytes();
        let b = Builder::new(Arm);
        if arm::read(&b, 0, &bytes).is_some() {
            assert!(
                InstDecoder::default()
                    .decode(&mut U8Reader::new(&bytes))
                    .is_ok(),
                "{word:08x}"
            );
        }
    }
}

#[test]
fn rcpc_orders_aligned_accesses_and_keeps_the_unaligned_fallback() {
    for (prefix, size) in [
        (&[][..], 0),
        (&[0x66][..], 1),
        (&[][..], 2),
        (&[0x48][..], 3),
    ] {
        let mut code = vec![];
        for op in [0x8b, 0x89] {
            code.extend(prefix);
            code.extend([op - u8::from(size == 0), 0x01]);
        }
        let block = translate(
            X86,
            Arm,
            Features {
                rcpc: true,
                ..Features::default()
            },
            0,
            &code,
        )
        .unwrap();
        let words = block.code.as_chunks::<4>().0;
        for base in [0x38bfc021u32, 0x089ffc22] {
            assert!(words.contains(&(base | (size << 30)).to_le_bytes()));
        }
        assert_eq!(words.contains(&0xd5033bbfu32.to_le_bytes()), size != 0);
    }
}

#[test]
fn flag_transfers_and_counted_branches() {
    let mut cpu = Cpu::new();
    cpu.slots[0] = 0x9100;
    cpu.slots[1] = 2;
    // SAHF, CMC, LAHF, LOOPNE -5
    assert_eq!(
        cpu.run(X86, &[0x9e, 0xf5, 0x9f, 0xe0, 0xfb]),
        Ok(Exit::Branch(0, 5))
    );
    assert_eq!(&cpu.slots[..2], &[0x9200, 1]);
    assert_eq!(cpu.slots[PC as usize], 0);
    cpu.slots[2] = 0xbfff_ffff;
    cpu.run(Arm, &[2, 0x42, 0x1b, 0xd5, 3, 0x42, 0x3b, 0xd5])
        .unwrap();
    assert_eq!(cpu.slots[3], 0xb000_0000);
}

#[test]
fn arm_extract_and_signed_pair() {
    let mut cpu = Cpu::new();
    cpu.slots[1] = 0x11223344;
    cpu.slots[2] = 0xfedcba98_76543210;
    cpu.run(Arm, &0x13823420u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[0], (0x11223344_76543210u64 >> 13) as u32 as u64);
    cpu.run(Arm, &0xdac00420u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[0], 0x22114433);
    cpu.slots[2] = 32;
    cpu.memory[32..40].copy_from_slice(&0x00000001_80000000u64.to_le_bytes());
    cpu.run(Arm, &0x68c10440u32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[..3], &[0xffff_ffff_8000_0000, 1, 40]);
}

#[test]
fn register_contract_is_injective_and_reserves_the_runtime() {
    for (host, reserved) in [
        (
            Arm,
            &[0, 1, 2, 3, 4, 5, 18, 23, 24, 25, 26, 27, 28, 29, 30, 31][..],
        ),
        (X86, &[0, 1, 2, 4, 6, 7, 10, 11, 15][..]),
    ] {
        let mut guest = [false; 32];
        let mut used = [false; 32];
        for &(g, h) in registers(host) {
            assert!(!core::mem::replace(&mut guest[g as usize], true));
            assert!(!core::mem::replace(&mut used[h as usize], true));
            assert!(!reserved.contains(&h))
        }
        if host == Arm {
            assert!(guest[..16].iter().all(|x| *x));
            assert_eq!(ARM_VECTOR_BASE, 16)
        }
    }
}

#[test]
fn independent_decoders_accept_unit_text_and_link_patches() {
    use iced_x86::{Decoder as Intel, DecoderOptions};
    use yaxpeax_arch::{Decoder, U8Reader};
    use yaxpeax_arm::armv8::a64::InstDecoder;
    let mut seed = 0x9245eca1;
    for _ in 0..1024 {
        let bytes: [u8; 16] = core::array::from_fn(|_| random(&mut seed) as u8);
        for guest in [X86, Arm] {
            for host in [X86, Arm] {
                let Ok(unit) = unit(guest, host, Features::default(), 0, 0, |p| {
                    bytes.get(p as usize..)
                }) else {
                    continue;
                };
                let check = |code: &[u8]| match host {
                    X86 => {
                        let mut decoder = Intel::new(64, code, DecoderOptions::NONE);
                        while decoder.can_decode() {
                            let start = decoder.position();
                            assert!(
                                !decoder.decode().is_invalid(),
                                "at {start} for {guest:?} {bytes:02x?}"
                            );
                        }
                    }
                    Arm => {
                        let (words, tail) = code.as_chunks::<4>();
                        assert!(tail.is_empty());
                        for word in words {
                            assert!(
                                InstDecoder::default()
                                    .decode(&mut U8Reader::new(word))
                                    .is_ok(),
                                "{word:02x?} for {guest:?} {bytes:02x?}"
                            );
                        }
                    }
                };
                check(&unit.text.code);
                for edge in unit.links {
                    let original = edge.encoding(host, edge.offset, None).unwrap();
                    assert_eq!(
                        original,
                        unit.text.code[edge.offset..edge.offset + original.len()]
                    );
                    check(&edge.encoding(host, edge.offset, Some(unit.entry)).unwrap());
                }
            }
        }
    }
}

#[test]
fn compare_branches_use_host_conditions() {
    use yaxpeax_arch::{Decoder, U8Reader};
    use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode};
    for condition in (0..16).filter(|n| n >> 1 != 5) {
        let bytes = [
            0x48,
            0x39,
            0xd8,
            0x70 | condition,
            0xfb,
            0x31,
            0xc9,
            0x0f,
            0x05,
        ];
        let u = unit(X86, Arm, Features::default(), 0, 0, |p| {
            bytes.get(p as usize..)
        })
        .unwrap();
        let start = u.text.sites[0].offset;
        let branch = u.text.sites[1].offset;
        assert_eq!(branch - start, 4);
        let decode = |at: usize| {
            InstDecoder::default()
                .decode(&mut U8Reader::new(&u.text.code[at..]))
                .unwrap()
                .opcode
        };
        assert_eq!(decode(start), Opcode::SUBS);
        assert!(matches!(decode(branch), Opcode::Bcc(_)));
    }
}

#[test]
fn ordered_displacements_and_scaled_indices() {
    use yaxpeax_arch::{Decoder, U8Reader};
    use yaxpeax_arm::armv8::a64::InstDecoder;
    // MOV EAX,[RSI-1]; MOV [RSI+24],RDX; MOV EDI,[RDX+RCX*4]; ADD EAX,EDX
    let bytes = [
        0x8b, 0x46, 0xff, 0x48, 0x89, 0x56, 0x18, 0x8b, 0x3c, 0x8a, 0x01, 0xd0,
    ];
    let f = Features {
        rcpc: true,
        rcpc2: true,
        flagm: true,
        ..Features::default()
    };
    let u = unit(X86, Arm, f, 0, 0, |p| bytes.get(p as usize..)).unwrap();
    let text = &u.text;
    assert_eq!(u.alignment.len(), 3);
    let decode = |at| {
        let word = &text.code[at..at + 4];
        let inst = InstDecoder::default()
            .decode(&mut U8Reader::new(word))
            .unwrap();
        alloc::format!("{inst}")
    };
    let [load, store, indexed, add, ..] = text.sites.as_slice() else {
        unreachable!()
    };
    assert_eq!(store.offset - load.offset, 4);
    assert_eq!(indexed.offset - store.offset, 4);
    assert_eq!(add.offset - indexed.offset, 8);
    assert!(decode(load.offset).starts_with("ldapur "));
    assert!(decode(store.offset).starts_with("stlur "));
    assert!(decode(indexed.offset).starts_with("add "));
    let instructions: Vec<_> = (add.offset..text.sites[4].offset)
        .step_by(4)
        .map(decode)
        .collect();
    // yaxpeax prints the generic PSTATE spelling of CFINV.
    assert_eq!(instructions[2], "msr pstate.0x0, #0x0");
}

#[test]
fn whole_vector_store_checks_the_complete_range_before_writing() {
    for (guest, code, base) in [
        (X86, [0xf3, 0x0f, 0x7f, 0x06], 6),
        (Arm, 0x3d800020u32.to_le_bytes(), 1),
    ] {
        let mut cpu = Cpu::new();
        cpu.slots[VECTOR as usize] = 0x102030405060708;
        cpu.slots[VECTOR as usize + 1] = u64::MAX;
        for offset in 241..256 {
            cpu.slots[base] = offset;
            let original = cpu.clone();
            assert_eq!(cpu.run(guest, &code), Err(0));
            assert_eq!(cpu, original);
        }
        cpu.slots[base] = 240;
        assert_eq!(cpu.run(guest, &code), Ok(Exit::Direct(4)));
        assert_eq!(&cpu.memory[240..248], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(&cpu.memory[248..], &[255; 8]);
    }
}

#[test]
fn legacy_alignment_faults_precede_the_commit() {
    for code in [
        &[0x0f, 0x28, 0x08][..],
        &[0x0f, 0x29, 0x08],
        &[0x0f, 0x2b, 0x08],
        &[0x66, 0x0f, 0xe7, 0x08],
        &[0x66, 0x0f, 0x70, 0x08, 0],
        &[0x66, 0x0f, 0xd1, 0x08],
        &[0x66, 0x0f, 0x38, 0x00, 0x08],
        &[0x66, 0x0f, 0x38, 0x2a, 0x08],
        &[0x0f, 0xc2, 0x08, 0],
    ] {
        for offset in 0..16 {
            let mut cpu = Cpu::new();
            cpu.slots[0] = offset;
            cpu.memory.fill(0x3f);
            let before = cpu.clone();
            let result = cpu.run(X86, code);
            if offset == 0 {
                assert_eq!(result, Ok(Exit::Direct(code.len() as u64)));
            } else {
                assert_eq!(result, Err(0), "{code:02x?}");
                assert_eq!(cpu, before);
            }
        }
    }
}

#[test]
fn disabled_shadow_stack_checks_preserve_the_input() {
    let mut cpu = Cpu::new();
    cpu.slots[0] = 17;
    cpu.slots[16] = 1;
    cpu.run(X86, &[0xf3, 0x48, 0x0f, 0x1e, 0xc8]).unwrap();
    cpu.run(Arm, &0xd503251fu32.to_le_bytes()).unwrap();
    assert_eq!((cpu.slots[0], cpu.slots[16]), (17, 1));
}

#[test]
fn arm_count_reduces_each_byte_independently() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    let source = 0x80f1_01ff_070e_aa00_u64;
    for wide in [true, false] {
        cpu.slots[first] = source;
        cpu.slots[first + 1] = !source;
        let cnt = 0x0e205800 | (u32::from(wide) << 30);
        cpu.run(Arm, &cnt.to_le_bytes()).unwrap();
        let counts = |x: u64| u64::from_le_bytes(x.to_le_bytes().map(|b| b.count_ones() as u8));
        assert_eq!(cpu.slots[first], counts(source));
        assert_eq!(cpu.slots[first + 1], if wide { counts(!source) } else { 0 });
    }
}

#[test]
fn arm_load_replicate_reads_each_field_once() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    cpu.slots[1] = 32;
    cpu.memory[32..40].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    cpu.run(Arm, &0x4d40cc3fu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[first + 62..first + 64], [0x0807060504030201; 2]);
    // LD2R {V31.16B,V0.16B}, [X1], #2 wraps the vector register list.
    cpu.run(Arm, &0x4dffc03fu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[first + 62..first + 64], [0x0101010101010101; 2]);
    assert_eq!(cpu.slots[first..first + 2], [0x0202020202020202; 2]);
    assert_eq!(cpu.slots[1], 34);
}

#[test]
fn arm_shift_accumulate_rotates_both_words() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    let values = [0x8000_5555_aaaa_0180u64, 0xfedc_ba98_7654_3210];
    cpu.slots[first + 60..first + 62].copy_from_slice(&values);
    for op in [0x4f5157ddu32, 0x6f5117dd] {
        cpu.run(Arm, &op.to_le_bytes()).unwrap();
    }
    assert_eq!(
        cpu.slots[first + 58..first + 60],
        values.map(|v| v.rotate_left(17))
    );
}

#[test]
fn x86_absolute_moves_stack_destinations_and_locked_bits() {
    let mut cpu = Cpu::new();
    cpu.slots[4] = 32;
    cpu.memory[32] = 7;
    cpu.run(X86, &[0x8f, 0x44, 0x24, 8]).unwrap();
    assert_eq!((cpu.slots[4], cpu.memory[48]), (40, 7));
    cpu.run(X86, &[0x48, 0xa1, 48, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    assert_eq!(cpu.slots[0], 7);
    cpu.run(X86, &[0x67, 0xa2, 64, 0, 0, 0]).unwrap();
    assert_eq!(cpu.memory[64], 7);
    cpu.slots[0] = 64;
    for (group, expected, carry) in [(5, 15, 0), (6, 7, 1), (7, 15, 0)] {
        cpu.run(X86, &[0xf0, 0x0f, 0xba, group << 3, 3]).unwrap();
        assert_eq!(
            (cpu.memory[64], cpu.slots[crate::C as usize]),
            (expected, carry)
        );
    }
}

#[test]
fn x86_pop_flags_preserves_the_user_mode_interrupt_flag() {
    let mut cpu = Cpu::new();
    cpu.slots[4] = 32;
    cpu.memory[32..40].copy_from_slice(&0x200cd5u64.to_le_bytes());
    cpu.run(X86, &[0x9d]).unwrap();
    assert_eq!(cpu.slots[4], 40);
    cpu.run(X86, &[0x9c]).unwrap();
    assert_eq!(cpu.slots[4], 32);
    assert_eq!(&cpu.memory[32..40], &0x200ed7u64.to_le_bytes());
}

#[test]
fn arm_single_lane_and_pairwise_sums() {
    let mut cpu = Cpu::new();
    let vector = crate::VECTOR as usize;
    cpu.slots[2] = 32;
    cpu.memory[32] = 0xab;
    cpu.slots[vector + 60] = u64::MAX;
    // LD1 {V30.B}[1],[X2] leaves every other lane unchanged.
    cpu.run(Arm, &0x0d40045eu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[vector + 60], 0xffff_ffff_ffff_abff);
    // REV32 V30.8B,V30.8B
    cpu.run(Arm, &0x2e200bdeu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[vector + 60], 0xffff_ffff_ffab_ffff);
    // UADDLP V14.8H,V31.16B
    cpu.slots[vector + 62] = 0x0807060504030201;
    cpu.slots[vector + 63] = u64::MAX;
    cpu.run(Arm, &0x6e202beeu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[vector + 28], 0x000f_000b_0007_0003);
    assert_eq!(cpu.slots[vector + 29], 0x01fe_01fe_01fe_01fe);
}

#[test]
fn arm_fused_addend_can_alias_the_destination() {
    let mut cpu = Cpu::new();
    for (change, expected) in [
        (0, 17.0f64),
        (1 << 15, 5.0),
        (1 << 21, -17.0),
        ((1 << 21) | (1 << 15), -5.0),
    ] {
        let code = (0x1f420020u32 | change).to_le_bytes();
        let Exit::Fma(fma) = cpu.run(Arm, &code).unwrap() else {
            panic!()
        };
        let mut state = State::default();
        for (i, value) in [11.0f64, 2.0, 3.0].into_iter().enumerate() {
            state.v[i] = [value.to_bits(), u64::MAX];
        }
        fma.complete(&mut state);
        assert_eq!(state.v[0], [expected.to_bits(), 0]);
    }
}

#[test]
fn arm_move_lane_and_multiply_long() {
    let mut cpu = Cpu::new();
    let vector = crate::VECTOR as usize;
    cpu.slots[vector + 48] = 1;
    // MOV V30.B[7],V24.B[0]
    cpu.run(Arm, &0x6e0f071eu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[vector + 60], 1 << 56);
    cpu.slots[vector + 24] = 0xffff_0000_0000_0000;
    // UMULL V30.4S,V12.4H,V30.4H
    cpu.run(Arm, &0x2e7ec19eu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[vector + 61], 0x00ffff00_00000000);
}

#[test]
fn arm_vector_reductions_and_conversions() {
    let mut cpu = Cpu::new();
    let v = crate::VECTOR as usize;
    cpu.slots[v] = u64::MAX;
    // UADDLV H0,V0.8B
    cpu.run(Arm, &0x2e303800u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[v], 8 * 255);
    cpu.slots[v + 62] = 1;
    cpu.slots[v + 63] = 2;
    // ADDP D30,V31.2D
    cpu.run(Arm, &0x5ef1bbfeu32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[v + 60..v + 62], &[3, 0]);
    cpu.slots[v] = (-2.75f64).to_bits();
    // FCVTZS D31,D0
    cpu.run(Arm, &0x5ee1b81fu32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[v + 62..v + 64], &[(-2i64) as u64, 0]);
}

#[test]
fn arm_float_extrema_distinguish_zeros_and_quiet_nan_inputs() {
    let v = crate::VECTOR as usize;
    let mut cpu = Cpu::new();
    for (op, a, b, want, invalid) in [
        (0x1e615800u32, 0, 1u64 << 63, 1u64 << 63, 0), // FMIN
        (0x1e614800, 1u64 << 63, 0, 0, 0),             // FMAX
        (
            0x1e617800,
            f64::NAN.to_bits(),
            3f64.to_bits(),
            3f64.to_bits(),
            0,
        ), // FMINNM
        (
            0x1e614800,
            1f64.to_bits(),
            0x7ff0000000000005,
            0x7ff8000000000005,
            1,
        ),
    ] {
        cpu.slots[v] = a;
        cpu.slots[v + 2] = b;
        cpu.run(Arm, &op.to_le_bytes()).unwrap();
        assert_eq!(
            (cpu.slots[v], cpu.slots[crate::FPSR as usize]),
            (want, invalid)
        );
    }
}
