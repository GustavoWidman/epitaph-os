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
fn exclusive_status_can_replace_the_base() {
    // A JIT can reuse the address register once the store consumes it.
    let load = 0xc85f7d0au32.to_le_bytes(); // LDXR X10,[X8]
    let store = 0xc8087d0bu32.to_le_bytes(); // STXR W8,X11,[X8]
    for (reserved, changed, status, want) in [
        (false, false, 1, 7),
        (true, false, 0, 99),
        (true, true, 1, 8),
    ] {
        let mut cpu = Cpu::new();
        cpu.slots[8] = 32;
        cpu.slots[11] = 99;
        cpu.memory[32] = 7;
        if reserved {
            cpu.run(Arm, &load).unwrap();
        }
        if changed {
            cpu.memory[32] = 8;
        }
        cpu.run(Arm, &store).unwrap();
        assert_eq!((cpu.slots[8], cpu.memory[32]), (status, want));
        assert_eq!(cpu.slots[11], 99);
    }
    for host in [Arm, X86] {
        translate(Arm, host, Features::default(), 0, &[load, store].concat()).unwrap();
    }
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
        (1, 0, [6 << 8, 0x02d8_2203, 0x0788_8111, 8 << 8]),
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
fn x86_instructions_for_the_kernel_raise_a_protection_fault() {
    for (bytes, error) in [
        (&[0xf4][..], 0),                  // HLT
        (&[0xfa], 0),                      // CLI
        (&[0xfb], 0),                      // STI
        (&[0xe4, 0x80], 0),                // IN AL,0x80
        (&[0x66, 0xef], 0),                // OUT DX,AX
        (&[0xf3, 0x6c], 0),                // REP INSB
        (&[0xcd, 0x80], 0x402),            // INT 0x80
        (&[0xcd, 0x04], 0x22),             // INT 4
        (&[0x0f, 0x06], 0),                // CLTS
        (&[0x0f, 0x32], 0),                // RDMSR
        (&[0x0f, 0x20, 0xc0], 0),          // MOV RAX,CR0
        (&[0x44, 0x0f, 0x20, 0xc0], 0),    // MOV RAX,CR8
        (&[0x0f, 0x23, 0xf8], 0),          // MOV DR7,RAX
        (&[0x0f, 0x00, 0xd0], 0),          // LLDT AX
        (&[0x0f, 0x01, 0x54, 0x24, 8], 0), // LGDT [RSP+8]
        (&[0x0f, 0x01, 0xf0], 0),          // LMSW AX
        (&[0x0f, 0x01, 0x38], 0),          // INVLPG [RAX]
        (&[0x0f, 0x01, 0xf8], 0),          // SWAPGS
    ] {
        let mut code = bytes.to_vec();
        code.extend([0x0f, 0x05]);
        let (instructions, _) = decode(X86, 0, &code).unwrap();
        let first = &instructions[0];
        assert_eq!(instructions[1].pc, bytes.len() as u64, "{bytes:02x?}");
        assert!(first.writes.is_empty());
        let step = first.steps.last().unwrap();
        assert!(matches!(step.op, Op::Load(8, 0)));
        let address = crate::GENERAL_PROTECTION + error;
        assert_eq!(step.args[0], Imm(address), "{bytes:02x?}");
    }
    let (instructions, exit) = decode(X86, 0, &[0xcd, 3]).unwrap();
    assert_eq!((instructions.len(), exit), (1, Exit::Breakpoint));
    // Registers that do not exist, SGDT, SMSW, RDTSCP and SLDT.
    for bytes in [
        &[0x0f, 0x20, 0xc8][..],
        &[0x44, 0x0f, 0x21, 0xc0],
        &[0x0f, 0x01, 0x00],
        &[0x0f, 0x01, 0xe0],
        &[0x0f, 0x01, 0xf9],
        &[0x0f, 0x00, 0xc0],
    ] {
        assert!(decode(X86, 0, bytes).is_err(), "{bytes:02x?}");
    }
}

#[test]
fn x86_pushes_and_leaves_move_the_operand_size() {
    let mut cpu = Cpu::new();
    cpu.slots[0] = 0x1122_3344_5566_7788;
    cpu.slots[3] = 128;
    cpu.memory[128..136].copy_from_slice(&0xa1a2_a3a4_a5a6_a7a8u64.to_le_bytes());
    for (bytes, size, value) in [
        (&[0x66, 0x50][..], 2, 0x7788u64),                     // PUSH AX
        (&[0x66, 0x54], 2, 64),                                // PUSH SP
        (&[0x66, 0x68, 0x34, 0x12], 2, 0x1234),                // PUSH 0x1234
        (&[0x66, 0x6a, 0xff], 2, 0xffff),                      // PUSH -1
        (&[0x66, 0xff, 0x33], 2, 0xa7a8),                      // PUSH WORD [RBX]
        (&[0x66, 0x9c], 2, 0x202),                             // PUSHFW
        (&[0x66, 0x48, 0x50], 8, 0x1122_3344_5566_7788),       // PUSH RAX
        (&[0x66, 0x48, 0x68, 1, 0, 0, 0x80], 8, !0x7fff_fffe), // PUSH imm32
        (&[0x66, 0x48, 0xff, 0x33], 8, 0xa1a2_a3a4_a5a6_a7a8), // PUSH QWORD [RBX]
    ] {
        cpu.slots[4] = 64;
        cpu.memory[48..64].fill(0xee);
        cpu.run(X86, bytes).unwrap();
        assert_eq!(cpu.slots[4], 64 - size, "{bytes:02x?}");
        let at = 64 - size as usize;
        assert_eq!(cpu.memory[at..64], value.to_le_bytes()[..size as usize]);
        assert_eq!(cpu.memory[at - 1], 0xee);
    }
    cpu.slots[5] = 128;
    cpu.run(X86, &[0x66, 0xc9]).unwrap(); // LEAVEW
    assert_eq!((cpu.slots[4], cpu.slots[5]), (130, 0xa7a8));
    cpu.slots[5] = 128;
    cpu.run(X86, &[0x66, 0x48, 0xc9]).unwrap(); // LEAVE
    assert_eq!((cpu.slots[4], cpu.slots[5]), (136, 0xa1a2_a3a4_a5a6_a7a8));
    // Data prefixes on RET do not change what it takes from the stack.
    cpu.memory[64..72].copy_from_slice(&0x1234_5678_9abcu64.to_le_bytes());
    cpu.slots[4] = 64;
    assert_eq!(cpu.run(X86, &[0x66, 0xc3]).unwrap(), Exit::Return);
    assert_eq!(
        (cpu.slots[4], cpu.slots[PC as usize]),
        (72, 0x1234_5678_9abc)
    );
}

#[test]
fn x86_table_lookup_replaces_the_low_byte() {
    let mut cpu = Cpu::new();
    cpu.slots[0] = 0xffff_ffff_ffff_ff80;
    cpu.slots[3] = 16;
    cpu.memory[144] = 0x5a;
    cpu.run(X86, &[0xd7]).unwrap();
    assert_eq!(cpu.slots[0], 0xffff_ffff_ffff_ff5a);
    // The address wraps at 32 bits.
    cpu.slots[0] = 0x90;
    cpu.slots[3] = 0xffff_fff0;
    cpu.memory[128] = 7;
    cpu.run(X86, &[0x67, 0xd7]).unwrap();
    assert_eq!(cpu.slots[0], 7);
}

#[test]
fn x86_segment_registers_take_the_selectors_of_linux() {
    let mut cpu = Cpu::new();
    cpu.slots[crate::X86_EXTRA_FLAGS as usize] = crate::X86_AC_ID;
    cpu.slots[TLS as usize] = 0x1000;
    cpu.slots[crate::X86_GS as usize] = 0x2000;
    let read = |cpu: &mut Cpu, register: u8| {
        cpu.slots[0] = u64::MAX;
        cpu.run(X86, &[0x8c, 0xc0 | register << 3]).unwrap();
        cpu.slots[0]
    };
    let selectors = |cpu: &mut Cpu| [0, 1, 2, 3, 4, 5].map(|r| read(cpu, r));
    assert_eq!(selectors(&mut cpu), [0, 0x33, 0x2b, 0, 0, 0]);
    // The null selector clears the base, as on Intel's CPUs.
    for (register, value) in [(0, 0x2b), (3, 0x23), (4, 0), (5, 0x2b), (2, 0x2b)] {
        cpu.slots[0] = 0xabcd_0000 | value;
        cpu.run(X86, &[0x8e, 0xc0 | register << 3]).unwrap();
    }
    assert_eq!(selectors(&mut cpu), [0x2b, 0x33, 0x2b, 0x23, 0, 0x2b]);
    assert_eq!(cpu.slots[TLS as usize], 0);
    assert_eq!(cpu.slots[crate::X86_GS as usize], 0);
    for (register, value) in [
        (3, 0x10),
        (0, 0x1b),
        (4, 0x43),
        (5, 0x2f),
        (2, 0),
        (2, 0x33),
    ] {
        cpu.slots[0] = value;
        let before = cpu.clone();
        assert_eq!(cpu.run(X86, &[0x8e, 0xc0 | register << 3]), Err(0));
        assert_eq!(cpu, before);
    }
    for bytes in [[0x8e, 0xc8], [0x8e, 0xf0], [0x8c, 0xf8]] {
        assert!(decode(X86, 0, &bytes).is_err());
    }
    // A store has two bytes, and the size of a register is the operand's.
    cpu.slots[3] = 32;
    cpu.memory[32..40].fill(0xff);
    cpu.run(X86, &[0x48, 0x8c, 0x0b]).unwrap(); // MOV [RBX],CS
    assert_eq!(cpu.memory[32..36], [0x33, 0, 0xff, 0xff]);
    cpu.slots[0] = u64::MAX;
    cpu.run(X86, &[0x66, 0x8c, 0xc8]).unwrap(); // MOV AX,CS
    assert_eq!(cpu.slots[0], 0xffff_ffff_ffff_0033);
    // PUSH GS; POP FS and the same in 16 bits.
    for (push, pop, size) in [
        (&[0x0f, 0xa8][..], &[0x0f, 0xa1][..], 8),
        (&[0x66, 0x0f, 0xa8], &[0x66, 0x0f, 0xa1], 2),
    ] {
        cpu.slots[4] = 64;
        cpu.slots[0] = 0;
        cpu.run(X86, &[0x8e, 0xe0]).unwrap();
        cpu.run(X86, push).unwrap();
        assert_eq!(cpu.slots[4], 64 - size);
        assert_eq!(cpu.memory[64 - size as usize..][..2], [0x2b, 0]);
        cpu.run(X86, pop).unwrap();
        assert_eq!((cpu.slots[4], read(&mut cpu, 4)), (64, 0x2b));
    }
    // POPF leaves the selectors, and PUSHF does not show them.
    cpu.run(X86, &[0x9c]).unwrap();
    assert_eq!(cpu.memory[56..64], (0x202 | crate::X86_AC_ID).to_le_bytes());
    cpu.memory[56..64].fill(0);
    cpu.run(X86, &[0x9d]).unwrap();
    assert_eq!(read(&mut cpu, 0), 0x2b);
    assert_eq!(cpu.slots[crate::X86_EXTRA_FLAGS as usize] as u32, 0);
}

#[test]
fn x86_selector_queries_know_the_descriptors_of_programs() {
    let mut cpu = Cpu::new();
    for (selector, rights, readable, writable) in [
        (0x2b, Some(0x00c0_f300), 1, 1),
        (0x28, Some(0x00c0_f300), 1, 1),
        (0x33, Some(0x00a0_fb00), 1, 0),
        (0x23, Some(0x00c0_fb00), 1, 0),
        (0x10, None, 0, 0), // the kernel's
        (0x2f, None, 0, 0), // of the local table
        (0, None, 0, 0),
    ] {
        const OLD: u64 = 0x5555_5555_5555_5555;
        cpu.slots[1] = 0xffff_0000 | selector;
        for (op, value) in [(2, rights), (3, rights.map(|_| 0xffff_ffff))] {
            cpu.slots[0] = OLD;
            cpu.run(X86, &[0x0f, op, 0xc1]).unwrap();
            assert_eq!(cpu.slots[0], value.unwrap_or(OLD), "{selector:x}");
            assert_eq!(cpu.slots[Z as usize], u64::from(value.is_some()));
            cpu.slots[0] = OLD;
            cpu.run(X86, &[0x66, 0x0f, op, 0xc1]).unwrap();
            let low = value.map_or(0x5555, |v| v & 0xffff);
            assert_eq!(cpu.slots[0], OLD & !0xffff | low);
        }
        cpu.run(X86, &[0x0f, 0x00, 0xe1]).unwrap(); // VERR CX
        assert_eq!(cpu.slots[Z as usize], readable, "{selector:x}");
        cpu.run(X86, &[0x0f, 0x00, 0xe9]).unwrap(); // VERW CX
        assert_eq!(cpu.slots[Z as usize], writable, "{selector:x}");
    }
}

#[test]
fn x86_x87_aliases_match_their_first_encoding() {
    let exit = |bytes: [u8; 2]| decode(X86, 0, &bytes).unwrap().1;
    for r in 0..8 {
        for (alias, first) in [
            ([0xdc, 0xd0 | r], [0xd8, 0xd0 | r]), // FCOM
            ([0xdc, 0xd8 | r], [0xd8, 0xd8 | r]), // FCOMP
            ([0xde, 0xd0 | r], [0xd8, 0xd8 | r]),
            ([0xdd, 0xc8 | r], [0xd9, 0xc8 | r]), // FXCH
            ([0xdf, 0xc8 | r], [0xd9, 0xc8 | r]),
            ([0xd9, 0xd8 | r], [0xdd, 0xd8 | r]), // FSTP
            ([0xdf, 0xd0 | r], [0xdd, 0xd8 | r]),
            ([0xdf, 0xd8 | r], [0xdd, 0xd8 | r]),
        ] {
            assert_eq!(exit(alias), exit(first), "{alias:02x?}");
        }
        // FFREEP is FFREE and a pop.
        let mut state = State::default();
        let mut other = State::default();
        let run = |state: &mut State, bytes| match exit(bytes) {
            Exit::X87(op) => op.complete(state),
            _ => unreachable!(),
        };
        for state in [&mut state, &mut other] {
            for constant in 0..4 {
                run(state, [0xd9, 0xe8 | constant]);
            }
        }
        run(&mut state, [0xdf, 0xc0 | r]);
        run(&mut other, [0xdd, 0xc0 | r]);
        run(&mut other, [0xd9, 0xf7]); // FINCSTP
        run(&mut other, [0xdd, 0xc7]); // The top is ST(7) by then.
        assert_eq!(state.x87, other.x87, "{r}");
    }
    for bytes in [[0xdb, 0xe0], [0xdb, 0xe1], [0xdb, 0xe4]] {
        let (instructions, exit) = decode(X86, 0, &[bytes[0], bytes[1], 0xcc]).unwrap();
        assert_eq!((instructions.len(), exit), (2, Exit::Breakpoint));
    }
}

#[test]
fn x86_hints_take_every_operand() {
    for op in [0x0d, 0x18, 0x1f] {
        for operand in 0..=255u8 {
            let mut code = vec![0x0f, op, operand];
            let sib = operand < 0xc0 && operand & 7 == 4;
            code.extend(sib.then_some(0x24));
            code.resize(code.len() + if operand >> 6 == 1 { 1 } else { 0 }, 0);
            let wide = operand >> 6 == 2 || operand & 0xc7 == 5;
            code.resize(code.len() + if wide { 4 } else { 0 }, 0);
            code.push(0xcc);
            let (instructions, exit) = decode(X86, 0, &code).unwrap();
            assert_eq!((instructions.len(), exit), (2, Exit::Breakpoint));
            assert!(instructions[0].writes.is_empty());
        }
    }
}

#[test]
fn x86_pop_flags_preserves_the_user_mode_interrupt_flag() {
    let mut cpu = Cpu::new();
    cpu.slots[4] = 32;
    cpu.slots[crate::X86_EXTRA_FLAGS as usize] = u64::MAX;
    cpu.run(X86, &[0x9f]).unwrap(); // LAHF sees only arithmetic flags.
    assert_eq!(cpu.slots[0], 0x200);
    cpu.memory[32..40].copy_from_slice(&0x240cd5u64.to_le_bytes());
    cpu.run(X86, &[0x9d]).unwrap();
    assert_eq!(cpu.slots[4], 40);
    cpu.run(X86, &[0x9c]).unwrap();
    assert_eq!(cpu.slots[4], 32);
    assert_eq!(&cpu.memory[32..40], &0x240ed7u64.to_le_bytes());
}

#[test]
fn arm_zeroes_only_the_block_containing_the_address() {
    let mut cpu = Cpu::new();
    cpu.memory.fill(0xff);
    cpu.slots[3] = 127;
    cpu.run(Arm, &0xd50b7423u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.memory[..64], [0xff; 64]);
    assert_eq!(cpu.memory[64..128], [0; 64]);
    assert_eq!(cpu.memory[128..], [0xff; 128]);
}

#[test]
fn arm_hints_system_and_memory_inventory() {
    for word in (0..128).map(|n| 0xd503201fu32 | (n << 5)).chain([
        0xd50330ff, 0xd4000021, 0xd41fffe1, 0xdac01420, 0xf8bfc020, 0xc81f7c20, 0xc8bf7c20,
        0xf8400820, 0xf8000820, 0x5c000040, 0x9c000040, 0x1c000040, 0x4e20cc00, 0x4ea0cc00,
        0x4f801000, 0x5f801000, 0x4f805000, 0xd50b7a20, 0xd50b7b20, 0xd50b7e20, 0xd50b7520,
    ]) {
        for host in [Arm, X86] {
            translate(Arm, host, Default::default(), 0, &word.to_le_bytes())
                .unwrap_or_else(|_| panic!("{word:08x}"));
        }
    }
    let mut cpu = Cpu::new();
    cpu.slots[31] = 123;
    cpu.slots[0] = 7;
    cpu.slots[1] = 32;
    cpu.run(Arm, &0xc8bf7c20u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.memory[32], 7);
    cpu.run(Arm, &0xc81f7c20u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[31], 123);
    cpu.run(Arm, &0xf8400820u32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[..2], &[7, 32]);
    cpu.run(Arm, &0xd53b0020u32.to_le_bytes()).unwrap();
    assert_ne!(cpu.slots[0] & (1 << 31), 0);
}

#[test]
fn arm_barriers_on_tso() {
    for (word, count) in [
        (0xd5033bbfu32, 1),
        (0xd50339bf, 0),
        (0xd5033abf, 0),
        (0xd5033fdf, 0),
        (0xd50b7b20, 0),
        (0xc8dffc20, 0),
        (0xc89ffc20, 1),
        (0xc85ffc20, 0),
    ] {
        let block = translate(Arm, X86, Default::default(), 0, &word.to_le_bytes()).unwrap();
        assert_eq!(
            block
                .code
                .windows(3)
                .filter(|w| *w == [0x0f, 0xae, 0xf0])
                .count(),
            count,
            "{word:x}"
        );
    }
}

#[test]
fn x86_register_and_locked_forms() {
    let mut cpu = Cpu::new();
    cpu.slots[0] = 0xdead_3412;
    cpu.run(X86, &[0x86, 0xe0]).unwrap();
    assert_eq!(cpu.slots[0], 0xdead_1234);
    cpu.run(X86, &[0x0f, 0xc0, 0xe0]).unwrap();
    assert_eq!(cpu.slots[0], 0xdead_3446);
    cpu.run(X86, &[0x0f, 0xb0, 0xcc]).unwrap();
    assert_eq!(cpu.slots[0], 0xdead_3434);
    cpu.slots[1] = 32;
    cpu.slots[2] = 7;
    cpu.memory[32] = 0xff;
    cpu.slots[C as usize] = 1;
    for (bytes, want) in [
        ([0xf0, 0x10, 0x11], 7),
        ([0xf0, 0x18, 0x11], 255),
        ([0xf0, 0xf6, 0x19], 1),
        ([0xf0, 0xf6, 0x11], 254),
    ] {
        cpu.run(X86, &bytes).unwrap();
        assert_eq!(cpu.memory[32], want);
        for host in [X86, Arm] {
            translate(
                X86,
                host,
                Features {
                    lse: true,
                    ..Default::default()
                },
                0,
                &bytes,
            )
            .unwrap();
        }
    }
    assert!(cpu.run(X86, &[0xf0, 0x0f, 0xc1, 0xc8]).is_err());
    assert!(cpu.run(X86, &[0xf0, 0x90]).is_err());
    assert!(cpu.run(X86, &[0x8d, 0xc1]).is_err());
}

#[test]
fn x86_hints_wait_enter_and_scalar_vex() {
    let mut cpu = Cpu::new();
    cpu.slots[4] = 128;
    cpu.slots[5] = 192;
    cpu.run(X86, &[0xc8, 16, 0, 0]).unwrap();
    assert_eq!(&cpu.slots[4..6], &[104, 120]);
    cpu.run(X86, &[0xc9]).unwrap();
    assert_eq!(&cpu.slots[4..6], &[128, 192]);
    cpu.run(X86, &[0x9b, 0xd9, 0xd0]).unwrap();
    for op in 0x18..=0x1e {
        cpu.run(X86, &[0x0f, op, 0xa4, 0x24, 0, 0, 0, 1]).unwrap();
        assert_eq!(cpu.slots[PC as usize], 8);
    }
    cpu.slots[1] = u64::MAX;
    cpu.run(X86, &[0x63, 0xc1]).unwrap();
    assert_eq!(cpu.slots[0], 0xffff_ffff);
    cpu.run(X86, &[0xf6, 0xc8, 1]).unwrap();
    assert_eq!(cpu.slots[Z as usize], 0);
    for host in [X86, Arm] {
        let run = |v| {
            translate(X86, host, Default::default(), 0, &[0xc5, v, 0x58, 0xc1])
                .unwrap()
                .code
        };
        assert_eq!(run(0xfe), run(0xfa));
    }
}

#[test]
fn breakpoint_advances_and_fma3_keeps_a_continuation() {
    let mut cpu = Cpu::new();
    assert_eq!(cpu.run(X86, &[0xcc]), Ok(Exit::Breakpoint));
    assert_eq!(cpu.slots[PC as usize], 1);
    let code = 0x1f020c20u32.to_le_bytes();
    for fma in [true, false] {
        let block = unit(
            Arm,
            X86,
            Features {
                fma,
                ..Default::default()
            },
            0,
            0,
            |pc| code.get(pc as usize..),
        )
        .unwrap();
        assert_eq!(block.links.iter().any(|l| l.target == 4), fma);
        assert!(matches!(block.stops.as_slice(), [Exit::Fma(_)]));
    }
}

#[test]
fn integer_products_and_narrow_memory_shifts() {
    for a in [0, 1, 127, 128, 0xffff, 1 << 31, 1 << 63, u64::MAX] {
        for b in [0, 1, 3, 1 << 63, u64::MAX] {
            for signed in [false, true] {
                let mut cpu = Cpu::new();
                cpu.slots[0] = a;
                cpu.slots[1] = b;
                let product = if signed {
                    ((a as i64 as i128) * (b as i64 as i128)) as u128
                } else {
                    u128::from(a) * u128::from(b)
                };
                cpu.run(X86, &[0x48, 0xf7, if signed { 0xe9 } else { 0xe1 }])
                    .unwrap();
                assert_eq!(cpu.slots[0], product as u64);
                assert_eq!(cpu.slots[2], (product >> 64) as u64);
                let overflow = if signed {
                    i64::try_from(product as i128).is_err()
                } else {
                    product > u64::MAX.into()
                };
                for slot in [C, V] {
                    assert_eq!(cpu.slots[slot as usize], u64::from(overflow));
                }
            }
        }
        for op in [
            &[0x48, 0x6b, 0xc1, 0xfd][..],
            &[0x48, 0x69, 0xc1, 0xfd, 0xff, 0xff, 0xff],
        ] {
            let mut cpu = Cpu::new();
            cpu.slots[1] = a;
            cpu.run(X86, op).unwrap();
            assert_eq!(cpu.slots[0], a.wrapping_mul(-3i64 as u64));
        }
        for (code, mask) in [
            (&[0xc0, 0x21, 3][..], 0xff),
            (&[0x66, 0xc1, 0x21, 3], 0xffff),
        ] {
            let mut cpu = Cpu::new();
            cpu.memory[1..9].copy_from_slice(&a.to_le_bytes());
            cpu.slots[1] = 1;
            cpu.run(X86, code).unwrap();
            assert_eq!(
                cpu.memory[1..9],
                ((a & !mask) | ((a << 3) & mask)).to_le_bytes()
            );
        }
    }
}

#[test]
fn segment_offsets_control_transfers_and_strings() {
    let mut cpu = Cpu::new();
    cpu.slots[TLS as usize] = 32;
    cpu.slots[1] = 0x1_0000_0004;
    cpu.memory[36] = 81;
    cpu.run(X86, &[0x64, 0x67, 0x8b, 0x01]).unwrap();
    assert_eq!(cpu.slots[0], 81);
    cpu.run(X86, &[0x64, 0x67, 0x8d, 0x41, 3]).unwrap();
    assert_eq!(cpu.slots[0], 7);
    cpu.run(X86, &[0x96]).unwrap();
    assert_eq!(cpu.slots[6], 7);
    cpu.slots[7] = 36;
    cpu.memory[7] = 81;
    cpu.run(X86, &[0xac, 0xae]).unwrap(); // LODSB, SCASB
    assert_eq!(
        (
            cpu.slots[0],
            cpu.slots[6],
            cpu.slots[7],
            cpu.slots[Z as usize]
        ),
        (81, 8, 37, 1)
    );
    cpu.memory[8] = 1;
    cpu.run(X86, &[0xa6]).unwrap(); // CMPSB
    assert_eq!(cpu.slots[Z as usize], 0);
    cpu.slots[1] = 2;
    cpu.run(X86, &[0xe2, 6]).unwrap();
    assert_eq!((cpu.slots[1], cpu.slots[PC as usize]), (1, 8));
    cpu.run(X86, &[0xe2, 6]).unwrap();
    assert_eq!((cpu.slots[1], cpu.slots[PC as usize]), (0, 2));
    cpu.run(X86, &[0xe3, 6]).unwrap();
    assert_eq!(cpu.slots[PC as usize], 8);
    cpu.slots[4] = 64;
    cpu.memory[64] = 91;
    cpu.run(X86, &[0xc2, 16, 0]).unwrap();
    assert_eq!((cpu.slots[4], cpu.slots[PC as usize]), (88, 91));
    for code in [
        &[0xf0, 0x89, 0x01][..],
        &[0x0f, 0xae, 0xc0],
        &[0xc5, 0xf0, 0x28, 0xc1],
    ] {
        assert!(decode(X86, 0, code).is_err(), "{code:x?}");
    }
}
