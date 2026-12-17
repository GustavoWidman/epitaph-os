//! Generate operand forms from the independent decoder's CPUID tables.
//! The boot test executes this same inventory with randomized operands.

extern crate std;
use super::*;
use alloc::{collections::BTreeMap, format, string::String};
use core::fmt::Write;
use iced_x86::{Code, CpuidFeature as Feature, Decoder, DecoderOptions};

fn required(code: Code) -> bool {
    use Feature::*;
    code.op_code().mode64()
        && code.encoding() == iced_x86::EncodingKind::Legacy
        && (matches!(code, Code::Lahf | Code::Sahf | Code::Pause)
            || code.cpuid_features().iter().any(|f| {
                matches!(
                    f,
                    SSE | SSE2
                        | SSE3
                        | SSSE3
                        | SSE4_1
                        | SSE4_2
                        | MMX
                        | FXSR
                        | CX8
                        | CMPXCHG16B
                        | CMOV
                        | POPCNT
                        | MOVBE
                        | AES
                        | SHA
                        | PCLMULQDQ
                )
            }))
}

#[test]
fn inventory() {
    let mut forms = BTreeMap::new();
    let mut add = |bytes: &[u8]| {
        let i = Decoder::new(64, bytes, DecoderOptions::NONE).decode();
        if !required(i.code()) {
            return;
        }
        let mem = i.memory_base() != iced_x86::Register::None;
        let key = (i.code(), mem);
        let bytes = &bytes[..i.len()];
        let current = forms.entry(key).or_insert_with(|| bytes.to_vec());
        if current.len() > bytes.len() {
            *current = bytes.to_vec()
        }
    };
    for prefix in [
        &[][..],
        &[0x66],
        &[0xf2],
        &[0xf3],
        &[0x66, 0xf2],
        &[0x66, 0xf3],
    ] {
        for wide in [false, true] {
            for map in [&[0x0f][..], &[0x0f, 0x38], &[0x0f, 0x3a]] {
                for op in 0..=0xff {
                    // Only RSI-relative memory and register numbers 0,1.
                    // Groups use the reg field as an opcode extension.
                    let groups = if map.len() == 1 && matches!(op, 0x18 | 0x71..=0x73 | 0xae | 0xc7)
                    {
                        8
                    } else {
                        1
                    };
                    for group in 0..groups {
                        for rm in [0xc1, 0x06, 0xc0] {
                            let mut b = prefix.to_vec();
                            if wide {
                                b.push(0x48)
                            }
                            b.extend(map);
                            b.extend([op, rm | (group << 3), 0x35]);
                            add(&b)
                        }
                    }
                }
            }
        }
    }
    for op in [0x9e, 0x9f, 0xdb, 0xdd, 0xdf] {
        add(&[op, 0x0e]);
    }
    for modrm in 0xe8..=0xff {
        add(&[0x0f, 0xae, modrm])
    }
    for op in [0xda, 0xdb, 0xdf] {
        for group in 0..=6 {
            add(&[op, 0xc1 | group << 3])
        }
    }
    add(&[0xf3, 0x90]);
    verify(
        forms,
        required,
        include_str!("../../../../tests/translate/v2.txt"),
    );
}

type Forms = BTreeMap<(Code, bool), Vec<u8>>;

fn verify(forms: Forms, required: fn(Code) -> bool, recorded: &str) {
    let missing: Vec<_> = Code::values()
        .filter(|&c| {
            required(c) && !forms.contains_key(&(c, false)) && !forms.contains_key(&(c, true))
        })
        .collect();
    let mut inventory = String::new();
    let mut illegal = Vec::new();
    let mut previous = None;
    for ((code, _), bytes) in forms {
        if previous != Some(code) {
            if previous.is_some() {
                inventory.push('\n')
            }
            write!(inventory, "{code:?}").unwrap();
            previous = Some(code);
        }
        inventory.push(' ');
        for b in &bytes {
            write!(inventory, "{b:02x}").unwrap();
        }
        for host in [Arm, X86] {
            if translate(X86, host, Features::default(), 0, &bytes).is_err() {
                illegal.push(format!("{code:?} {bytes:02x?}"));
                break;
            }
        }
    }
    inventory.push('\n');
    assert!(
        missing.is_empty() && illegal.is_empty(),
        "missing {missing:?}\nillegal {illegal:?}"
    );
    let mut expected = String::new();
    for line in recorded.lines().filter(|line| !line.starts_with('#')) {
        let (encoding, digest) = line.rsplit_once(' ').unwrap();
        u64::from_str_radix(digest, 16).unwrap();
        writeln!(expected, "{encoding}").unwrap();
    }
    assert_eq!(expected, inventory);
}

fn avx(code: Code) -> bool {
    // A VEX encoding can require another extension, e.g. GFNI.
    let features = code.cpuid_features();
    code.op_code().mode64()
        && code.encoding() == iced_x86::EncodingKind::VEX
        && !features.is_empty()
        && features.iter().all(|f| {
            matches!(
                f,
                Feature::AVX
                    | Feature::AVX2
                    | Feature::F16C
                    | Feature::FMA
                    | Feature::AES
                    | Feature::PCLMULQDQ
            )
        })
}

#[test]
fn avx_inventory() {
    let mut forms = BTreeMap::new();
    for map in 1..=3 {
        for op in 0..=255 {
            for control in 0x68..=0x7f {
                for wide in [0, 128] {
                    let gather = map == 2 && matches!(op, 0x90..=0x93);
                    let operands: &[u8] = if gather {
                        &[4]
                    } else if map == 1 && op == 0xae {
                        &[0x16, 0x1e]
                    } else if map == 1 && matches!(op, 0x71..=0x73) {
                        &[0xd1, 0xd9, 0xe1, 0xf1, 0xf9]
                    } else {
                        &[0xc1, 6]
                    };
                    for &rm in operands {
                        let bytes = [
                            0xc4,
                            0xe0 | map,
                            wide | control,
                            op,
                            rm,
                            if gather { 0x1e } else { 0x35 },
                        ];
                        let decoded = Decoder::new(64, &bytes, DecoderOptions::NONE).decode();
                        let code = decoded.code();
                        if !avx(code) {
                            continue;
                        }
                        let bytes = &bytes[..decoded.len()];
                        let memory = decoded.memory_base() != iced_x86::Register::None;
                        forms
                            .entry((code, memory))
                            .or_insert_with(|| bytes.to_vec());
                    }
                }
            }
        }
    }
    verify(
        forms,
        avx,
        include_str!("../../../../tests/translate/avx.txt"),
    );
}

#[path = "../../../../tests/translate/bmi.rs"]
mod bmi;

#[test]
fn bit_manipulation_inventory() {
    let mut forms = BTreeMap::new();
    let features = Features {
        guest_bit_counts: true,
        ..Features::default()
    };
    let mut add = |bytes: &[u8]| {
        let i = Decoder::new(64, bytes, DecoderOptions::NONE).decode();
        assert_eq!(i.len(), bytes.len());
        let memory = i.memory_base() != iced_x86::Register::None;
        assert!(forms.insert((i.code(), memory), ()).is_none());
        for host in [Arm, X86] {
            translate(X86, host, features, 0, bytes).unwrap();
        }
    };
    for rm in [0xc1, 6] {
        for bits in [32, 64] {
            for (op, prefix, group) in bmi::BMI {
                let mut bytes = bmi::vex(op, prefix, bits, 0, group, rm).to_vec();
                if op == 0xf0 {
                    bytes.push(5);
                }
                add(&bytes);
            }
        }
        for (_, prefix) in bmi::COUNTS {
            for op in [0xbc, 0xbd] {
                let mut bytes = prefix.to_vec();
                bytes.extend([op, rm]);
                add(&bytes);
            }
        }
    }
    for code in Code::values().filter(|c| {
        c.op_code().mode64()
            && matches!(
                c.cpuid_features(),
                [Feature::BMI1 | Feature::BMI2 | Feature::LZCNT]
            )
    }) {
        for memory in [false, true] {
            assert!(
                forms.remove(&(code, memory)).is_some(),
                "missing {code:?} memory={memory}"
            );
        }
    }
    assert!(forms.is_empty(), "{forms:?}");
}

#[test]
fn gather_requires_distinct_registers_and_vsib() {
    for (rm, sib) in [
        (4, 6),       // index aliases the destination
        (4, 0x16),    // index aliases the mask
        (0x14, 0x1e), // destination aliases the mask
        (6, 0),       // no SIB
        (0xc4, 0),    // register source
    ] {
        let bytes = [0xc4, 0xe2, 0x6d, 0x90, rm, sib];
        assert!(decode(X86, 0, &bytes).is_err(), "{bytes:02x?}");
    }
}
