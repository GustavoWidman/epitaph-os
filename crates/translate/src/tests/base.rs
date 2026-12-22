//! Compare the integer and x87 instructions that every x86-64 CPU has with
//! those of an independent decoder.

extern crate std;
use super::*;
use alloc::{collections::BTreeSet, format};
use iced_x86::{Code, CpuidFeature as Feature, Decoder, DecoderOptions};

/// What the translator refuses though every CPU has it.
const REFUSED: [Code; 52] = [
    // The x87's transcendentals.
    Code::F2xm1,
    Code::Fyl2x,
    Code::Fyl2xp1,
    Code::Fpatan,
    Code::Fptan,
    Code::Fsin,
    Code::Fcos,
    Code::Fsincos,
    // Far pointers. A program has one code segment and no others to go to.
    Code::Call_m1616,
    Code::Call_m1632,
    Code::Call_m1664,
    Code::Jmp_m1616,
    Code::Jmp_m1632,
    Code::Jmp_m1664,
    Code::Retfw,
    Code::Retfd,
    Code::Retfq,
    Code::Retfw_imm16,
    Code::Retfd_imm16,
    Code::Retfq_imm16,
    Code::Iretw,
    Code::Iretd,
    Code::Iretq,
    Code::Lss_r16_m1616,
    Code::Lss_r32_m1632,
    Code::Lss_r64_m1664,
    Code::Lfs_r16_m1616,
    Code::Lfs_r32_m1632,
    Code::Lfs_r64_m1664,
    Code::Lgs_r16_m1616,
    Code::Lgs_r32_m1632,
    Code::Lgs_r64_m1664,
    // The kernel's tables, which UMIP keeps from programs.
    Code::Sgdt_m1664,
    Code::Sidt_m1664,
    Code::Sldt_rm16,
    Code::Sldt_r32m16,
    Code::Sldt_r64m16,
    Code::Str_rm16,
    Code::Str_r32m16,
    Code::Str_r64m16,
    Code::Smsw_rm16,
    Code::Smsw_r32m16,
    Code::Smsw_r64m16,
    // These raise #UD on a CPU as well.
    Code::Ud0_r16_rm16,
    Code::Ud0_r32_rm32,
    Code::Ud0_r64_rm64,
    Code::Ud1_r16_rm16,
    Code::Ud1_r32_rm32,
    Code::Ud1_r64_rm64,
    Code::Ud2,
    // A debugger's breakpoint, and an operand size that has no defined result.
    Code::Int1,
    Code::Bswap_r16,
];

fn base(code: Code) -> bool {
    use Feature::*;
    code.cpuid_features().iter().all(|f| {
        matches!(
            f,
            INTEL8086
                | INTEL186
                | INTEL286
                | INTEL386
                | INTEL486
                | X64
                | FPU
                | FPU287
                | FPU387
                | CMOV
                | CPUID
                | TSC
                | SYSCALL
                | CLFSH
                | CX8
                | CMPXCHG16B
                | MULTIBYTENOP
                | PAUSE
        )
    })
}

/// Every opcode of the four maps under each prefix that selects an
/// instruction, with a register and an address for each group.
fn forms() -> impl Iterator<Item = Vec<u8>> {
    const PREFIXES: [&[u8]; 9] = [
        &[],
        &[0x66],
        &[0xf3],
        &[0xf2],
        &[0x48],
        &[0x66, 0x48],
        &[0xf3, 0x48],
        &[0xf2, 0x48],
        &[0xf0],
    ];
    const MAPS: [&[u8]; 4] = [&[], &[0x0f], &[0x0f, 0x38], &[0x0f, 0x3a]];
    PREFIXES.into_iter().flat_map(|prefix| {
        MAPS.into_iter().flat_map(move |map| {
            (0..=255).flat_map(move |op| {
                modrms(map, op).map(move |modrm| {
                    let mut bytes = [prefix, map, &[op, modrm, 1]].concat();
                    bytes.resize(15, 0);
                    bytes
                })
            })
        })
    })
}

/// The x87 opcodes have an instruction for each register operand.
fn modrms(map: &[u8], op: u8) -> impl Iterator<Item = u8> {
    let x87 = map.is_empty() && (0xd8..=0xdf).contains(&op);
    let registers = if x87 { 0xc0..=0xff } else { 0..=0 };
    (0..8)
        .flat_map(|group| [0xc1 | group << 3, 0x06 | group << 3])
        .chain(registers.filter(move |_| x87))
}

#[test]
fn base_instructions_match_an_independent_decoder() {
    let mut refused = BTreeSet::new();
    let mut wrong = Vec::new();
    for bytes in forms() {
        let expected = Decoder::new(64, &bytes, DecoderOptions::NONE).decode();
        match decode(X86, 0, &bytes) {
            Ok(_) if expected.is_invalid() => wrong.push(format!("not refused: {bytes:02x?}")),
            Ok((ops, _)) => {
                let next = ops.get(1).map(|op| op.pc);
                if next.is_some_and(|pc| pc != expected.len() as u64) {
                    wrong.push(format!("length {next:?}: {bytes:02x?}"));
                }
            }
            Err(_) if !expected.is_invalid() && base(expected.code()) => {
                refused.insert(expected.code());
            }
            Err(_) => {}
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let listed: BTreeSet<_> = REFUSED.into_iter().collect();
    let missing: Vec<_> = refused.difference(&listed).collect();
    let supported: Vec<_> = listed.difference(&refused).collect();
    assert!(
        missing.is_empty() && supported.is_empty(),
        "missing {missing:?}\nlisted but supported {supported:?}"
    );
}
