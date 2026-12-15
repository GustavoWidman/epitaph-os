use backtrace::{Machine, Text};

const BASE: u64 = 0xffff_ffff_8000_0000;

/// Whether a return address right behind `code` counts as one, with `code`
/// 64 bytes into a page of filler that is no call.
fn behind(machine: Machine, code: &[u8]) -> bool {
    let mut bytes = vec![0u8; 4096];
    bytes[64..64 + code.len()].copy_from_slice(code);
    let text = Text {
        machine,
        base: BASE,
        bytes: &bytes,
    };
    text.follows_call(BASE + 64 + code.len() as u64)
}

#[test]
fn x86_64_calls() {
    let x86 = |code: &[u8]| behind(Machine::X86_64, code);
    assert!(x86(&[0xe8, 0x10, 0, 0, 0]), "call forward");
    assert!(x86(&[0xe8, 0xe0, 0xff, 0xff, 0xff]), "call back");
    assert!(x86(&[0xff, 0xd0]), "call rax");
    assert!(x86(&[0x41, 0xff, 0xd7]), "call r15");
    assert!(x86(&[0xff, 0x10]), "call [rax]");
    assert!(x86(&[0xff, 0x50, 0x18]), "call [rax+0x18]");
    assert!(x86(&[0xff, 0x14, 0xc8]), "call [rax+rcx*8]");
    assert!(x86(&[0xff, 0x54, 0x24, 0x08]), "call [rsp+8]");
    assert!(x86(&[0xff, 0x15, 0, 1, 0, 0]), "call [rip+0x100]");
    assert!(x86(&[0xff, 0x94, 0x24, 0, 1, 0, 0]), "call [rsp+0x100]");

    assert!(!x86(&[0xe8, 0, 0, 0x10, 0]), "a call out of the code");
    assert!(!x86(&[0xff, 0xe0]), "jmp rax");
    assert!(!x86(&[0xff, 0x50]), "a call cut short");
    assert!(!x86(&[0x90, 0x90]), "nop");
}

#[test]
fn aarch64_calls() {
    let arm = |code: u32| behind(Machine::Aarch64, &code.to_le_bytes());
    assert!(arm(0x9400_0004), "bl forward");
    assert!(arm(0x97ff_fff8), "bl back");
    assert!(arm(0xd63f_0100), "blr x8");

    assert!(!arm(0x9410_0000), "bl out of the code");
    assert!(!arm(0x1400_0004), "b");
    assert!(!arm(0xd61f_0100), "br x8");
    assert!(!arm(0xd65f_03c0), "ret");
}

#[test]
fn only_addresses_inside_the_code_count() {
    let bytes = [0xff, 0xd0, 0x90, 0x90];
    let text = Text {
        machine: Machine::X86_64,
        base: BASE,
        bytes: &bytes,
    };
    let stack = [
        0,
        1,
        BASE - 1,
        BASE,
        BASE + 1,
        BASE + 2,
        BASE + 3,
        BASE + 4,
        u64::MAX,
        BASE + 2,
    ];
    let calls: Vec<u64> = text.calls(stack).collect();
    assert_eq!(calls, [BASE + 2, BASE + 2]);

    let text = Text {
        machine: Machine::Aarch64,
        base: BASE,
        bytes: &0xd63f_0100_d63f_0100u64.to_le_bytes(),
    };
    let calls: Vec<u64> = text.calls((0..12).map(|at| BASE + at)).collect();
    assert_eq!(calls, [BASE + 4], "an unaligned address is none");
}
