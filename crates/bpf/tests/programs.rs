//! What the checks refuse, and what checked programs compute.

use bpf::{Ancillary, Data, Instruction, Program, Refused, SeccompData, Size, MAX_INSTRUCTIONS};

const LD_IMM: u16 = 0x00;
const LDX_IMM: u16 = 0x01;
const LD_W_ABS: u16 = 0x20;
const LD_H_ABS: u16 = 0x28;
const LD_B_ABS: u16 = 0x30;
const LD_W_IND: u16 = 0x40;
const LD_MEM: u16 = 0x60;
const LDX_MEM: u16 = 0x61;
const LD_LEN: u16 = 0x80;
const LDX_LEN: u16 = 0x81;
const LDX_MSH: u16 = 0xb1;
const ST: u16 = 0x02;
const STX: u16 = 0x03;
const NEG: u16 = 0x84;
const DIV_K: u16 = 0x34;
const DIV_X: u16 = 0x3c;
const MOD_K: u16 = 0x94;
const MOD_X: u16 = 0x9c;
const LSH_K: u16 = 0x64;
const LSH_X: u16 = 0x6c;
const RSH_K: u16 = 0x74;
const JA: u16 = 0x05;
const JEQ_K: u16 = 0x15;
const RET_K: u16 = 0x06;
const RET_A: u16 = 0x16;
const TAX: u16 = 0x07;
const TXA: u16 = 0x87;

fn op(code: u16, k: u32) -> Instruction {
    Instruction {
        code,
        k,
        ..Instruction::default()
    }
}

fn branch(code: u16, k: u32, jump_true: u8, jump_false: u8) -> Instruction {
    Instruction {
        code,
        jump_true,
        jump_false,
        k,
    }
}

fn refused(raw: &[Instruction]) -> Refused {
    Program::for_packets(raw).expect_err("the program passed")
}

/// What `raw` returns for `packet`.
fn run(raw: &[Instruction], packet: &[u8]) -> u32 {
    Program::for_packets(raw)
        .expect("a valid program")
        .run(packet)
}

/// `a <code> operand`, computed with the operand in the instruction and in
/// the index register.
fn both(code: u16, a: u32, operand: u32) -> u32 {
    let constant = run(&[op(LD_IMM, a), op(code, operand), op(RET_A, 0)], &[]);
    let register = run(
        &[
            op(LD_IMM, a),
            op(LDX_IMM, operand),
            op(code | 0x08, 0),
            op(RET_A, 0),
        ],
        &[],
    );
    assert_eq!(constant, register, "{code:#x} with {operand}");
    constant
}

#[test]
fn length() {
    assert_eq!(refused(&[]), Refused::Length);
    let mut long = vec![op(LD_IMM, 0); MAX_INSTRUCTIONS - 1];
    long.push(op(RET_K, 7));
    assert_eq!(run(&long, &[]), 7);
    long.insert(0, op(LD_IMM, 0));
    assert_eq!(refused(&long), Refused::Length);
}

#[test]
fn it_must_end_with_a_return() {
    assert_eq!(refused(&[op(LD_IMM, 0)]), Refused::NoReturn);
    assert_eq!(
        refused(&[op(RET_K, 0), op(TAX, 0)]),
        Refused::NoReturn,
        "a return nothing reaches the end past"
    );
}

#[test]
fn operations_outside_the_language() {
    let allowed: Vec<u16> = (0..=u16::MAX)
        .filter(|&code| {
            // A store first, for the loads from scratch memory.
            let raw = [op(ST, 1), op(code, 1), op(RET_K, 0)];
            !matches!(Program::for_packets(&raw), Err(Refused::Operation(1)))
        })
        .collect();
    let mut want = vec![
        LD_IMM, LDX_IMM, LD_W_ABS, LD_H_ABS, LD_B_ABS, LD_W_IND, 0x48, 0x50, LD_MEM, LDX_MEM,
        LD_LEN, LDX_LEN, LDX_MSH, ST, STX, NEG, JA, RET_K, RET_A, TAX, TXA,
    ];
    for arithmetic in [0x04, 0x14, 0x24, 0x34, 0x44, 0x54, 0x64, 0x74, 0x94, 0xa4] {
        want.extend([arithmetic, arithmetic | 0x08]);
    }
    for test in [0x15, 0x25, 0x35, 0x45] {
        want.extend([test, test | 0x08]);
    }
    want.sort_unstable();
    assert_eq!(allowed, want);
}

#[test]
fn jumps_stay_inside() {
    for (skip, fits) in [(0, true), (1, true), (2, false), (u32::MAX, false)] {
        let raw = [op(JA, skip), op(RET_K, 1), op(RET_K, 2)];
        let got = Program::for_packets(&raw).map(|program| program.run(&[][..]));
        match fits {
            true => assert_eq!(got.ok(), Some(skip + 1)),
            false => assert_eq!(got.err(), Some(Refused::Jump(0))),
        }
    }
    let last = [op(RET_K, 1), op(RET_K, 2)];
    for (yes, no) in [(2, 0), (0, 2), (255, 255)] {
        let raw = [branch(JEQ_K, 0, yes, no), last[0], last[1]];
        assert_eq!(refused(&raw), Refused::Jump(0));
    }
}

#[test]
fn branches() {
    let test = |code: u16, a: u32, value: u32| {
        run(
            &[
                op(LD_IMM, a),
                branch(code, value, 1, 0),
                op(RET_K, 0),
                op(RET_K, 1),
            ],
            &[],
        ) == 1
    };
    let (equal, greater, at_least, any) = (0x15, 0x25, 0x35, 0x45);
    assert!(test(equal, 5, 5) && !test(equal, 5, 4));
    assert!(test(greater, 5, 4) && !test(greater, 5, 5));
    assert!(test(greater, u32::MAX, 1), "comparisons are unsigned");
    assert!(test(at_least, 5, 5) && !test(at_least, 4, 5));
    assert!(test(any, 6, 2) && !test(any, 4, 2));
    // Against the index register.
    let raw = [
        op(LD_IMM, 3),
        op(LDX_IMM, 3),
        branch(equal | 0x08, 9, 0, 1),
        op(RET_K, 1),
        op(RET_K, 0),
    ];
    assert_eq!(run(&raw, &[]), 1);
}

#[test]
fn arithmetic() {
    assert_eq!(both(0x04, u32::MAX, 2), 1);
    assert_eq!(both(0x14, 1, 2), u32::MAX);
    assert_eq!(both(0x24, 1 << 31, 3), 1 << 31);
    assert_eq!(both(DIV_K, u32::MAX, 2), u32::MAX / 2);
    assert_eq!(both(MOD_K, 17, 5), 2);
    assert_eq!(both(0x44, 0b1100, 0b1010), 0b1110);
    assert_eq!(both(0x54, 0b1100, 0b1010), 0b1000);
    assert_eq!(both(0xa4, 0b1100, 0b1010), 0b0110);
    assert_eq!(both(LSH_K, 3, 31), 1 << 31);
    assert_eq!(both(RSH_K, 1 << 31, 31), 1);
    assert_eq!(run(&[op(LD_IMM, 1), op(NEG, 0), op(RET_A, 0)], &[]), !0);
}

#[test]
fn division_by_zero() {
    for code in [DIV_K, MOD_K] {
        assert_eq!(
            refused(&[op(code, 0), op(RET_A, 0)]),
            Refused::Constant(0),
            "by a constant"
        );
    }
    for code in [DIV_X, MOD_X] {
        let raw = [op(LD_IMM, 9), op(code, 0), op(RET_K, 5)];
        assert_eq!(run(&raw, &[]), 0, "by the index register");
    }
}

#[test]
fn shifts_out_of_range() {
    for code in [LSH_K, RSH_K] {
        assert_eq!(refused(&[op(code, 32), op(RET_A, 0)]), Refused::Constant(0));
    }
    let raw = [op(LD_IMM, 1), op(LDX_IMM, 33), op(LSH_X, 0), op(RET_A, 0)];
    assert_eq!(run(&raw, &[]), 2, "a shift by the index register wraps");
}

#[test]
fn scratch_memory() {
    let raw = [
        op(LD_IMM, 8),
        op(ST, 15),
        op(LD_IMM, 0),
        op(LDX_MEM, 15),
        op(STX, 0),
        op(LD_MEM, 0),
        op(RET_A, 0),
    ];
    assert_eq!(run(&raw, &[]), 8);
    for code in [ST, STX, LD_MEM, LDX_MEM] {
        assert_eq!(
            refused(&[op(code, 16), op(RET_A, 0)]),
            Refused::Memory(0),
            "past the last word"
        );
    }
    assert_eq!(
        refused(&[op(LD_MEM, 3), op(RET_A, 0)]),
        Refused::Memory(0),
        "never stored"
    );
    // Stored on one way only.
    let raw = [
        branch(JEQ_K, 0, 1, 0),
        op(ST, 2),
        op(LD_MEM, 2),
        op(RET_A, 0),
    ];
    assert_eq!(refused(&raw), Refused::Memory(2));
    // Stored on both.
    let raw = [
        branch(JEQ_K, 0, 2, 0),
        op(ST, 2),
        op(JA, 1),
        op(STX, 2),
        op(LD_MEM, 2),
        op(RET_A, 0),
    ];
    assert_eq!(run(&raw, &[]), 0);
}

#[test]
fn packet_loads() {
    let packet = [0x45, 2, 3, 4, 5];
    let load = |code: u16, at: u32| run(&[op(code, at), op(RET_A, 0)], &packet);
    assert_eq!(load(LD_W_ABS, 1), 0x0203_0405, "network order");
    assert_eq!(load(LD_H_ABS, 3), 0x0405);
    assert_eq!(load(LD_B_ABS, 4), 5);
    assert_eq!(run(&[op(LD_LEN, 0), op(RET_A, 0)], &packet), 5);
    let header = [op(LDX_MSH, 0), op(TXA, 0), op(RET_A, 0)];
    assert_eq!(run(&header, &packet), 20);
    let indirect = |x: u32, k: u32| {
        let raw = [op(LDX_IMM, x), op(LD_W_IND, k), op(RET_A, 0)];
        run(&raw, &packet)
    };
    assert_eq!(indirect(1, 0), 0x0203_0405);

    // A load past the end returns 0 at once.
    let past = |code: u16, at: u32| run(&[op(code, at), op(RET_K, 9)], &packet);
    for (code, at) in [
        (LD_W_ABS, 2),
        (LD_H_ABS, 4),
        (LD_B_ABS, 5),
        (LD_W_ABS, 0xffff_efff),
        (LDX_MSH, 5),
    ] {
        assert_eq!(past(code, at), 0, "{code:#x} at {at}");
    }
    assert_eq!(indirect(u32::MAX, 2), 0, "the sum does not wrap");
}

/// A packet that came with ethertype 0x0800 as a broadcast on interface 2,
/// in VLAN 5.
struct Arrived<'a>(&'a [u8]);

impl Data for Arrived<'_> {
    fn len(&self) -> u32 {
        Data::len(self.0)
    }

    fn load(&self, offset: u32, size: Size) -> Option<u32> {
        self.0.load(offset, size)
    }

    fn ancillary(&self, what: Ancillary) -> Option<u32> {
        Some(match what {
            Ancillary::Protocol => 0x0800,
            Ancillary::PacketType => 1,
            Ancillary::Interface => 2,
            Ancillary::VlanTag => 5,
            Ancillary::VlanTagPresent => 1,
            Ancillary::VlanProtocol => 0x8100,
        })
    }
}

#[test]
fn ancillary_loads() {
    const SKF_AD_OFF: u32 = 0xffff_f000;
    let known = [(0, 0x0800), (4, 1), (8, 2), (44, 5), (48, 1), (60, 0x8100)];
    for (offset, value) in known {
        // Linux takes every size for them.
        for code in [LD_W_ABS, LD_H_ABS, LD_B_ABS] {
            let raw = [op(code, SKF_AD_OFF + offset), op(RET_A, 0)];
            let program = Program::for_packets(&raw).expect("a valid program");
            assert_eq!(program.run(&Arrived(&[])), value);
            // Nothing is known of bytes alone.
            assert_eq!(run(&raw, &[0; 64]), 0);
            assert!(Program::for_seccomp(&raw).is_err());
        }
    }
    for offset in [12, 1, 0xfff] {
        let raw = [op(LD_W_ABS, SKF_AD_OFF + offset), op(RET_A, 0)];
        assert_eq!(refused(&raw), Refused::Load(0));
    }
    // An index register does not reach them.
    let raw = [op(LDX_IMM, SKF_AD_OFF), op(LD_W_IND, 4), op(RET_A, 0)];
    let program = Program::for_packets(&raw).expect("a valid program");
    assert_eq!(program.run(&Arrived(&[0; 64])), 0);
}

/// The filter busybox udhcpc puts on its packet socket, whose packets
/// start at the IP header: UDP to port 68, and no fragment but the first.
#[test]
fn udhcpc_takes_only_dhcp_replies() {
    let program = [
        op(LD_B_ABS, 9),
        branch(JEQ_K, 17, 0, 6),
        op(LD_H_ABS, 6),
        branch(0x45, 0x1fff, 4, 0),
        op(LDX_MSH, 0),
        op(0x48, 2),
        branch(JEQ_K, 68, 0, 1),
        op(RET_K, 0x7fff_ffff),
        op(RET_K, 0),
    ];
    // A header of 24 bytes, so that the port is not at its usual place.
    let mut reply = [0u8; 40];
    reply[0] = 0x46;
    reply[9] = 17;
    reply[26..28].copy_from_slice(&68u16.to_be_bytes());
    let with = |at: usize, byte: u8| {
        let mut packet = reply;
        packet[at] = byte;
        run(&program, &packet)
    };
    assert_eq!(run(&program, &reply), 0x7fff_ffff);
    assert_eq!(with(27, 67), 0, "another port");
    assert_eq!(with(9, 6), 0, "TCP");
    assert_eq!(with(7, 1), 0, "a later fragment");
    assert_eq!(with(6, 0x40), 0x7fff_ffff, "don't fragment");
    assert_eq!(run(&program, &reply[..27]), 0, "cut inside the port");
    assert_eq!(run(&program, &[]), 0);
}

#[test]
fn seccomp_loads() {
    let mut data: SeccompData = core::array::from_fn(|index| index as u32 * 100);
    data[0] = 39;
    let check = |raw: &[Instruction]| Program::for_seccomp(raw);
    for index in 0..16u32 {
        let program = check(&[op(LD_W_ABS, index * 4), op(RET_A, 0)]).expect("a valid load");
        assert_eq!(program.run(&data), data[index as usize]);
    }
    for offset in [1, 2, 62, 64, u32::MAX - 3] {
        let got = check(&[op(LD_W_ABS, offset), op(RET_A, 0)]);
        assert_eq!(got.err(), Some(Refused::Load(0)), "at {offset}");
    }
    for code in [LD_H_ABS, LD_B_ABS, LD_W_IND, LDX_MSH, MOD_K, MOD_X] {
        let got = check(&[op(code, 4), op(RET_A, 0)]);
        assert_eq!(got.err(), Some(Refused::Operation(0)), "{code:#x}");
    }
    let length = check(&[op(LDX_LEN, 0), op(TXA, 0), op(RET_A, 0)]);
    assert_eq!(length.expect("a valid program").run(&data), 64);
}

/// The program that the instructions of `program` make.
fn again(program: &Program) -> Program {
    let raw: Vec<Instruction> = program.instructions().collect();
    Program::for_packets(&raw).expect("a valid program")
}

/// Each instruction that there is comes back, and those of the programs here
/// as they were.
#[test]
fn instructions_come_back() {
    let mut passed = 0;
    for code in 0..=u8::MAX {
        for k in [1, 15, 0xffff_f000, 0xffff_f03c] {
            let raw = [
                op(ST, 1),
                op(ST, 15),
                branch(code.into(), k, 1, 0),
                op(RET_A, 0),
                op(RET_K, 7),
            ];
            let Ok(program) = Program::for_packets(&raw) else {
                continue;
            };
            passed += 1;
            assert_eq!(again(&program), program, "{code:#x} with {k:#x}");
        }
    }
    assert!(passed > 100, "only {passed} instructions passed");
    let raw = [
        op(LD_H_ABS, 12),
        branch(JEQ_K, 0x0800, 0, 3),
        op(LD_W_ABS, 0xffff_f004),
        branch(0x4d, 0, 1, 0),
        op(RET_K, 96),
        op(RET_K, 0),
    ];
    let program = Program::for_packets(&raw).expect("a valid program");
    assert_eq!(program.instructions().len(), raw.len());
    assert!(program.instructions().eq(raw));
}

/// Every program the checks pass runs to an end within bounds, whatever is
/// in it.
#[test]
fn random_programs() {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let packet: Vec<u8> = (0..64).collect();
    let data: SeccompData = [0x0101_0101; 16];
    let mut passed = 0;
    for _ in 0..200_000 {
        let length = 1 + next() as usize % 8;
        let mut raw: Vec<Instruction> = (0..length)
            .map(|_| {
                let word = next();
                branch(
                    word as u16 & 0xff,
                    (word >> 32) as u32 % 70,
                    (word >> 16) as u8 % 4,
                    (word >> 24) as u8 % 4,
                )
            })
            .collect();
        raw.push(op(RET_A, 0));
        if let Ok(program) = Program::for_packets(&raw) {
            passed += 1;
            program.run(&packet[..]);
            assert_eq!(again(&program), program);
        }
        if let Ok(program) = Program::for_seccomp(&raw) {
            program.run(&data);
        }
    }
    assert!(passed > 1000, "only {passed} programs passed");
}
