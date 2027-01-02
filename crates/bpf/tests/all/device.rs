//! The programs that container runtimes make, what each instruction does,
//! and the programs that are refused.

use bpf::device::{Instruction, Program, Refused, Request, MAX_INSTRUCTIONS};

const NARROW: u8 = 0x04;
const WIDE: u8 = 0x07;
const JUMP: u8 = 0x05;
const BY_REGISTER: u8 = 0x08;
const WORD: u8 = 0x61;
const HALF: u8 = 0x69;
const BYTE: u8 = 0x71;
const DOUBLE: u8 = 0x79;

const AND: u8 = 0x50;
const SHIFT_RIGHT: u8 = 0x70;
const MOVE: u8 = 0xb0;
const NOT_EQUAL: u8 = 0x50;

fn new(code: u8, to: u8, from: u8, offset: i16, value: i32) -> Instruction {
    Instruction {
        code,
        to,
        from,
        offset,
        value,
    }
}

fn load(code: u8, to: u8, offset: i16) -> Instruction {
    new(code, to, 1, offset, 0)
}

fn set(to: u8, value: i32) -> Instruction {
    new(WIDE | MOVE, to, 0, 0, value)
}

const EXIT: Instruction = Instruction {
    code: 0x95,
    to: 0,
    from: 0,
    offset: 0,
    value: 0,
};

fn check(program: &[Instruction]) -> Result<Program, Refused> {
    Program::check(program.to_vec())
}

fn refusal(program: &[Instruction]) -> Refused {
    check(program).expect_err("a program to refuse")
}

fn request(text: &str, major: u32, minor: u32) -> Request {
    let has = |letter: char| text.contains(letter);
    Request {
        block: has('b'),
        make: has('m'),
        read: has('r'),
        write: has('w'),
        major,
        minor,
    }
}

/// A list of devices as crun and runc compile it: `(kind, access, major,
/// minor, allowed)`, the first match decides and the rest is refused.
fn list(rules: &[(&str, &str, i32, i32, bool)]) -> Vec<Instruction> {
    let mut program = vec![
        load(WORD, 2, 0),
        new(NARROW | AND, 2, 0, 0, 0xffff),
        load(WORD, 3, 0),
        new(NARROW | SHIFT_RIGHT, 3, 0, 0, 16),
        load(WORD, 4, 4),
        load(WORD, 5, 8),
    ];
    for &(kind, access, major, minor, allowed) in rules {
        let bit = |letter: char, bit: i32| if access.contains(letter) { bit } else { 0 };
        let access = bit('m', 1) | bit('r', 2) | bit('w', 4);
        let mut tests = vec![new(
            JUMP | NOT_EQUAL,
            2,
            0,
            0,
            if kind == "b" { 1 } else { 2 },
        )];
        if access != 7 {
            tests.push(new(NARROW | MOVE | BY_REGISTER, 1, 3, 0, 0));
            tests.push(new(NARROW | AND, 1, 0, 0, access));
            tests.push(new(JUMP | NOT_EQUAL | BY_REGISTER, 1, 3, 0, 0));
        }
        for (register, number) in [(4, major), (5, minor)] {
            if number >= 0 {
                tests.push(new(JUMP | NOT_EQUAL, register, 0, 0, number));
            }
        }
        let count = tests.len();
        for (at, test) in tests.iter_mut().enumerate() {
            if test.code & 0x07 == JUMP {
                test.offset = (count - at - 1 + 2) as i16;
            }
        }
        program.extend(tests);
        program.extend([set(0, allowed.into()), EXIT]);
    }
    program.extend([set(0, 0), EXIT]);
    program
}

#[test]
fn a_list_of_devices() {
    let rules = [
        ("c", "rwm", 1, 3, true),
        ("c", "rw", 5, -1, true),
        ("b", "r", -1, -1, true),
        ("c", "m", -1, -1, true),
        ("b", "m", -1, -1, true),
    ];
    let program = check(&list(&rules)).expect("the program");
    for (asked, major, minor, allowed) in [
        ("crw", 1, 3, true),
        ("cm", 1, 3, true),
        ("cr", 1, 5, false),
        ("crw", 5, 77, true),
        ("cm", 200, 1, true),
        ("br", 8, 1, true),
        ("brw", 8, 1, false),
        ("bm", 8, 1, true),
        ("bw", 1, 3, false),
    ] {
        let answer = program.allows(request(asked, major, minor));
        assert_eq!(answer, allowed, "{asked} {major}:{minor}");
    }
}

/// Runs `program` after putting `left` in register 0 and `right` in 2, and
/// says whether that leaves `want`.
fn leaves(program: &[Instruction], left: i32, right: i32, want: i32) -> bool {
    let mut all = vec![set(0, left), set(2, right)];
    all.extend(program);
    all.extend([
        set(3, want),
        new(JUMP | 0x10 | BY_REGISTER, 0, 3, 2, 0),
        set(0, 0),
        EXIT,
        set(0, 1),
        EXIT,
    ]);
    let program = check(&all).expect("the program");
    program.allows(request("cr", 0, 0))
}

#[test]
fn arithmetic() {
    for (operation, left, right, wide, narrow) in [
        (0x00, 7, -9, -2, None),
        (0x10, 7, 9, -2, None),
        (0x20, -3, 5, -15, None),
        (0x30, 7, 2, 3, Some(3)),
        (0x30, 7, 0, 0, Some(0)),
        (0x40, 6, 9, 15, Some(15)),
        (0x50, 6, 12, 4, Some(4)),
        (0x60, 1, 4, 16, Some(16)),
        (0x60, 1, 68, 16, Some(16)),
        (0x70, 64, 3, 8, Some(8)),
        (0x90, 7, 4, 3, Some(3)),
        (0x90, 7, 0, 7, Some(7)),
        (0xa0, 6, 12, 10, Some(10)),
        (0xb0, 6, 12, 12, Some(12)),
        (0xc0, -16, 2, -4, None),
    ] {
        let by_register = new(WIDE | operation | BY_REGISTER, 0, 2, 0, 0);
        assert!(leaves(&[by_register], left, right, wide), "{operation:#x}");
        if let Some(narrow) = narrow {
            let by_register = new(NARROW | operation | BY_REGISTER, 0, 2, 0, 0);
            assert!(
                leaves(&[by_register], left, right, narrow),
                "{operation:#x}"
            );
        }
    }
    let negate = |class: u8| new(class | 0x80, 0, 0, 0, 0);
    assert!(leaves(&[negate(WIDE)], 5, 0, -5));
    // The upper half is clear after an operation on the lower one.
    let up = new(WIDE | SHIFT_RIGHT, 0, 0, 0, 32);
    assert!(leaves(&[negate(NARROW), up], 5, 0, 0));
    assert!(!leaves(&[negate(WIDE), up], 5, 0, 0));
}

#[test]
fn comparisons() {
    // For -1 and 1: equal, above, at least, a common bit, not equal, the
    // signed above and at least, below, at most, and the signed ones.
    for (test, holds) in [
        (0x10, false),
        (0x20, true),
        (0x30, true),
        (0x40, true),
        (0x50, true),
        (0x60, false),
        (0x70, false),
        (0xa0, false),
        (0xb0, false),
        (0xc0, true),
        (0xd0, true),
    ] {
        for class in [JUMP, 0x06] {
            for by_register in [false, true] {
                let branch = match by_register {
                    true => new(class | test | BY_REGISTER, 2, 3, 2, 0),
                    false => new(class | test, 2, 0, 2, 1),
                };
                let program = [
                    set(2, -1),
                    set(3, 1),
                    branch,
                    set(0, 0),
                    EXIT,
                    set(0, 1),
                    EXIT,
                ];
                let program = check(&program).expect("the program");
                let answer = program.allows(request("cr", 0, 0));
                assert_eq!(answer, holds, "{test:#x} in class {class}");
            }
        }
    }
}

#[test]
fn the_first_field_is_read_in_parts() {
    for (instruction, want) in [
        (load(HALF, 0, 0), 1),
        (load(HALF, 0, 2), 6),
        (load(BYTE, 0, 0), 1),
        (load(BYTE, 0, 2), 6),
        (load(BYTE, 0, 3), 0),
        (load(WORD, 0, 4), 8),
        (load(WORD, 0, 8), 17),
    ] {
        let program = [
            instruction,
            new(WIDE | 0x10, 0, 0, 0, want),
            new(JUMP | 0x10, 0, 0, 2, 0),
            set(0, 0),
            EXIT,
            set(0, 1),
            EXIT,
        ];
        let program = check(&program).expect("the program");
        assert!(program.allows(request("brw", 8, 17)), "{instruction:?}");
    }
    for wrong in [
        load(HALF, 0, 1),
        load(HALF, 0, 4),
        load(BYTE, 0, 8),
        load(WORD, 0, 2),
        load(WORD, 0, 12),
        load(WORD, 0, -4),
        load(WORD, 0, i16::MIN),
    ] {
        assert_eq!(refusal(&[wrong, EXIT]), Refused::Load(0), "{wrong:?}");
    }
    assert_eq!(refusal(&[load(DOUBLE, 0, 0), EXIT]), Refused::Operation(0));
}

#[test]
fn registers_hold_a_number_where_they_are_used() {
    assert_eq!(refusal(&[EXIT]), Refused::Unset(0));
    let copy = |to, from| new(WIDE | MOVE | BY_REGISTER, to, from, 0, 0);
    assert_eq!(refusal(&[copy(0, 5), EXIT]), Refused::Unset(0));
    // The request itself is no number, and neither is a part of its address.
    assert_eq!(refusal(&[copy(0, 1), EXIT]), Refused::Unset(1));
    let half = new(NARROW | MOVE | BY_REGISTER, 0, 1, 0, 0);
    assert_eq!(refusal(&[half, EXIT]), Refused::Unset(0));
    let add = new(WIDE, 1, 0, 0, 4);
    assert_eq!(refusal(&[add, set(0, 0), EXIT]), Refused::Unset(0));
    // Nor is the frame pointer, and nothing is stored there.
    assert_eq!(refusal(&[copy(0, 10), EXIT]), Refused::Unset(0));
    assert_eq!(refusal(&[set(10, 0), EXIT]), Refused::Register(0));
    assert_eq!(refusal(&[set(11, 0), EXIT]), Refused::Register(0));
    // A copy of the request is as good as it.
    let program = [copy(6, 1), new(WORD, 0, 6, 4, 0), EXIT];
    assert!(check(&program).is_ok());
    // One way sets the register and the other does not.
    let program = [
        load(WORD, 2, 0),
        new(JUMP | NOT_EQUAL, 2, 0, 1, 0),
        set(0, 1),
        EXIT,
    ];
    assert_eq!(refusal(&program), Refused::Unset(3));
}

#[test]
fn every_way_goes_forward_to_an_exit() {
    let jump = |offset| new(JUMP, 0, 0, offset, 0);
    assert_eq!(refusal(&[]), Refused::Length);
    assert_eq!(refusal(&vec![EXIT; MAX_INSTRUCTIONS + 1]), Refused::Length);
    assert_eq!(refusal(&[set(0, 1)]), Refused::Jump(0));
    assert_eq!(refusal(&[set(0, 1), jump(-2), EXIT]), Refused::Jump(1));
    assert_eq!(refusal(&[set(0, 1), jump(-1), EXIT]), Refused::Jump(1));
    assert_eq!(refusal(&[set(0, 1), jump(1), EXIT]), Refused::Jump(1));
    let program = [set(0, 1), jump(1), EXIT, EXIT];
    assert_eq!(refusal(&program), Refused::Unreachable(2));
    let far = new(0x06, 0, 0, 0, i32::MAX);
    assert_eq!(refusal(&[set(0, 1), far, EXIT]), Refused::Jump(1));
    let narrow = new(0x06, 0, 0, 0, 0);
    let program = check(&[set(0, 1), narrow, EXIT]).expect("the program");
    assert!(program.allows(request("cr", 1, 1)));
}

#[test]
fn what_the_language_lacks() {
    for wrong in [
        // A map, a call, the stack and an atomic operation.
        new(0x18, 0, 1, 0, 3),
        new(0x85, 0, 0, 0, 1),
        new(0x7b, 10, 0, -8, 0),
        new(0xdb, 10, 0, -8, 0),
        // A byte swap and a signed division.
        new(0xd4, 0, 0, 0, 16),
        new(WIDE | 0x30, 0, 0, 1, 2),
        // Something in a field that is not used.
        new(WIDE | MOVE, 0, 3, 0, 1),
        new(WIDE | MOVE | BY_REGISTER, 0, 1, 0, 1),
        new(WIDE | 0x80, 0, 0, 0, 1),
        new(0x95, 0, 0, 0, 1),
    ] {
        assert_eq!(refusal(&[wrong, EXIT]), Refused::Operation(0), "{wrong:?}");
    }
    for (operation, value) in [(0x30, 0), (0x90, 0), (0x60, 64), (0x70, -1), (0xc0, 64)] {
        let wrong = new(WIDE | operation, 0, 0, 0, value);
        assert_eq!(refusal(&[set(0, 1), wrong, EXIT]), Refused::Constant(1));
    }
    let shift = new(NARROW | 0x60, 0, 0, 0, 32);
    assert_eq!(refusal(&[set(0, 1), shift, EXIT]), Refused::Constant(1));
}

#[test]
fn raw_instructions() {
    let bytes = [0x61, 0x12, 4, 0, 0, 0, 0, 0];
    let instruction = Instruction::decode(bytes);
    assert_eq!(instruction, load(WORD, 2, 4));
    assert_eq!(instruction.encode(), bytes);
}
