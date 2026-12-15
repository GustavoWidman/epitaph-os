//! Classic BPF for a table of what becomes of each system call.

use bpf::Instruction;

const LOAD_WORD: u16 = 0x20;
const AND: u16 = 0x54;
const JUMP: u16 = 0x05;
const JUMP_EQUAL: u16 = 0x15;
const JUMP_AT_LEAST: u16 = 0x35;
const JUMP_SET: u16 = 0x45;
const RETURN: u16 = 0x06;

const ALLOW: u32 = 0x7fff_0000;

/// Offsets into `struct seccomp_data`.
const NUMBER: u32 = 0;
const ARCHITECTURE: u32 = 4;
const ARGUMENTS: u32 = 16;

/// A test of the low half of one argument, by its index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Test {
    /// One of these bits is set.
    AnyBit(u32, u32),
    /// All of these bits are set.
    AllBits(u32, u32),
    OneOf(u32, Vec<u32>),
    NoneOf(u32, Vec<u32>),
}

/// What becomes of a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Rule {
    Always(u32),
    /// It is allowed unless all tests of one of these hold, which gives the
    /// verdict.
    Unless(Vec<(Vec<Test>, u32)>),
}

fn step(code: u16, k: u32) -> Instruction {
    Instruction {
        code,
        jump_true: 0,
        jump_false: 0,
        k,
    }
}

/// The program for each architecture's calls, as ranges of numbers by their
/// first. Any other architecture gets `other`.
pub(super) fn assemble(sections: &[(u32, Vec<(u32, Rule)>)], other: u32) -> Vec<Instruction> {
    let mut program = vec![step(LOAD_WORD, ARCHITECTURE)];
    for (architecture, ranges) in sections {
        let mut section = vec![step(LOAD_WORD, NUMBER)];
        search(ranges, &mut section);
        // Conditional jumps reach no further than 255 instructions.
        program.push(Instruction {
            jump_true: 1,
            ..step(JUMP_EQUAL, *architecture)
        });
        program.push(step(JUMP, section.len() as u32));
        program.append(&mut section);
    }
    program.push(step(RETURN, other));
    program
}

/// A binary search for the range the loaded number is in.
fn search(ranges: &[(u32, Rule)], program: &mut Vec<Instruction>) {
    if let [(_, rule)] = ranges {
        return apply(rule, program);
    }
    let (low, high) = ranges.split_at(ranges.len() / 2);
    let mut below = Vec::new();
    search(low, &mut below);
    let at_least = step(JUMP_AT_LEAST, high[0].0);
    match u8::try_from(below.len()) {
        Ok(distance) => program.push(Instruction {
            jump_true: distance,
            ..at_least
        }),
        Err(_) => {
            program.push(Instruction {
                jump_false: 1,
                ..at_least
            });
            program.push(step(JUMP, below.len() as u32));
        }
    }
    program.append(&mut below);
    search(high, program);
}

fn apply(rule: &Rule, program: &mut Vec<Instruction>) {
    let refusals = match rule {
        Rule::Always(verdict) => return program.push(step(RETURN, *verdict)),
        Rule::Unless(refusals) => refusals,
    };
    for (tests, verdict) in refusals {
        // From the last test back, so that each knows how far the end is.
        let mut block = vec![step(RETURN, *verdict)];
        for test in tests.iter().rev() {
            let mut whole = check(test, block.len());
            whole.append(&mut block);
            block = whole;
        }
        program.append(&mut block);
    }
    program.push(step(RETURN, ALLOW));
}

/// Goes on if `test` holds, and else skips `rest` instructions more. The
/// lists are a handful of numbers, within the reach of a conditional jump.
fn check(test: &Test, rest: usize) -> Vec<Instruction> {
    let load = |argument: &u32| step(LOAD_WORD, ARGUMENTS + 8 * argument);
    let rest = rest as u8;
    match test {
        Test::AnyBit(argument, bits) => vec![
            load(argument),
            Instruction {
                jump_false: rest,
                ..step(JUMP_SET, *bits)
            },
        ],
        Test::AllBits(argument, bits) => vec![
            load(argument),
            step(AND, *bits),
            Instruction {
                jump_false: rest,
                ..step(JUMP_EQUAL, *bits)
            },
        ],
        Test::NoneOf(argument, values) => {
            let mut code = vec![load(argument)];
            for (at, value) in values.iter().enumerate() {
                code.push(Instruction {
                    jump_true: (values.len() - at - 1) as u8 + rest,
                    ..step(JUMP_EQUAL, *value)
                });
            }
            code
        }
        Test::OneOf(argument, values) => {
            let mut code = vec![load(argument)];
            for (at, value) in values.iter().enumerate() {
                code.push(Instruction {
                    jump_true: (values.len() - at) as u8,
                    ..step(JUMP_EQUAL, *value)
                });
            }
            code.push(step(JUMP, u32::from(rest)));
            code
        }
    }
}
