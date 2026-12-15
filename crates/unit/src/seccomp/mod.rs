//! `SystemCallFilter=` and its siblings as the program the kernel runs on
//! every system call.

mod groups;

use std::collections::BTreeMap;

use abi::{Errno, Personality, Sysno};
use bpf::Instruction;

use self::groups::GROUPS;
use crate::config::exec::{CallFilter, Exec};

const KILL: u32 = 0x8000_0000;
const FAIL: u32 = 0x0005_0000;
const ALLOW: u32 = 0x7fff_0000;

const LOAD_WORD: u16 = 0x20;
const JUMP: u16 = 0x05;
const JUMP_EQUAL: u16 = 0x15;
const JUMP_AT_LEAST: u16 = 0x35;
const RETURN: u16 = 0x06;

/// Offsets into `struct seccomp_data`.
const NUMBER: u32 = 0;
const ARCHITECTURE: u32 = 4;

/// Numbers no table reaches. From `__X32_SYSCALL_BIT` on, x86-64 has a
/// second table, which a filter on the first would not cover.
const END: u32 = 1024;

fn call(name: &str) -> Option<Sysno> {
    let mut calls = Personality::ALL
        .into_iter()
        .flat_map(|personality| (0..END).filter_map(move |number| personality.sysno(number)));
    calls.find(|call| format!("{call:?}") == name)
}

/// Whether `name` is a call or a group a filter can hold.
pub fn is_known(name: &str) -> bool {
    GROUPS.iter().any(|(group, _)| *group == name) || call(name).is_some()
}

/// An error number by its name or value.
pub fn errno(text: &str) -> Option<u32> {
    let named = Errno::ALL
        .into_iter()
        .find(|errno| format!("{errno:?}") == text);
    match named {
        Some(errno) => Some(errno as u32),
        None => text.parse().ok().filter(|number| *number < 4096),
    }
}

fn action(error: Option<&str>) -> u32 {
    match error {
        Some("kill") | None => KILL,
        Some(error) => errno(error).map_or(KILL, |number| FAIL | number),
    }
}

/// The numbers of a call or of every call of a group.
fn numbers(name: &str, personality: Personality, into: &mut Vec<u32>) {
    match GROUPS.iter().find(|(group, _)| *group == name) {
        Some((_, members)) => {
            for member in *members {
                numbers(member, personality, into);
            }
        }
        None => into.extend(call(name).and_then(|call| personality.syscall_number(call))),
    }
}

/// The program for `exec`'s filter, if it has one. A call from another
/// architecture than `personality`'s ends the process.
pub fn compile(exec: &Exec, personality: Personality) -> Option<Vec<Instruction>> {
    if exec.call_filter.is_none() && !exec.native_calls_only {
        return None;
    }
    let denied = action(exec.call_error.as_deref());
    let (rest, verdicts) = match &exec.call_filter {
        Some(filter) => (
            if filter.deny_list { ALLOW } else { denied },
            verdicts(filter, denied, personality),
        ),
        None => (ALLOW, BTreeMap::new()),
    };
    // Each range of numbers with the same verdict, by its first number.
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for number in 0..END {
        let verdict = verdicts.get(&number).copied().unwrap_or(rest);
        if ranges.last().is_none_or(|(_, last)| *last != verdict) {
            ranges.push((number, verdict));
        }
    }
    if ranges.last().is_some_and(|(_, last)| *last != rest) {
        ranges.push((END, rest));
    }
    ranges.push((0x4000_0000, KILL));

    let step = |code, k| Instruction {
        code,
        jump_true: 0,
        jump_false: 0,
        k,
    };
    let mut program = vec![
        step(LOAD_WORD, ARCHITECTURE),
        Instruction {
            jump_true: 1,
            ..step(JUMP_EQUAL, audit_architecture(personality))
        },
        step(RETURN, KILL),
        step(LOAD_WORD, NUMBER),
    ];
    search(&ranges, &mut program);
    Some(program)
}

/// The verdict on each number the filter names.
fn verdicts(filter: &CallFilter, denied: u32, personality: Personality) -> BTreeMap<u32, u32> {
    let mut verdicts = BTreeMap::new();
    let mut set = |name: &str, verdict: Option<u32>| {
        let mut named = Vec::new();
        numbers(name, personality, &mut named);
        for number in named {
            match verdict {
                Some(verdict) => verdicts.insert(number, verdict),
                None => verdicts.remove(&number),
            };
        }
    };
    if !filter.deny_list {
        set("@default", Some(ALLOW));
    }
    for entry in &filter.entries {
        let error = entry.error.as_deref().map(|error| action(Some(error)));
        let verdict = match (filter.deny_list, entry.inverted) {
            (true, false) => Some(error.unwrap_or(denied)),
            (false, false) => Some(ALLOW),
            (true, true) => None,
            (false, true) => error,
        };
        set(&entry.name, verdict);
    }
    verdicts
}

fn audit_architecture(personality: Personality) -> u32 {
    const SIXTY_FOUR_BIT: u32 = 0x8000_0000;
    const LITTLE_ENDIAN: u32 = 0x4000_0000;
    SIXTY_FOUR_BIT | LITTLE_ENDIAN | u32::from(personality.elf_machine())
}

/// A binary search for the range the loaded number is in.
fn search(ranges: &[(u32, u32)], program: &mut Vec<Instruction>) {
    if let [(_, verdict)] = ranges {
        program.push(Instruction {
            code: RETURN,
            jump_true: 0,
            jump_false: 0,
            k: *verdict,
        });
        return;
    }
    let (low, high) = ranges.split_at(ranges.len() / 2);
    let mut below = Vec::new();
    search(low, &mut below);
    let at_least = Instruction {
        code: JUMP_AT_LEAST,
        jump_true: 0,
        jump_false: 0,
        k: high[0].0,
    };
    match u8::try_from(below.len()) {
        Ok(distance) => program.push(Instruction {
            jump_true: distance,
            ..at_least
        }),
        // Conditional jumps reach no further than 255 instructions.
        Err(_) => {
            program.push(Instruction {
                jump_false: 1,
                ..at_least
            });
            program.push(Instruction {
                code: JUMP,
                jump_true: 0,
                jump_false: 0,
                k: below.len() as u32,
            });
        }
    }
    program.append(&mut below);
    search(high, program);
}
