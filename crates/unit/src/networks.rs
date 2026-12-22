//! The programs that hold the sockets of a control group to
//! `SocketBindAllow=`, `SocketBindDeny=` and `RestrictNetworkInterfaces=`.
//! They answer like those of systemd's `socket-bind.bpf.c` and
//! `restrict-ifaces.bpf.c`, with the rules in their code instead of in maps.

use std::io;

use bpf::device::Instruction;

use crate::config::networks::{BindRule, BindRules};

const LOAD_WORD: u8 = 0x61;
const SET: u8 = 0xb7;
const TO_BIG_ENDIAN: u8 = 0xdc;
const IF_EQUAL: u8 = 0x15;
const IF_NOT_EQUAL: u8 = 0x55;
const IF_BELOW: u8 = 0xa5;
const IF_ABOVE: u8 = 0x25;

// Fields of `struct bpf_sock_addr` and `struct __sk_buff`.
const ASKED_FAMILY: i16 = 0;
const PORT: i16 = 24;
const FAMILY: i16 = 28;
const PROTOCOL: i16 = 36;
const INTERFACE: i16 = 40;

const EXIT: Instruction = instruction(0x95, 0, 0, 0, 0);

const fn instruction(code: u8, to: u8, from: u8, offset: i16, value: i32) -> Instruction {
    Instruction {
        code,
        to,
        from,
        offset,
        value,
    }
}

/// The result of the program.
const fn give(value: bool) -> Instruction {
    instruction(SET, 0, 0, 0, value as i32)
}

const fn load(to: u8, field: i16) -> Instruction {
    instruction(LOAD_WORD, to, 1, field, 0)
}

/// Adds a jump over what follows to each of `tests`, then the end of the
/// program for what passes them all.
fn end_if(code: &mut Vec<Instruction>, tests: &[(u8, u8, i32)]) {
    for (at, &(unless, register, value)) in tests.iter().enumerate() {
        let over = (tests.len() - at) as i16;
        code.push(instruction(unless, register, 0, over, value));
    }
    code.push(EXIT);
}

/// What runs when a socket of `family` is bound. None if nothing is denied to
/// any.
pub fn bind_program(rules: &BindRules, family: i32) -> Option<Vec<Instruction>> {
    let ours = |rule: &&BindRule| rule.family == 0 || rule.family == family;
    if !rules.deny.iter().any(|rule| ours(&rule)) {
        return None;
    }
    let mut code = vec![give(true)];
    // The kernel deals with an address of another family than the socket's.
    for field in [ASKED_FAMILY, FAMILY] {
        code.push(load(2, field));
        code.push(instruction(IF_EQUAL, 2, 0, 1, family));
        code.push(EXIT);
    }
    code.extend([
        load(3, PROTOCOL),
        load(4, PORT),
        instruction(TO_BIG_ENDIAN, 4, 0, 0, 16),
    ]);
    for (list, allowed) in [(&rules.allow, true), (&rules.deny, false)] {
        code.push(give(allowed));
        for rule in list.iter().filter(ours) {
            let mut tests = Vec::new();
            if rule.protocol != 0 {
                tests.push((IF_NOT_EQUAL, 3, rule.protocol));
            }
            if let Some((first, last)) = rule.range() {
                tests.push((IF_BELOW, 4, first.into()));
                tests.push((IF_ABOVE, 4, last.into()));
            }
            end_if(&mut code, &tests);
            if tests.is_empty() {
                // It is about every socket. The kernel refuses programs with
                // parts that nothing leads to.
                return Some(code);
            }
        }
    }
    code.extend([give(true), EXIT]);
    Some(code)
}

/// What runs for each packet that passes one of the interfaces with these
/// numbers, or any other one. Those of `listed` pass if `allow`, and the
/// others if not.
pub fn interface_program(allow: bool, listed: &[u32]) -> Vec<Instruction> {
    let mut code = vec![load(2, INTERFACE), give(allow)];
    for &index in listed {
        end_if(&mut code, &[(IF_NOT_EQUAL, 2, index as i32)]);
    }
    code.extend([give(!allow), EXIT]);
    code
}

/// Puts the programs `new`, the first for hook 0 and so on, in place of those
/// in `held`. `change` attaches a program to a hook or takes it away.
///
/// The old ones hold until all of the new ones do, and stay if one of those
/// cannot be attached. Then the new ones are what `held` has. An old one that
/// cannot be taken away does not change that, like in systemd: at worst the
/// group may do less than its unit says.
pub fn replace_programs<P>(
    held: &mut Vec<P>,
    new: Vec<P>,
    mut change: impl FnMut(&P, usize, bool) -> io::Result<()>,
) -> io::Result<()> {
    for (hook, program) in new.iter().enumerate() {
        if let Err(error) = change(program, hook, true) {
            for (hook, program) in new[..hook].iter().enumerate() {
                let _ = change(program, hook, false);
            }
            return Err(error);
        }
    }
    for (hook, program) in std::mem::replace(held, new).iter().enumerate() {
        let _ = change(program, hook, false);
    }
    Ok(())
}
