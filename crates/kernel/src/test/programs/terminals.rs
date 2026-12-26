//! Pseudo-terminals as the next kernel gets them.

use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};

use handover::{
    parts::{Devpts, FileTime, Lines, Owned, PseudoTerminal, Terminal as Left, Typed},
    Bytes,
};

use super::{machine, Before, PAGE};
use crate::{
    fs::{self, devpts::DevPts},
    kexec::programs::pages_to_make,
    mm,
    terminal::{pty, Terminal},
    test::{check, TestResult},
};

const TERMINALS: u32 = 200;
/// As many as there is room for in one.
const LINES: usize = 4096;
const FILESYSTEM: u32 = 7;

/// The next kernel has them with their files, what was typed and what they said.
/// They take no more than the last one thought.
pub fn terminals_come_back() -> TestResult {
    let before = Before::at_rest()?;
    {
        let left = devpts();
        let (first, second) = typed()?;
        let mut record = machine();
        for index in 0..TERMINALS {
            let number = index + 1;
            let typed = [&first, &second][index as usize % 2];
            record.terminals.push(Left {
                number,
                device: PseudoTerminal::device(index),
                ..typed.clone()
            });
            record.pseudo_terminals.push(pseudo(number, index));
        }
        let free = || mm::settled_stats().free_bytes / PAGE;
        let had = free();
        let mut terminals = BTreeMap::new();
        let instance = instance(&left, &record.pseudo_terminals, &mut terminals)?;
        for (own, more) in record.terminals.iter().zip(&record.pseudo_terminals) {
            let terminal = &terminals[&own.number];
            terminal.go_on_as(own)?;
            terminal.go_on_with_master(more)?;
        }
        let took = had.saturating_sub(free());
        check(
            took <= pages_to_make(&record) - pages_to_make(&machine()),
            "they take more than the last kernel thought",
        )?;
        check(instance.recorded(FILESYSTEM) == left, "another devpts")?;
        for (own, more) in record.terminals.iter().zip(&record.pseudo_terminals) {
            let terminal = &terminals[&own.number];
            let again = terminal.recorded(own.number).ok_or("a virtual one")?;
            check(again.as_ref() == Ok(own), "another terminal")?;
            let again = terminal.recorded_with_master(own.number, FILESYSTEM);
            check(again == Some(Ok(more.clone())), "another master")?;
        }
        let next = instance.number().map_err(|_| "no number is free")?;
        check(next.get() == TERMINALS, "a number that is taken")?;
    }
    before.is_back()
}

fn devpts() -> Devpts {
    Devpts {
        filesystem: FILESYSTEM,
        root: owned(0o711),
        ptmx: owned(0o666),
        has_reserve: false,
    }
}

fn owned(mode: u32) -> Owned {
    let at = |seconds| FileTime { seconds, nanos: 5 };
    Owned {
        mode,
        user: 1000,
        group: 5,
        accessed: at(1),
        modified: at(2),
        changed: at(3),
    }
}

fn instance(
    left: &Devpts,
    all: &[PseudoTerminal],
    terminals: &mut BTreeMap<u32, Arc<Terminal>>,
) -> Result<Arc<DevPts>, &'static str> {
    let made = DevPts::arrived(fs::next_dev(), b"mode=620", left, all, terminals);
    made.map_err(|_| "no devpts")
}

/// The settings of a new terminal, with many lines typed that nobody has read,
/// and with one that is not finished.
fn typed() -> Result<(Left, Left), &'static str> {
    let instance = instance(&devpts(), &[], &mut BTreeMap::new())?;
    let number = instance.number().map_err(|_| "no number is free")?;
    let new = pty::arrived(number).recorded(1).ok_or("a virtual one")?;
    let new = new.map_err(|_| "it cannot be left")?;
    let with = |lines: Vec<Bytes>, editing: &[u8]| Left {
        window: [24, 80, 0, 0],
        input: Typed::Lines(Lines {
            lines,
            editing: Bytes(editing.to_vec()),
            start_column: 3,
            is_literal_next: true,
        }),
        ..new.clone()
    };
    let many = vec![Bytes(b"\n".to_vec()); LINES];
    Ok((with(many, b""), with(Vec::new(), b"half")))
}

fn pseudo(terminal: u32, index: u32) -> PseudoTerminal {
    PseudoTerminal {
        terminal,
        filesystem: FILESYSTEM,
        index,
        // The master of some is closed.
        node: (!index.is_multiple_of(3)).then(|| owned(0o620)),
        is_locked: index.is_multiple_of(5),
        has_packets: true,
        news: 1,
        is_left: index.is_multiple_of(7),
        output: Bytes(b"login: ".to_vec()),
        column: 7,
    }
}
