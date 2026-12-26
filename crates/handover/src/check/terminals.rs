//! Whether each pseudo-terminal has both its ends, and a number that no other
//! has in the devpts that made it.

use alloc::vec::Vec;

use super::{each, exists, find, list_of, rising, tmpfs::check_owned, Checked, NO_TERMINAL};
use crate::{
    order::sort_by_key,
    parts::{File, KernelFilesystem, Line, PseudoTerminal, To, DEVPTS},
    section::Section,
    Error, Record, Why,
};

/// `NR_UNIX98_PTY_MAX`: the most numbers that a devpts gives.
const NUMBERS: u32 = 1 << 20;
/// All `TIOCPKT_*`.
const NEWS: u8 = 0x7f;

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.devpts, |own| own.filesystem)?;
    let is_devpts = |at: &KernelFilesystem| at.kind.0 == DEVPTS;
    each(&record.kernel_filesystems, |at| {
        match is_devpts(at) && find(&record.devpts, |own| own.filesystem, at.number).is_none() {
            true => Err("a devpts without its state"),
            false => Ok(()),
        }
    })?;
    each(&record.devpts, |own| {
        let at = find(&record.kernel_filesystems, |at| at.number, own.filesystem);
        at.filter(|at| is_devpts(at)).ok_or("no such filesystem")?;
        check_owned(&own.root)?;
        check_owned(&own.ptmx)
    })?;
    rising(&record.pseudo_terminals, |own| own.terminal)?;
    each(&record.terminals, |terminal| {
        match terminal.is_pseudo() && find_pseudo(record, terminal.number).is_none() {
            true => Err("a pseudo-terminal without its state"),
            false => Ok(()),
        }
    })?;
    each(&record.pseudo_terminals, |own| check_one(record, own))?;
    check_once(record).map_err(|why| why.of(PseudoTerminal::NAME))?;
    check_files(record)
}

fn find_pseudo(record: &Record, terminal: u32) -> Option<&PseudoTerminal> {
    find(&record.pseudo_terminals, |own| own.terminal, terminal)
}

fn check_one(record: &Record, own: &PseudoTerminal) -> Checked {
    let terminal = find(&record.terminals, |at| at.number, own.terminal);
    if terminal.ok_or(NO_TERMINAL)?.device != PseudoTerminal::device(own.index) {
        return Err("the number of another device");
    }
    if own.index >= NUMBERS {
        return Err("a number that no devpts gives");
    }
    exists(
        &record.devpts,
        |at| at.filesystem,
        own.filesystem,
        "no such filesystem",
    )?;
    if own.news & !NEWS != 0 {
        return Err("no such news");
    }
    own.node.as_ref().map_or(Ok(()), check_owned)
}

/// Whether each has its number for itself.
fn check_once(record: &Record) -> Result<(), Why> {
    let own = record.pseudo_terminals.iter();
    let mut taken = list_of(own.len())?;
    taken.extend(own.map(|own| (own.filesystem, own.index)));
    sort_by_key(&mut taken, |taken| *taken);
    match taken.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value("a number that is there twice")),
    }
}

/// Whether each has one master, or none and no file that did not hear of that.
fn check_files(record: &Record) -> Result<(), Error> {
    let own = &record.pseudo_terminals;
    let mut masters: Vec<u32> = list_of(own.len()).map_err(|why| why.of(PseudoTerminal::NAME))?;
    masters.resize(own.len(), 0);
    let place = |terminal| own.binary_search_by_key(&terminal, |own| own.terminal).ok();
    each(&record.files, |file: &File| match &file.to {
        To::Line(line) => match find_pseudo(record, line.terminal) {
            Some(own) => check_line(own, line),
            None => Ok(()),
        },
        To::Master(master) => {
            let place = place(master.terminal).ok_or("no such pseudo-terminal")?;
            masters[place] += 1;
            Ok(())
        }
        _ => Ok(()),
    })?;
    let mut masters = masters.into_iter();
    each(own, |own| match (masters.next(), own.node.is_some()) {
        (Some(1), true) | (Some(0), false) => Ok(()),
        (Some(0), true) => Err("one without a master"),
        _ => Err("more masters than it has"),
    })
}

fn check_line(own: &PseudoTerminal, line: &Line) -> Checked {
    if own.is_left {
        return Err("a file of a terminal that everybody left");
    }
    match own.node.is_none() && !line.is_hung_up {
        true => Err("a file that goes on without a master"),
        false => Ok(()),
    }
}
