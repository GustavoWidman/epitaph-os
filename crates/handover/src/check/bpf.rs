//! Whether BPF maps have entries of their size, and whatever names a map or a
//! program names one that is there. The kernel checks the programs themselves.

use super::{each, exists, groups, rising, Checked};
use crate::{
    parts::{BpfMap, BpfMapKind, BpfProgram, BpfSharing, GroupPrograms},
    section::Section,
    Error, Record, Why,
};

/// The most instructions.
const INSTRUCTIONS: usize = 1 << 16;
/// The largest value of a map that is no array, and the longest key.
const VALUE: u32 = 1 << 16;
const KEY: u32 = 512;
/// How many programs a control group has in one place.
const PROGRAMS: usize = 64;

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.bpf_maps, |map| map.number)?;
    each(&record.bpf_maps, check_map)?;
    rising(&record.bpf_programs, |program| program.number)?;
    each(&record.bpf_programs, |program| {
        check_program(record, program)
    })?;
    each(&record.group_programs, |own| check_attached(record, own))?;
    let all = &record.group_programs;
    let is_known = |(at, own): (usize, &GroupPrograms)| {
        let before = all[..at].iter().rev();
        let mut before = before.take_while(|other| other.group == own.group);
        before.any(|other| other.hook == own.hook)
    };
    let rise = all.is_sorted_by_key(|own| own.group);
    match rise && !all.iter().enumerate().any(is_known) {
        true => Ok(()),
        false => Err(Why::Value("programs out of order").of(GroupPrograms::NAME)),
    }
}

pub fn is_map(record: &Record, number: u32) -> Checked {
    exists(&record.bpf_maps, |at| at.number, number, "no such map")
}

pub fn is_program(record: &Record, number: u32) -> Checked {
    let programs = &record.bpf_programs;
    exists(programs, |at| at.number, number, "no such program")
}

fn check_name(name: &[u8; 16]) -> Checked {
    match name[15] {
        0 => Ok(()),
        _ => Err("a name without an end"),
    }
}

fn check_map(map: &BpfMap) -> Checked {
    check_name(&map.name)?;
    let is_one = match map.kind {
        BpfMapKind::Array => map.key == 4,
        BpfMapKind::Hash => (1..=KEY).contains(&map.key) && map.value <= VALUE,
        BpfMapKind::Prefixes => (5..=20).contains(&map.key) && map.value <= VALUE,
    };
    if !is_one || map.value == 0 || map.most_entries == 0 {
        return Err("no such map");
    }
    let (len, most) = (map.entries.0.len(), map.most_entries as usize);
    let fits = len.is_multiple_of(map.entry_room())
        && match map.kind {
            BpfMapKind::Array => len / map.entry_room() == most,
            BpfMapKind::Hash | BpfMapKind::Prefixes => len / map.entry_room() <= most,
        };
    fits.then_some(()).ok_or("entries of another size")
}

fn check_program(record: &Record, program: &BpfProgram) -> Checked {
    check_name(&program.name)?;
    let len = program.instructions.0.len();
    let most = INSTRUCTIONS * BpfProgram::INSTRUCTION;
    if len == 0 || len > most || !len.is_multiple_of(BpfProgram::INSTRUCTION) {
        return Err("no such instructions");
    }
    program.maps().try_for_each(|number| is_map(record, number))
}

fn check_attached(record: &Record, own: &GroupPrograms) -> Checked {
    groups::is_there(record, own.group)?;
    if own.revision == 0 {
        return Err("no such revision");
    }
    let most = match own.sharing {
        BpfSharing::Several => PROGRAMS,
        BpfSharing::Alone | BpfSharing::Overridable => 1,
    };
    if own.programs.len() > most {
        return Err("too many programs");
    }
    let mut programs = own.programs.iter();
    programs.try_for_each(|&number| is_program(record, number))
}
