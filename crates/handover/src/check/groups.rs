//! Whether the control groups make a tree, and whoever is in one or pays with
//! one names a group that is there.

use super::{each, files::is_node, find, list_of, namespaces, rising, Checked};
use crate::{
    order::sort_by_key,
    parts::{
        Group, GroupControllers, GroupDisks, GroupFile, GroupInode, GroupPressure, Kind, Life,
        Payer, Payers, PressureTrigger, Process,
    },
    section::Section,
    Error, Record, Why,
};

const NO_GROUP: &str = "no such control group";
/// The longest name.
const NAME: usize = 255;

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.control_groups, |group| group.number)?;
    each(&record.control_groups, |group| check_group(record, group))?;
    check_names(record)?;
    each(&record.group_files, |file| {
        let group = named(record, file.group)?;
        if group.is_removed {
            return Err("a file of a group that is removed");
        }
        if file.name.0.is_empty() {
            return Err("no such name");
        }
        check_inode(&file.inode)
    })?;
    let rise =
        |one: &GroupFile, next: &GroupFile| (one.group, &one.name.0) < (next.group, &next.name.0);
    if !record.group_files.is_sorted_by(rise) {
        return Err(Why::Value("files out of order").of(GroupFile::NAME));
    }
    rising(&record.group_disks, |own| own.group)?;
    each(&record.group_disks, |own| check_disks(record, own))?;
    let payers = || record.payers.iter().flat_map(|some| &some.payers);
    if !payers().is_sorted_by(|one, next| one.frame < next.frame) {
        return Err(Why::Value("frames out of order").of(Payers::NAME));
    }
    each(&record.payers, |some| {
        let mut payers = some.payers.iter();
        payers.try_for_each(|&Payer { group, .. }| is_there_or_forgotten(record, group))
    })?;
    each(&record.group_openings, |opening| {
        is_node(record, opening.file)?;
        let is_right = |own: &Kind| matches!(own, Kind::Groups(_));
        namespaces::is_of_kind(record, opening.namespace, is_right)?;
        match &opening.trigger {
            Some(_) if opening.takes_none => Err("no such trigger"),
            Some(trigger) => check_trigger(trigger),
            None => Ok(()),
        }
    })?;
    rising(&record.group_openings, |opening| opening.file)
}

fn named(record: &Record, number: u64) -> Result<&Group, &'static str> {
    find(&record.control_groups, |at| at.number, number).ok_or(NO_GROUP)
}

/// Whether `number` is that of a group, or 0 for one that nobody remembers.
pub fn is_there_or_forgotten(record: &Record, number: u64) -> Checked {
    match number {
        0 => Ok(()),
        number => is_there(record, number),
    }
}

pub fn is_there(record: &Record, number: u64) -> Checked {
    match number {
        // It is there without a section, as nobody can take it away.
        Group::ROOT => Ok(()),
        number => named(record, number).map(drop),
    }
}

pub fn check_process(record: &Record, process: &Process) -> Checked {
    let number = process.control_group;
    if number == Group::ROOT {
        return Ok(());
    }
    let has_ended = matches!(process.life, Life::Ended(_));
    match named(record, number)?.is_removed && !has_ended {
        true => Err("one that runs in a control group that is removed"),
        false => Ok(()),
    }
}

fn check_group(record: &Record, group: &Group) -> Checked {
    let last = record.groups.as_ref().map_or(0, |groups| groups.last);
    if group.number > last {
        return Err("a number that is not given out");
    }
    check_inode(&group.directory)?;
    if group.time.period == 0 {
        return Err("a period without a length");
    }
    if group.number == Group::ROOT {
        let is_root =
            group.above == 0 && group.name.0.is_empty() && !group.is_removed && !group.is_to_freeze;
        return is_root.then_some(()).ok_or("no such root");
    }
    let above = named(record, group.above)?;
    if above.number > group.number {
        return Err("a group before the one above it");
    }
    if above.is_removed && !group.is_removed {
        return Err("a group below one that is removed");
    }
    let is_no_name = |byte: &u8| matches!(byte, 0 | b'/' | b'\n');
    let name = &group.name.0[..];
    if matches!(name, b"" | b"." | b"..") || name.len() > NAME || name.iter().any(is_no_name) {
        return Err("no such name");
    }
    match above.controllers.contains(group.controllers) {
        true => Ok(()),
        false => Err("a controller that the one above does not give"),
    }
}

fn check_disks(record: &Record, own: &GroupDisks) -> Checked {
    let group = named(record, own.group)?;
    let counts = |above: &Group| above.controllers.contains(GroupControllers::IO);
    if group.is_removed || !named(record, group.above).is_ok_and(counts) {
        return Err("a group whose requests nobody counts");
    }
    let mut weights = own.disks.iter().filter_map(|disk| disk.weight);
    if !weights.all(|weight| GroupDisks::WEIGHTS.contains(&weight))
        || !GroupDisks::WEIGHTS.contains(&own.weight)
    {
        return Err("no such weight");
    }
    match own.disks.is_sorted_by(|one, next| one.device < next.device) {
        true => Ok(()),
        false => Err("disks out of order"),
    }
}

/// Each name leads to one group.
fn check_names(record: &Record) -> Result<(), Error> {
    let wrong = |why: Why| why.of(Group::NAME);
    let mut names = list_of(record.control_groups.len()).map_err(wrong)?;
    let there = record.control_groups.iter().filter(|at| !at.is_removed);
    names.extend(there.map(|at| (at.above, &at.name.0)));
    sort_by_key(&mut names, |name| *name);
    match names.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(wrong(Why::Value("two with one name"))),
    }
}

fn check_inode(inode: &GroupInode) -> Checked {
    match inode.own.mode & !0o7777 {
        0 => Ok(()),
        _ => Err("no such permissions"),
    }
}

fn check_trigger(trigger: &PressureTrigger) -> Checked {
    let is_one = (trigger.state as usize) < GroupPressure::STATES
        && trigger.threshold != 0
        && trigger.threshold <= trigger.window;
    is_one.then_some(()).ok_or("no such trigger")
}
