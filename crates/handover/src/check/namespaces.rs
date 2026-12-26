//! Whether whoever makes the user namespaces of a record in their order finds
//! the one around each, and can translate each id in both directions.

use super::{each, find, list_of, rising, Checked};
use crate::{
    parts::{Extent, UserNamespace, DEEPEST, INITIAL, MOST_EXTENTS},
    section::Section,
    sort_by_key, Error, Record, Why,
};

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.user_namespaces, |own| own.number)?;
    each(&record.user_namespaces, |own| check_one(record, own))?;
    let wrong = |why: Why| why.of(UserNamespace::NAME);
    let mut inodes = list_of(record.user_namespaces.len()).map_err(wrong)?;
    inodes.extend(record.user_namespaces.iter().map(|own| own.inode));
    sort_by_key(&mut inodes, |inode| *inode);
    match inodes.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(wrong(Why::Value("an inode that is there twice"))),
    }
}

/// Whether `number` stands for one.
pub fn exists(record: &Record, number: u32) -> Checked {
    match number == INITIAL || get(record, number).is_some() {
        true => Ok(()),
        false => Err("no such user namespace"),
    }
}

fn get(record: &Record, number: u32) -> Option<&UserNamespace> {
    find(&record.user_namespaces, |own| own.number, number)
}

fn check_one(record: &Record, own: &UserNamespace) -> Checked {
    if own.inode >= record.machine.next_namespace {
        return Err("an inode that is yet to come");
    }
    if own.parent >= own.number {
        return Err("one before its parent");
    }
    exists(record, own.parent)?;
    let mut around = own;
    let mut depth = 1;
    while let Some(parent) = get(record, around.parent) {
        around = parent;
        depth += 1;
        // Each number is lower than the last, so there is an end.
        if depth > DEEPEST {
            return Err("one that is too deep");
        }
    }
    own.users.iter().try_for_each(|map| check_map(map))?;
    own.groups.iter().try_for_each(|map| check_map(map))
}

fn check_map(map: &[Extent]) -> Checked {
    if !(1..=MOST_EXTENTS).contains(&map.len()) {
        return Err("no such number of extents");
    }
    for (at, extent) in map.iter().enumerate() {
        // The highest number is nobody's id.
        let fits = |first: u32| first.checked_add(extent.count).is_some();
        if extent.count == 0 || !fits(extent.inside) || !fits(extent.outside) {
            return Err("ids that there are not");
        }
        if map[..at].iter().any(|other| overlap(extent, other)) {
            return Err("an id that is mapped twice");
        }
    }
    Ok(())
}

/// Whether two extents, whose ends are ids, share one on either side.
fn overlap(one: &Extent, other: &Extent) -> bool {
    let meet = |a: u32, b: u32| a < b + other.count && b < a + one.count;
    meet(one.inside, other.inside) || meet(one.outside, other.outside)
}
