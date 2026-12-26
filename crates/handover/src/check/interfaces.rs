//! Whether each interface is another one, and has settings that there are.

use super::{each, find, rising, Checked};
use crate::{
    parts::{Interface, InterfaceSettings, Interfaces},
    Error, Record,
};

/// The number of `lo`.
const LOOPBACK: u32 = 1;
/// A name ends with a zero in `struct ifreq`.
const LONGEST_NAME: usize = 15;

pub fn check(record: &Record) -> Result<(), Error> {
    let all = &record.interfaces;
    rising(all, |at| at.number)?;
    each(all, |interface| check_one(record, interface))?;
    each(record.all_interfaces.as_slice(), |shared| {
        check_shared(all, shared)
    })
}

fn check_shared(all: &[Interface], shared: &Interfaces) -> Checked {
    if find(all, |at| at.number, LOOPBACK).is_none() {
        return Err("no lo");
    }
    check_settings(&shared.all)?;
    check_settings(&shared.new)
}

fn check_one(record: &Record, interface: &Interface) -> Checked {
    let (all, number) = (&record.interfaces, interface.number);
    let of_program = find(&record.tun_devices, |at| at.interface, number);
    let is_no_card = number == LOOPBACK || of_program.is_some();
    if interface.card.is_none() != is_no_card {
        return Err("neither lo nor a card nor one of a program");
    }
    if !(1..=LONGEST_NAME).contains(&interface.name.0.len()) {
        return Err("a name that is too long or empty");
    }
    // There are few.
    let mut others = all.iter().filter(|other| other.number != interface.number);
    if others.clone().any(|other| other.name == interface.name) {
        return Err("two of one name");
    }
    if interface.card.is_some() && others.any(|other| other.card == interface.card) {
        return Err("two at one place");
    }
    check_settings(&interface.settings)
}

fn check_settings(settings: &InterfaceSettings) -> Checked {
    let InterfaceSettings {
        v4,
        chosen4,
        v6,
        chosen6,
    } = settings;
    let are_there = |chosen: u64, count: usize| chosen >> count == 0;
    match are_there(*chosen4, v4.len()) && are_there(*chosen6, v6.len()) {
        true => Ok(()),
        false => Err("a setting that there is not"),
    }
}
