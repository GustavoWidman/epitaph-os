//! Whether whoever makes the domains of a record in the order of their numbers
//! finds the one around each, and what each allows.

use super::{each, exists, find, mounts, rising, Checked};
use crate::{
    parts::{Beneath, Layer, Port, Rules, Ruleset, FILES, LAYERS, PORTS, SCOPES},
    section::Section,
    Error, Record, Why,
};

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.rulesets, |own| own.number)?;
    each(&record.rulesets, check_ruleset)?;
    each(&record.landlock_rules, |own| check_rules(record, own))?;
    if !record.landlock_rules.is_sorted_by_key(|own| own.ruleset) {
        return Err(Why::Value("rules out of order").of(Rules::NAME));
    }
    rising(&record.layers, |own| own.number)?;
    each(&record.layers, |own| check_layer(record, own))
}

/// Whether `number` stands for a domain or for none.
pub fn is_domain(record: &Record, number: u32) -> Checked {
    match number {
        0 => Ok(()),
        _ => exists(&record.layers, |own| own.number, number, "no such domain"),
    }
}

fn check_ruleset(own: &Ruleset) -> Checked {
    let Ruleset {
        number: _,
        files,
        ports,
        scoped,
    } = *own;
    if files & !FILES != 0 || ports & !PORTS != 0 || scoped & !SCOPES != 0 {
        return Err("no such rights");
    }
    match files | ports | scoped {
        0 => Err("one that takes nothing"),
        _ => Ok(()),
    }
}

fn check_rules(record: &Record, own: &Rules) -> Checked {
    let of = find(&record.rulesets, |at| at.number, own.ruleset).ok_or(NO_RULESET)?;
    let are_of = |rights: u64, all: u64| match rights != 0 && rights & !all == 0 {
        true => Ok(()),
        false => Err("rights that it does not take"),
    };
    if own.files.is_empty() && own.ports.is_empty() {
        return Err("no rules");
    }
    for Beneath { file, rights } in &own.files {
        mounts::exists(record, *file)?;
        are_of(*rights, of.files)?;
    }
    let mut ports = own.ports.iter();
    ports.try_for_each(|Port { port: _, rights }| are_of(*rights, of.ports))
}

fn check_layer(record: &Record, own: &Layer) -> Checked {
    exists(&record.rulesets, |at| at.number, own.ruleset, NO_RULESET)?;
    if own.outer >= own.number {
        return Err("one before that around it");
    }
    is_domain(record, own.outer)?;
    let mut outer = own.outer;
    // Each number is lower than the last, so there is an end.
    for _ in 1..LAYERS {
        match find(&record.layers, |at| at.number, outer) {
            None => return Ok(()),
            Some(around) => outer = around.outer,
        }
    }
    match outer {
        0 => Ok(()),
        _ => Err("one that is too deep"),
    }
}

const NO_RULESET: &str = "no such ruleset";
