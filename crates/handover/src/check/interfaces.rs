//! Whether each interface is another one, and has settings that there are.

use super::{
    each, find,
    made::{self, are_different},
    nets::each_net,
    rising, Checked,
};
use crate::{
    parts::{of_net, Interface, InterfaceMarks, InterfaceSettings, Interfaces},
    section::Section,
    Error, Record, Why,
};

/// The number of `lo`.
const LOOPBACK: u32 = 1;
/// A name ends with a zero in `struct ifreq`.
const LONGEST_NAME: usize = 15;

pub fn check(record: &Record) -> Result<(), Error> {
    each_net(record, &record.interfaces, |all| {
        rising(all, |at| at.number)
    })?;
    made::check(record)?;
    each(&record.interfaces, |one| check_one(record, one))?;
    each_net(record, &record.interfaces, |all| {
        check_names(all).map_err(|why| why.of(Interface::NAME))
    })?;
    each_net(record, &record.all_interfaces, |own| {
        each(own, |shared| {
            check_shared(of_net(&record.interfaces, shared.net), shared)
        })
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
    let number = interface.number;
    let devices = of_net(&record.tun_devices, interface.net);
    let of_program = find(devices, |at| at.interface, number);
    let made = of_net(&record.made_interfaces, interface.net);
    let made = find(made, |at| at.interface, number);
    let devices = of_net(&record.wireguard_devices, interface.net);
    let of_peers = find(devices, |at| at.interface, number);
    let kinds = [
        number == LOOPBACK,
        interface.card.is_some(),
        of_program.is_some(),
        made.is_some(),
        of_peers.is_some(),
    ];
    if kinds.iter().filter(|is_it| **is_it).count() != 1 {
        return Err("not of one kind");
    }
    let marks = interface.marks;
    if marks.contains(InterfaceMarks::AWAITS_QUEUES)
        && (interface.card.is_none() || marks.contains(InterfaceMarks::UP))
    {
        return Err("no queues, though it is up or no card");
    }
    check_name(&interface.name.0)?;
    // There are few cards.
    let is_there = |other: &&Interface| other.card == interface.card;
    if interface.card.is_some() && record.interfaces.iter().filter(is_there).count() > 1 {
        return Err("two at one place");
    }
    check_settings(&interface.settings)
}

/// Whether an interface can have `name`, as far as every kernel sees it.
pub(super) fn check_name(name: &[u8]) -> Checked {
    match (1..=LONGEST_NAME).contains(&name.len()) {
        true if name.contains(&0) => Err("a name with a zero in it"),
        true => Ok(()),
        false => Err("a name that is too long or empty"),
    }
}

/// Whether each interface of a namespace, which are `all`, has a name of its
/// own. Programs may have made many.
fn check_names(all: &[Interface]) -> Result<(), Why> {
    are_different(all.iter().map(|own| &own.name.0[..]), "two of one name")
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
