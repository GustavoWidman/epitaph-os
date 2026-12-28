//! Whether what is in a network namespace names one that there is.

use super::{check_paths, each, find, list_of, Checked};
use crate::{
    order::sort_by_key,
    parts::{of_net, InNet, Interface, Kind, Namespace, NetNamespace, Setting, INITIAL},
    section::Section,
    Error, Record, Why,
};

/// What every file has that is of a network namespace.
const BELOW: &[u8] = b"net/";

pub(super) fn check(record: &Record) -> Result<(), Error> {
    each(&record.namespaces, |own| {
        let has_none = || of_net(&record.interfaces, own.number).is_empty();
        match own.kind == Kind::Net && has_none() {
            true => Err("a network namespace without interfaces"),
            false => Ok(()),
        }
    })?;
    each_net(record, &record.net_namespaces, |own| {
        each(own, |one| check_one(record, one))?;
        match own.len() {
            1 => Ok(()),
            _ => Err(Why::Value("two of one namespace").of(NetNamespace::NAME)),
        }
    })
}

fn check_one(record: &Record, own: &NetNamespace) -> Checked {
    let NetNamespace {
        net,
        others,
        settings,
    } = own;
    if others.is_empty() && settings.is_empty() {
        return Err("a namespace with nothing");
    }
    if !others.is_sorted_by(|one, next| one.number < next.number) {
        return Err("numbers out of order");
    }
    let mut nets = list_of(others.len()).map_err(|_| "too many numbers")?;
    for other in others {
        exists(record, other.net)?;
        nets.push(other.net);
    }
    sort_by_key(&mut nets, |net| *net);
    if !nets.is_sorted_by(|one, next| one < next) {
        return Err("a namespace with two numbers");
    }
    check_paths(settings)?;
    let is_own = |setting: &Setting| setting.path.0.starts_with(BELOW);
    match settings.is_empty() || *net != INITIAL && settings.iter().all(is_own) {
        true => Ok(()),
        false => Err("a setting of no namespace"),
    }
}

/// Whether `number` stands for a network namespace.
pub(super) fn exists(record: &Record, number: u32) -> Checked {
    let is_one = |own: &Namespace| own.kind == Kind::Net;
    let found = || find(&record.namespaces, |own| own.number, number);
    match number == INITIAL || found().is_some_and(is_one) {
        true => Ok(()),
        false => Err("no such network namespace"),
    }
}

/// Calls `check` with what each network namespace has of `all`, which have to
/// be in the order of these.
pub(super) fn each_net<T: Section + InNet>(
    record: &Record,
    all: &[T],
    mut check: impl FnMut(&[T]) -> Result<(), Error>,
) -> Result<(), Error> {
    if !all.is_sorted_by_key(InNet::net) {
        return Err(Why::Value("namespaces out of order").of(T::NAME));
    }
    for own in all.chunk_by(|one, next| one.net() == next.net()) {
        exists(record, own[0].net()).map_err(|why| Why::Value(why).of(T::NAME))?;
        check(own)?;
    }
    Ok(())
}

/// The interface `number` of the network namespace `net`.
pub(super) fn interface(record: &Record, net: u32, number: u32) -> Option<&Interface> {
    find(of_net(&record.interfaces, net), |at| at.number, number)
}
