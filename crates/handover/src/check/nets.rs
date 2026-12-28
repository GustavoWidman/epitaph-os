//! Whether what is in a network namespace names one that there is.

use super::{find, Checked};
use crate::{
    parts::{of_net, InNet, Interface, Kind, Namespace, INITIAL},
    section::Section,
    Error, Record, Why,
};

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
