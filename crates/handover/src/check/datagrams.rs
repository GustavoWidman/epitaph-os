//! Whether what sockets for datagrams have in common fits together, and whether
//! the datagrams in a record are those of its sockets.

use super::{each, exists, files::ERRORS, groups, list_of, nets, Checked};
use crate::{
    order::sort_by_key,
    parts::{
        of_net, Datagrams, File, Holder, Host, JoinedGroup, RawSocket, SentDatagram, To, UdpSocket,
        Waiting,
    },
    section::Section,
    Error, Record, Why,
};

pub(super) fn check(record: &Record) -> Result<(), Error> {
    check_datagrams(record)?;
    check_sent(record)
}

/// The error that a socket tells of next, and its control group.
pub(super) fn check_what_all_have(record: &Record, error: u32, control_group: u64) -> Checked {
    if error > ERRORS {
        return Err("no such error");
    }
    groups::is_there_or_forgotten(record, control_group)
}

/// The multicast groups of a socket in the network namespace `net`.
pub(super) fn check_groups(record: &Record, net: u32, all: &[JoinedGroup]) -> Checked {
    if !of_net(&record.all_interfaces, net).is_empty() {
        let is_there = |joined: &JoinedGroup| nets::interface(record, net, joined.interface);
        if !all.iter().all(|joined| is_there(joined).is_some()) {
            return Err("a group on no interface");
        }
    }
    let place = |joined: &JoinedGroup| match joined.group {
        Host::V4(host) => (false, u32::from_be_bytes(host).into(), joined.interface),
        Host::V6(host) => (true, u128::from_be_bytes(host), joined.interface),
    };
    match all.is_sorted_by(|one, next| place(one) < place(next)) {
        true => Ok(()),
        false => Err("groups out of order"),
    }
}

/// Each of the sockets with these `numbers` has the one file that it was made
/// with. `of` gives the number of the socket that a file leads to.
pub(super) fn one_file_each(
    record: &Record,
    numbers: impl Iterator<Item = u32>,
    of: fn(&To) -> Option<u32>,
) -> Result<(), Error> {
    let mut found = list_of(record.files.len()).map_err(|why| why.of(File::NAME))?;
    found.extend(record.files.iter().filter_map(|file| of(&file.to)));
    sort_by_key(&mut found, |number| *number);
    match found.into_iter().eq(numbers) {
        true => Ok(()),
        false => Err(Why::Value("not one file for each socket").of(File::NAME)),
    }
}

fn check_socket(record: &Record, holder: &Holder) -> Checked {
    let (number, why) = (holder.number, "no such socket");
    match holder.kind {
        UdpSocket::KIND => exists(&record.udp_sockets, |at| at.number, number, why),
        RawSocket::KIND => exists(&record.raw_sockets, |at| at.number, number, why),
        _ => Err("one that takes no datagrams"),
    }
}

fn check_datagrams(record: &Record) -> Result<(), Error> {
    let is_whole = |some: &Datagrams| !some.datagrams.is_empty();
    let rise = |one: &Datagrams, next: &Datagrams| one.socket.key() <= next.socket.key();
    if !record.datagrams.iter().all(is_whole) || !record.datagrams.is_sorted_by(rise) {
        return Err(Why::Value("datagrams out of order").of(Datagrams::NAME));
    }
    each(&record.datagrams, |some| check_socket(record, &some.socket))?;
    let mut parts = record.datagrams.iter().peekable();
    for (holder, waiting) in record.takers_of_datagrams() {
        let mut len = 0;
        while let Some(some) = parts.next_if(|some| some.socket == holder) {
            let own = some
                .datagrams
                .iter()
                .map(|datagram| u64::from(datagram.len));
            len += own.sum::<u64>();
        }
        if len != waiting {
            let why = Why::Value("not the bytes of the datagrams");
            return Err(why.of(Waiting::NAME));
        }
    }
    Ok(())
}

fn check_sent(record: &Record) -> Result<(), Error> {
    let all = &record.sent_datagrams;
    if !all.is_sorted_by(|one, next| one.socket.key() <= next.socket.key()) {
        return Err(Why::Value("datagrams out of order").of(SentDatagram::NAME));
    }
    each(all, |sent| {
        check_socket(record, &sent.socket)?;
        match sent.error {
            0..=ERRORS => Ok(()),
            _ => Err("no such error"),
        }
    })
}
