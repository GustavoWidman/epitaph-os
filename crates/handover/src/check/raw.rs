//! Whether the raw sockets in a record fit together.

use super::{
    datagrams::{check_groups, check_what_all_have, one_file_each},
    each, list_of, nets, rising, Checked,
};
use crate::{
    order::sort_by_key,
    parts::{Host, RawSocket, To},
    section::Section,
    Error, Record, Why,
};

/// The numbers of ICMP and ICMPv6.
const ICMP: u8 = 1;
const ICMP6: u8 = 58;

pub(super) fn check(record: &Record) -> Result<(), Error> {
    let all = &record.raw_sockets;
    rising(all, |socket| socket.number)?;
    each(all, |socket| check_socket(record, socket))?;
    check_places(all)?;
    let numbers = all.iter().map(|socket| socket.number);
    one_file_each(record, numbers, |to| match to {
        To::RawSocket(number) => Some(*number),
        _ => None,
    })
}

fn check_socket(record: &Record, socket: &RawSocket) -> Checked {
    let is_of_family = |host: &Host| socket.is_v6 || matches!(host, Host::V4(_));
    let ends = [&socket.local, &socket.remote];
    if !ends.into_iter().flatten().all(is_of_family) {
        return Err("an address of another family");
    }
    if socket.has_chosen_address && socket.local.is_none() {
        return Err("an address that it does not have");
    }
    let of_ping = if socket.is_v6 { ICMP6 } else { ICMP };
    if socket.is_ping && socket.protocol != of_ping {
        return Err("echo requests of another protocol");
    }
    if !socket.is_ping && socket.ident != 0 {
        return Err("a number for echo requests that it does not send");
    }
    nets::exists(record, socket.net)?;
    check_what_all_have(record, socket.error, socket.control_group)?;
    check_groups(record, socket.net, &socket.joined)
}

/// Each has a place of its own in its namespace.
fn check_places(all: &[RawSocket]) -> Result<(), Error> {
    let wrong = |why: Why| why.of(RawSocket::NAME);
    let mut places = list_of(all.len()).map_err(wrong)?;
    places.extend(all.iter().map(|socket| (socket.net, socket.place)));
    sort_by_key(&mut places, |place| *place);
    match places.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(wrong(Why::Value("two at one place"))),
    }
}
