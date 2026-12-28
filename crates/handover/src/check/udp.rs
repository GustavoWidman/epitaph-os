//! Whether the sockets of UDP in a record fit together.

use super::{
    datagrams::{check_groups, check_what_all_have, one_file_each},
    each, list_of, nets, rising, Checked,
};
use crate::{
    order::sort_by_key,
    parts::{Address, Host, To, UdpSocket},
    section::Section,
    Error, Record, Why,
};

pub(super) fn check(record: &Record) -> Result<(), Error> {
    rising(&record.udp_sockets, |socket| socket.number)?;
    each(&record.udp_sockets, |socket| check_socket(record, socket))?;
    check_places(record)?;
    one_file_each(
        record,
        record.udp_sockets.iter().map(|socket| socket.number),
        |to| match to {
            To::UdpSocket(number) => Some(*number),
            _ => None,
        },
    )
}

fn check_socket(record: &Record, socket: &UdpSocket) -> Checked {
    let is_of_family = |host: &Host| socket.is_v6 || matches!(host, Host::V4(_));
    let ends = [&socket.local, &socket.remote].into_iter().flatten();
    let hosts = ends.map(|end| &end.host).chain(&socket.wildcard);
    let mut hosts = hosts.chain(socket.hold.as_ref().map(|hold| &hold.host));
    if !hosts.all(is_of_family) {
        return Err("an address of another family");
    }
    let has_port = |end: &Option<Address>| end.as_ref().is_some_and(|end| end.port != 0);
    if socket.hold.is_some() != has_port(&socket.local) {
        return Err("a port that it does not have");
    }
    nets::exists(record, socket.net)?;
    check_what_all_have(record, socket.error, socket.control_group)?;
    check_groups(record, socket.net, &socket.joined)
}

/// Each has a place of its own at its port.
fn check_places(record: &Record) -> Result<(), Error> {
    let wrong = |why: Why| why.of(UdpSocket::NAME);
    let mut places = list_of(record.udp_sockets.len()).map_err(wrong)?;
    places.extend(record.udp_sockets.iter().filter_map(|socket| {
        let hold = socket.hold.as_ref()?;
        Some((socket.net, socket.local.as_ref()?.port, hold.port.place))
    }));
    sort_by_key(&mut places, |place| *place);
    match places.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(wrong(Why::Value("two at one place of a port"))),
    }
}
