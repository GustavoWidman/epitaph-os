//! Whether the sockets of UDP in a record fit together, and with the datagrams
//! in them.

use alloc::vec::Vec;

use super::{each, exists, files::ERRORS, find, groups, list_of, rising, Checked};
use crate::{
    order::sort_by_key,
    parts::{Address, Datagrams, File, Holder, Host, SentDatagram, To, UdpSocket, Waiting},
    section::Section,
    Error, Record, Why,
};

const NO_SOCKET: &str = "no such socket";

pub(super) fn check(record: &Record) -> Result<(), Error> {
    rising(&record.udp_sockets, |socket| socket.number)?;
    each(&record.udp_sockets, |socket| check_socket(record, socket))?;
    check_places(record)?;
    check_files(record)?;
    check_datagrams(record)?;
    check_sent(record)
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
    if socket.error > ERRORS {
        return Err("no such error");
    }
    groups::is_there_or_forgotten(record, socket.control_group)?;
    if record.all_interfaces.is_some() {
        let mut groups = socket.joined.iter().map(|joined| joined.interface);
        let interfaces = &record.interfaces;
        let why = "a group on no interface";
        groups.try_for_each(|number| exists(interfaces, |at| at.number, number, why))?;
    }
    let place = |at: usize| {
        let joined = &socket.joined[at];
        (order_of(&joined.group), joined.interface)
    };
    match (1..socket.joined.len()).all(|at| place(at - 1) < place(at)) {
        true => Ok(()),
        false => Err("groups out of order"),
    }
}

fn order_of(host: &Host) -> (bool, &[u8]) {
    match host {
        Host::V4(host) => (false, host),
        Host::V6(host) => (true, host),
    }
}

/// Each has a place of its own at its port.
fn check_places(record: &Record) -> Result<(), Error> {
    let wrong = |why: Why| why.of(UdpSocket::NAME);
    let mut places = list_of(record.udp_sockets.len()).map_err(wrong)?;
    places.extend(record.udp_sockets.iter().filter_map(|socket| {
        let hold = socket.hold.as_ref()?;
        Some((socket.local.as_ref()?.port, hold.port.place))
    }));
    sort_by_key(&mut places, |place| *place);
    match places.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(wrong(Why::Value("two at one place of a port"))),
    }
}

/// Each has the one file that it was made with.
fn check_files(record: &Record) -> Result<(), Error> {
    let mut numbers = list_of(record.files.len()).map_err(|why| why.of(File::NAME))?;
    numbers.extend(record.files.iter().filter_map(|file| match file.to {
        To::UdpSocket(number) => Some(number),
        _ => None,
    }));
    sort_by_key(&mut numbers, |number| *number);
    match numbers
        .iter()
        .eq(record.udp_sockets.iter().map(|at| &at.number))
    {
        true => Ok(()),
        false => Err(Why::Value("not one file for each socket").of(File::NAME)),
    }
}

fn socket<'a>(record: &'a Record, holder: &Holder) -> Result<&'a UdpSocket, &'static str> {
    if holder.kind != UdpSocket::KIND {
        return Err("one that takes no datagrams");
    }
    find(&record.udp_sockets, |at| at.number, holder.number).ok_or(NO_SOCKET)
}

fn check_datagrams(record: &Record) -> Result<(), Error> {
    let is_whole = |some: &Datagrams| !some.datagrams.is_empty();
    let rise = |one: &Datagrams, next: &Datagrams| one.socket.key() <= next.socket.key();
    if !record.datagrams.iter().all(is_whole) || !record.datagrams.is_sorted_by(rise) {
        return Err(Why::Value("datagrams out of order").of(Datagrams::NAME));
    }
    each(&record.datagrams, |some| {
        socket(record, &some.socket).map(drop)
    })?;
    let mut parts = record.datagrams.iter().peekable();
    for socket in &record.udp_sockets {
        let mut len = 0;
        while let Some(some) = parts.next_if(|some| some.socket.number == socket.number) {
            let own = some
                .datagrams
                .iter()
                .map(|datagram| u64::from(datagram.len));
            len += own.sum::<u64>();
        }
        if len != socket.waiting {
            let why = Why::Value("not the bytes of the datagrams");
            return Err(why.of(Waiting::NAME));
        }
    }
    Ok(())
}

fn check_sent(record: &Record) -> Result<(), Error> {
    let all: &Vec<SentDatagram> = &record.sent_datagrams;
    if !all.is_sorted_by(|one, next| one.socket.key() <= next.socket.key()) {
        return Err(Why::Value("datagrams out of order").of(SentDatagram::NAME));
    }
    each(all, |sent| {
        socket(record, &sent.socket)?;
        match sent.error {
            0..=ERRORS => Ok(()),
            _ => Err("no such error"),
        }
    })
}
