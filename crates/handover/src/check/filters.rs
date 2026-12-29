//! Whether the filters and the attributes in a record are those of sockets. What
//! the instructions of a filter do is checked by who runs them.

use super::{each, exists, Checked};
use crate::{
    parts::{
        Holder, NetlinkSocket, PacketSocket, RawSocket, SocketAttributes, SocketFilter, TcpSocket,
        UdpSocket,
    },
    section::Section,
    Error, Record, Why,
};

pub(super) fn check(record: &Record) -> Result<(), Error> {
    let all = &record.socket_filters;
    if !all.is_sorted_by(|one, next| one.socket.key() < next.socket.key()) {
        return Err(Why::Value("sockets out of order").of(SocketFilter::NAME));
    }
    each(all, |filter| check_filter(record, filter))?;
    let all = &record.socket_attributes;
    if !all.is_sorted_by(|one, next| one.socket.key() < next.socket.key()) {
        return Err(Why::Value("sockets out of order").of(SocketAttributes::NAME));
    }
    each(all, |own| match own.attributes[..] {
        [] => Err("one without any"),
        _ => check_socket(record, &own.socket),
    })
}

fn check_filter(record: &Record, filter: &SocketFilter) -> Checked {
    let SocketFilter {
        socket,
        is_locked,
        program,
    } = filter;
    if program.len() > SocketFilter::MOST {
        return Err("more instructions than a program has");
    }
    if program.is_empty() && !is_locked {
        return Err("one that does nothing");
    }
    check_socket(record, socket)
}

/// Whether `socket` is one that has these in sections of their own.
fn check_socket(record: &Record, socket: &Holder) -> Checked {
    let (number, why) = (socket.number, "no such socket");
    match socket.kind {
        TcpSocket::KIND => exists(&record.tcp_sockets, |at| at.number, number, why),
        UdpSocket::KIND => exists(&record.udp_sockets, |at| at.number, number, why),
        RawSocket::KIND => exists(&record.raw_sockets, |at| at.number, number, why),
        PacketSocket::KIND => exists(&record.packet_sockets, |at| at.number, number, why),
        NetlinkSocket::KIND => exists(&record.netlink_sockets, |at| at.number, number, why),
        _ => Err("one of something that has none"),
    }
}
