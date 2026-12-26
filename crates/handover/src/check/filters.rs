//! Whether the filters in a record are those of sockets. What their
//! instructions do is checked by who runs them.

use super::{each, exists, Checked};
use crate::{
    parts::{NetlinkSocket, PacketSocket, RawSocket, SocketFilter, TcpSocket, UdpSocket},
    section::Section,
    Error, Record, Why,
};

pub(super) fn check(record: &Record) -> Result<(), Error> {
    let all = &record.socket_filters;
    if !all.is_sorted_by(|one, next| one.socket.key() < next.socket.key()) {
        return Err(Why::Value("sockets out of order").of(SocketFilter::NAME));
    }
    each(all, |filter| check_filter(record, filter))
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
    let (number, why) = (socket.number, "no such socket");
    match socket.kind {
        TcpSocket::KIND => exists(&record.tcp_sockets, |at| at.number, number, why),
        UdpSocket::KIND => exists(&record.udp_sockets, |at| at.number, number, why),
        RawSocket::KIND => exists(&record.raw_sockets, |at| at.number, number, why),
        PacketSocket::KIND => exists(&record.packet_sockets, |at| at.number, number, why),
        NetlinkSocket::KIND => exists(&record.netlink_sockets, |at| at.number, number, why),
        _ => Err("one of something that takes no filter"),
    }
}
