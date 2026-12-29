//! Whether the sockets of the link layer and of netlink in a record fit
//! together, and with what waits in them.

use super::{
    datagrams::one_file_each,
    each, exists,
    files::{has_credentials, ERRORS},
    list_of, nets, rising, Checked,
};
use crate::{
    order::sort_by_key,
    parts::{
        of_net, FrameMarks, Frames, FurtherOptions, NetlinkSocket, Notices, PacketSocket, To,
        TunQueue, Waiting,
    },
    section::Section,
    Error, Record, Why,
};

pub(super) fn check(record: &Record) -> Result<(), Error> {
    let all = &record.packet_sockets;
    rising(all, |socket| socket.number)?;
    each(all, |socket| check_packet_socket(record, socket))?;
    let numbers = all.iter().map(|socket| socket.number);
    one_file_each(record, numbers, |to| match to {
        To::PacketSocket(number) => Some(*number),
        _ => None,
    })?;
    check_frames(record)?;

    let all = &record.netlink_sockets;
    rising(all, |socket| socket.number)?;
    each(all, |socket| check_netlink_socket(record, socket))?;
    check_ports(all)?;
    let numbers = all.iter().map(|socket| socket.number);
    one_file_each(record, numbers, |to| match to {
        To::NetlinkSocket(number) => Some(*number),
        _ => None,
    })?;
    check_notices(record)?;
    check_options(record)?;
    check_marks(record)
}

/// The interface that a socket is bound to may be gone, and nobody asks one that
/// is gone for anything.
fn check_packet_socket(record: &Record, socket: &PacketSocket) -> Checked {
    nets::exists(record, socket.net)?;
    if socket.error > ERRORS {
        return Err("no such error");
    }
    if socket.version > 2 {
        return Err("no such version");
    }
    if !matches!(socket.virtio_header, 0 | 10 | 12) {
        return Err("no such header of virtio");
    }
    if socket.members.iter().any(|member| member.times == 0) {
        return Err("something that nobody asked for");
    }
    let has_none = of_net(&record.all_interfaces, socket.net).is_empty();
    if has_none || !socket.is_running || socket.interface == 0 {
        return Ok(());
    }
    match nets::interface(record, socket.net, socket.interface) {
        Some(_) => Ok(()),
        None => Err("up on no interface"),
    }
}

fn check_frames(record: &Record) -> Result<(), Error> {
    let all = &record.frames;
    let is_whole = |some: &Frames| !some.frames.is_empty();
    let rise = |one: &Frames, next: &Frames| one.socket.key() <= next.socket.key();
    if !all.iter().all(is_whole) || !all.is_sorted_by(rise) {
        return Err(Why::Value("frames out of order").of(Frames::NAME));
    }
    each(all, |some| match some.socket.kind {
        PacketSocket::KIND => exists(
            &record.packet_sockets,
            |at| at.number,
            some.socket.number,
            "no such socket",
        ),
        TunQueue::KIND => exists(
            &record.tun_queues,
            |at| at.number,
            some.socket.number,
            "no such queue",
        ),
        _ => Err("one that takes no frames"),
    })?;
    let mut parts = all.iter().peekable();
    for (holder, waiting) in record.takers_of_frames() {
        let mut len = 0;
        while let Some(some) = parts.next_if(|some| some.socket == holder) {
            let own = some.frames.iter().map(|frame| u64::from(frame.len));
            len += own.sum::<u64>();
        }
        if len != waiting {
            return Err(Why::Value("not the bytes of the frames").of(Waiting::NAME));
        }
    }
    Ok(())
}

/// Whether they are those of packet sockets and of netlink.
fn check_options(record: &Record) -> Result<(), Error> {
    let all = &record.further_options;
    if !all.is_sorted_by(|one, next| one.socket.key() < next.socket.key()) {
        return Err(Why::Value("sockets out of order").of(FurtherOptions::NAME));
    }
    each(all, |own| {
        let (number, why) = (own.socket.number, "no such socket");
        match own.socket.kind {
            PacketSocket::KIND => exists(&record.packet_sockets, |at| at.number, number, why),
            NetlinkSocket::KIND if own.lost != 0 => Err("frames that one of netlink lost"),
            NetlinkSocket::KIND => exists(&record.netlink_sockets, |at| at.number, number, why),
            _ => Err("those of something that has none"),
        }
    })
}

/// Whether each packet socket has them for all of its frames or for none.
fn check_marks(record: &Record) -> Result<(), Error> {
    let all = &record.frame_marks;
    let is_whole = |some: &FrameMarks| !some.marks.is_empty();
    let rise = |one: &FrameMarks, next: &FrameMarks| one.socket.key() <= next.socket.key();
    if !all.iter().all(is_whole) || !all.is_sorted_by(rise) {
        return Err(Why::Value("frames out of order").of(FrameMarks::NAME));
    }
    let mut parts = all.chunk_by(|one, next| one.socket == next.socket);
    let is_for_all = |own: &[FrameMarks]| {
        let marks = own.iter().map(|some| some.marks.len());
        let frames = record.frames_in(&own[0].socket).iter();
        let frames = frames.map(|some| some.frames.len());
        own[0].socket.kind == PacketSocket::KIND && marks.sum::<usize>() == frames.sum()
    };
    match parts.all(is_for_all) {
        true => Ok(()),
        false => Err(Why::Value("not those of the frames").of(FrameMarks::NAME)),
    }
}

fn check_netlink_socket(record: &Record, socket: &NetlinkSocket) -> Checked {
    /// The last that a socket can be in.
    const GROUPS: u32 = 64;
    nets::exists(record, socket.net)?;
    if socket.error > ERRORS {
        return Err("no such error");
    }
    if socket.opener == 0 {
        return Err("one that nobody opened");
    }
    if socket.peer.as_ref().is_some_and(|peer| peer.group > GROUPS) {
        return Err("no such group");
    }
    has_credentials(record, socket.opener)
}

/// No two of a namespace that talk to the same part of the kernel have one
/// port.
fn check_ports(all: &[NetlinkSocket]) -> Result<(), Error> {
    let mut ports = list_of(all.len()).map_err(|why| why.of(NetlinkSocket::NAME))?;
    let bound = all.iter().filter(|socket| socket.port != 0);
    ports.extend(bound.map(|socket| (socket.net, socket.protocol, socket.port)));
    sort_by_key(&mut ports, |port| *port);
    match ports.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value("two at one port").of(NetlinkSocket::NAME)),
    }
}

fn check_notices(record: &Record) -> Result<(), Error> {
    let all = &record.notices;
    let is_whole = |some: &Notices| !some.notices.is_empty();
    let rise = |one: &Notices, next: &Notices| one.socket.key() <= next.socket.key();
    if !all.iter().all(is_whole) || !all.is_sorted_by(rise) {
        return Err(Why::Value("messages out of order").of(Notices::NAME));
    }
    each(all, |some| match some.socket.kind {
        NetlinkSocket::KIND => exists(
            &record.netlink_sockets,
            |at| at.number,
            some.socket.number,
            "no such socket",
        ),
        _ => Err("one that takes no messages"),
    })?;
    let mut parts = all.iter().peekable();
    for (holder, waiting) in record.takers_of_notices() {
        let mut len = 0;
        while let Some(some) = parts.next_if(|some| some.socket == holder) {
            let own = some.notices.iter().map(|notice| u64::from(notice.len));
            len += own.sum::<u64>();
        }
        if len != waiting {
            return Err(Why::Value("not the bytes of the messages").of(Waiting::NAME));
        }
    }
    Ok(())
}
