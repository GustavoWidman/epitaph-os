//! Whether the sockets of the link layer in a record fit together, and with
//! what waits in them.

use super::{datagrams::one_file_each, each, exists, files::ERRORS, rising, Checked};
use crate::{
    parts::{Frames, PacketSocket, To, Waiting},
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
    check_frames(record)
}

/// The interface that a socket is bound to may be gone, and nobody asks one that
/// is gone for anything.
fn check_packet_socket(record: &Record, socket: &PacketSocket) -> Checked {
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
    if record.all_interfaces.is_none() || !socket.is_running || socket.interface == 0 {
        return Ok(());
    }
    let why = "up on no interface";
    exists(&record.interfaces, |at| at.number, socket.interface, why)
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
