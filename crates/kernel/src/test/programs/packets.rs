//! Packet sockets that go on: one with frames, a filter and all else that a
//! program can set, and the one that sent them.

use alloc::{sync::Arc, vec::Vec};

use abi::{
    socket::{AF_PACKET, MSG_DONTWAIT},
    OpenFlags,
};
use bpf::{Instruction, Program};
use handover::{
    parts::{Holder, PacketMember, To},
    Record,
};
use net::Bytes;
use vfs::FdTable;

use super::{
    datagrams::by_number,
    process::{add as add_file, Order},
};
use crate::{
    namespace::NetNs,
    netdev::{
        packet::{PacketSocket, SOL_PACKET},
        socket::LinkSocket,
        LOOPBACK,
    },
    test::{check, TestResult},
};

/// One that nobody else has frames of.
const PROTOCOL: u16 = 0x9301;
const USER: u32 = 5;
const PACKET_ADD_MEMBERSHIP: u32 = 1;
const PACKET_AUXDATA: u32 = 8;
const PACKET_VERSION: u32 = 10;
const PACKET_VNET_HDR: u32 = 15;
const PACKET_IGNORE_OUTGOING: u32 = 23;
const SO_TIMESTAMP: u32 = 29;
/// The addresses and the protocol in front of a frame.
const HEADER: usize = 14;
/// What the filter leaves of a frame.
const KEPT: u32 = 100;
/// How many wait, the last of which the filter cuts.
const FRAMES: usize = 150;
/// A kind of membership that asks an interface for nothing.
const NO_KIND: u16 = 9;

/// Adds the sockets to `files`.
pub fn add(files: &FdTable) -> TestResult {
    let new = |protocol| {
        let made = PacketSocket::opened(true, protocol, USER, NetNs::INITIAL);
        let socket = made.map_err(|_| "no packet socket")?;
        add_file(files, socket.clone(), OpenFlags::O_RDWR)?;
        Ok::<_, &str>(socket)
    };
    let (receiver, sender) = (new(PROTOCOL)?, new(0)?);
    let set = |name, value: &[u8]| {
        let done = receiver.set_option(SOL_PACKET, name, value);
        done.map_err(|_| "a packet socket without an option")
    };
    for name in [PACKET_AUXDATA, PACKET_VNET_HDR, PACKET_IGNORE_OUTGOING] {
        set(name, &1u32.to_ne_bytes())?;
    }
    set(PACKET_VERSION, &1u32.to_ne_bytes())?;
    let member = [
        &LOOPBACK.to_ne_bytes()[..],
        &NO_KIND.to_ne_bytes(),
        &3u16.to_ne_bytes(),
        &[1, 2, 3, 0, 0, 0, 0, 0],
    ];
    for _ in 0..2 {
        set(PACKET_ADD_MEMBERSHIP, &member.concat())?;
    }
    let tell_times = |tells| {
        receiver.set_settings(&mut |settings| {
            settings.stamps.set(SO_TIMESTAMP, tells);
            settings.receive_buffer = 1 << 24;
        });
    };
    tell_times(true);
    let program = [Instruction {
        code: 6,
        jump_true: 0,
        jump_false: 0,
        k: KEPT,
    }];
    let program = Program::for_packets(&program).map_err(|_| "no filter")?;
    let program = Arc::new(program);
    let set = receiver.change_filter(&mut |filter| filter.set(Some(program.clone())));
    set.map_err(|_| "a packet socket takes no filter")?;

    let mut address = [0; 20];
    address[..2].copy_from_slice(&(AF_PACKET as u16).to_ne_bytes());
    address[4..8].copy_from_slice(&LOOPBACK.to_ne_bytes());
    let bound = sender.bind(&address);
    bound.map_err(|_| "a packet socket is not bound")?;
    for at in 0..=FRAMES {
        send(&sender, at)?;
    }
    // A socket keeps the time of the last frame that came without it.
    tell_times(false);
    let mut first = Vec::new();
    let got = receiver.recv(9000, MSG_DONTWAIT, true, &mut |bytes| {
        first.extend_from_slice(bytes);
        Ok(bytes.len())
    });
    tell_times(true);
    check(
        got.is_ok() && first.ends_with(&PROTOCOL.to_be_bytes()),
        "a frame does not come",
    )
}

/// A frame with `len` bytes behind its header.
fn send(sender: &PacketSocket, len: usize) -> TestResult {
    let mut frame = [0; HEADER].to_vec();
    frame[HEADER - 2..].copy_from_slice(&PROTOCOL.to_be_bytes());
    frame.extend((0..len).map(|at| (at + len) as u8));
    let mut read = || Ok(Bytes::copy_from(&frame));
    let sent = sender.send(frame.len(), &mut read, None, MSG_DONTWAIT);
    sent.map_err(|_| "a frame is not sent")
}

/// Whether `record` has what [`add`] made.
pub fn are_in(record: &Record) -> TestResult {
    let [receiver, sender] = &by_number(record, |to| match to {
        To::PacketSocket(number) => record.packet_sockets.get(*number as usize - 1),
        _ => None,
    })[..] else {
        return Err("other packet sockets");
    };
    let holder = Holder::packet(receiver.number);
    let frames = record
        .frames_in(&holder)
        .iter()
        .flat_map(|some| &some.frames);
    let lens: Vec<_> = frames
        .clone()
        .map(|frame| (frame.len, frame.whole))
        .collect();
    let wanted = (1..=FRAMES).map(|len| (HEADER + len) as u32);
    check(
        lens.iter()
            .copied()
            .eq(wanted.map(|len| (len.min(KEPT), len))),
        "other frames wait",
    )?;
    check(
        frames.clone().all(|one| one.at.is_some()),
        "a frame without its time",
    )?;
    let bytes: u64 = lens.iter().map(|(len, _)| u64::from(*len)).sum();
    check(receiver.waiting == bytes, "other bytes of frames")?;
    check(
        (receiver.queued, receiver.dropped) == (FRAMES as u32 + 1, 0),
        "another count of frames",
    )?;
    let filter = record.filter_of(&holder);
    let is_there = filter.is_some_and(|filter| !filter.is_locked && filter.program.len() == 1);
    check(is_there, "another filter of frames")?;
    let member = PacketMember {
        interface: LOOPBACK,
        kind: NO_KIND,
        len: 3,
        address: [1, 2, 3, 0, 0, 0],
        times: 2,
    };
    check(receiver.members == [member], "other members")?;
    check(
        receiver.tells_more
            && receiver.ignores_outgoing
            && (receiver.version, receiver.virtio_header) == (1, 10)
            && receiver.last_read.flatten().is_some(),
        "other options of a packet socket",
    )?;
    check(
        (receiver.protocol, receiver.interface) == (PROTOCOL, 0),
        "a packet socket at another place",
    )?;
    check(
        sender.interface == LOOPBACK && sender.is_running && sender.user == USER,
        "another sender of frames",
    )
}

/// Numbers the packet sockets of `record` in the order of its files, which are
/// in theirs.
pub fn put_in_order(record: &mut Record) {
    let mut sockets = Order::default();
    for file in &mut record.files {
        if let To::PacketSocket(number) = &mut file.to {
            sockets.put(number);
        }
    }
    let own = record.packet_sockets.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| sockets.put(number));
    record.packet_sockets.sort_by_key(|one| one.number);
    let frames = record.frames.iter_mut().map(|some| &mut some.socket);
    let bytes = record.waiting.iter_mut().map(|part| &mut part.holder);
    let filters = record.socket_filters.iter_mut().map(|one| &mut one.socket);
    for holder in frames.chain(bytes).chain(filters) {
        if *holder == Holder::packet(holder.number) {
            sockets.put(&mut holder.number);
        }
    }
    record.frames.sort_by_key(|some| some.socket.number);
}
