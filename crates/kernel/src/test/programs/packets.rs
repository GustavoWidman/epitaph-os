//! Packet sockets that go on: one with frames, a filter and all else that a
//! program can set, and the one that sent them. And sockets of netlink, one with
//! messages.

use alloc::{sync::Arc, vec::Vec};

use abi::{
    socket::{AF_NETLINK, AF_PACKET, MSG_DONTWAIT, SOCK_DGRAM, SOCK_RAW},
    OpenFlags, SocketOption,
};
use bpf::{Instruction, Program};
use cred::Cred;
use handover::{
    parts::{FurtherOptions, FurtherSwitches, Holder, NetlinkPeer, PacketMember, To},
    Record,
};
use net::Bytes;
use vfs::FdTable;

use super::{
    datagrams::{by_number, is_labeled, label},
    process::{add as add_file, Order},
};
use crate::{
    inet::filter::Attached,
    mm::PAGE_SIZE,
    namespace::NetNs,
    netdev::{
        netlink::{NetlinkSocket, Protocol},
        packet::{PacketSocket, SOL_PACKET},
        socket::{LinkSocket, Wishes},
        LOOPBACK,
    },
    test::{check, TestResult},
};

/// One that nobody else has frames of.
const PROTOCOL: u16 = 0x9301;
const USER: u32 = 5;
const PACKET_ADD_MEMBERSHIP: u32 = 1;
const PACKET_RX_RING: u32 = 5;
const PACKET_STATISTICS: u32 = 6;
const PACKET_AUXDATA: u32 = 8;
const PACKET_VERSION: u32 = 10;
const PACKET_RESERVE: u32 = 12;
const PACKET_VNET_HDR: u32 = 15;
const PACKET_IGNORE_OUTGOING: u32 = 23;
const SO_TIMESTAMP: u32 = 29;
/// The addresses and the protocol in front of a frame.
const HEADER: usize = 14;
/// What the filter leaves of a frame.
const KEPT: u32 = 100;
/// How many wait, the last of which the filter cuts.
const FRAMES: usize = 150;
/// The ring of the sender, `struct tpacket_req3`: two blocks of a page.
const REQUEST: [u32; 7] = [PAGE_SIZE as u32, 2, 2048, 4, 60, 8, 0];
const RESERVE: u32 = 32;
/// A kind of membership that asks an interface for nothing.
const NO_KIND: u16 = 9;
/// The priority of the frames. Each has its length as its mark.
const PRIORITY: u32 = 5;

/// Adds the sockets to `files`.
pub fn add(files: &FdTable) -> TestResult {
    add_packet_sockets(files)?;
    add_netlink(files)
}

fn add_packet_sockets(files: &FdTable) -> TestResult {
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
    let program = Arc::new(Attached::Classic(program));
    let set = receiver.change_filter(&mut |filter| filter.set(Some(program.clone())).map(drop));
    set.map_err(|_| "a packet socket takes no filter")?;
    label(&*receiver)?;

    let mut address = [0; 20];
    address[..2].copy_from_slice(&(AF_PACKET as u16).to_ne_bytes());
    address[4..8].copy_from_slice(&LOOPBACK.to_ne_bytes());
    let bound = sender.bind(&address);
    bound.map_err(|_| "a packet socket is not bound")?;
    set_options(&*sender, &OF_SENDER)?;
    let request = REQUEST.map(u32::to_ne_bytes).concat();
    for (name, value) in [
        (PACKET_VERSION, &2u32.to_ne_bytes()[..]),
        (PACKET_RESERVE, &RESERVE.to_ne_bytes()),
        (PACKET_RX_RING, &request),
    ] {
        let set = sender.set_option(SOL_PACKET, name, value);
        set.map_err(|_| "a packet socket without a ring")?;
    }
    set_options(&*receiver, &[(SocketOption::SO_RXQ_OVFL, 1)])?;
    // It loses one, which the statistics tell once.
    let make_room = |room| {
        receiver.set_settings(&mut |settings| settings.receive_buffer = room);
    };
    make_room(0);
    send(&sender, 0)?;
    make_room(1 << 24);
    let lost = receiver.option(SOL_PACKET, PACKET_STATISTICS, 8);
    let lost = lost.map_err(|_| "no statistics")?.0;
    check(lost[4..8] == 1u32.to_ne_bytes(), "no frame is lost")?;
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

/// What the sender has, whose values are not those of a new socket.
const OF_SENDER: [(SocketOption, i32); 5] = [
    (SocketOption::SO_MARK, -9),
    (SocketOption::SO_INCOMING_CPU, 1),
    (SocketOption::SO_BUSY_POLL_BUDGET, 65_535),
    (SocketOption::SO_BUF_LOCK, 2),
    (SocketOption::SO_RCVPRIORITY, 1),
];

fn set_options(socket: &dyn LinkSocket, all: &[(SocketOption, i32)]) -> TestResult {
    for &(option, value) in all {
        let mut done = Ok(());
        socket.set_settings(&mut |settings| done = settings.extra.set(option, value));
        done.map_err(|_| "a socket without an option")?;
    }
    socket.set_settings(&mut |settings| {
        settings.extra.rate = 1 << 40;
        settings.extra.departures = Some(1);
    });
    Ok(())
}

/// Those that [`set_options`] gives each socket, and else those of a new one.
fn further(socket: Holder) -> FurtherOptions {
    FurtherOptions {
        socket,
        switches: FurtherSwitches::default(),
        mark: 0,
        rate: 1 << 40,
        departures: Some(1),
        cpu: -1,
        polling: 0,
        budget: 0,
        locks: [false; 2],
        lost: 0,
    }
}

/// A frame with `len` bytes behind its header.
fn send(sender: &PacketSocket, len: usize) -> TestResult {
    let mut frame = [0; HEADER].to_vec();
    frame[HEADER - 2..].copy_from_slice(&PROTOCOL.to_be_bytes());
    frame.extend((0..len).map(|at| (at + len) as u8));
    let mut read = || Ok(Bytes::copy_from(&frame));
    let sent = sender.send(
        frame.len(),
        &mut read,
        None,
        Wishes {
            mark: Some(len as u32),
            priority: Some(PRIORITY),
            ..Wishes::default()
        },
        MSG_DONTWAIT,
    );
    sent.map_err(|_| "a frame is not sent")
}

/// The port and the group of the sockets for programs.
const PORT: u32 = 4712;
const GROUP: u32 = 7;
const SOL_NETLINK: u32 = 270;
const NETLINK_PKTINFO: u32 = 3;
const NETLINK_EXT_ACK: u32 = 11;

/// One that programs send to each other through, which nobody but this test does,
/// with messages, and one that nobody has bound.
fn add_netlink(files: &FdTable) -> TestResult {
    let new = |kind, protocol| {
        let opener = Arc::new(Cred::root());
        let made = NetlinkSocket::opened(kind, protocol, opener, NetNs::INITIAL);
        let socket = made.map_err(|_| "no socket of netlink")?;
        add_file(files, socket.clone(), OpenFlags::O_RDWR)?;
        Ok::<_, &str>(socket)
    };
    let (socket, _) = (
        new(SOCK_RAW, Protocol::User)?,
        new(SOCK_DGRAM, Protocol::Uevent)?,
    );
    let address = |port: u32| {
        let family = (AF_NETLINK as u16).to_ne_bytes();
        let groups = 1u32 << (GROUP - 1);
        let words = [port.to_ne_bytes(), groups.to_ne_bytes()];
        [&family[..], &[0; 2], &words.concat()].concat()
    };
    let bound = socket.bind(&address(PORT));
    bound.map_err(|_| "a socket of netlink is not bound")?;
    label(&*socket)?;
    set_options(&*socket, &[(SocketOption::SO_BUSY_POLL, 50)])?;
    let connected = socket.connect(&address(PORT + 1));
    connected.map_err(|_| "a socket of netlink has no peer")?;
    for name in [NETLINK_PKTINFO, NETLINK_EXT_ACK] {
        let set = socket.set_option(SOL_NETLINK, name, &1u32.to_ne_bytes());
        set.map_err(|_| "a socket of netlink without an option")?;
    }
    for text in [&b"one"[..], b"", b"another"] {
        socket.post(text.to_vec());
    }
    let first = socket.recv(9, MSG_DONTWAIT, true, &mut |bytes| Ok(bytes.len()));
    check(first.is_ok_and(|got| got.copied == 3), "a message is lost")
}

fn netlink_is_in(record: &Record) -> TestResult {
    let [socket, new] = &by_number(record, |to| match to {
        To::NetlinkSocket(number) => record.netlink_sockets.get(*number as usize - 1),
        _ => None,
    })[..] else {
        return Err("other sockets of netlink");
    };
    check(
        (socket.port, socket.groups) == (PORT, 1 << (GROUP - 1)) && socket.is_raw,
        "a socket of netlink at another place",
    )?;
    let peer = NetlinkPeer {
        port: PORT + 1,
        group: GROUP,
    };
    check(socket.peer.as_ref() == Some(&peer), "another peer")?;
    let holder = Holder::netlink(socket.number);
    is_labeled(record, &holder)?;
    let wanted = FurtherOptions {
        polling: 50,
        ..further(holder.clone())
    };
    check(
        record.further_options_of(&holder) == Some(&wanted),
        "other further options of netlink",
    )?;
    let of_new = record.further_options_of(&Holder::netlink(new.number));
    check(of_new.is_none(), "a new socket with further options")?;
    check(
        socket.tells_groups && socket.explains_errors && !socket.is_strict,
        "other options of netlink",
    )?;
    let notices = record.notices_in(&Holder::netlink(socket.number));
    let lens = notices.iter().flat_map(|some| &some.notices);
    check(
        lens.map(|one| one.len).eq([0, 7]) && socket.waiting == 7,
        "other messages of netlink wait",
    )?;
    check(
        (new.port, new.groups, new.is_raw) == (0, 0, false) && new.opener != 0,
        "another new socket of netlink",
    )
}

/// Whether `record` has what [`add`] made.
pub fn are_in(record: &Record) -> TestResult {
    netlink_is_in(record)?;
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
    is_labeled(record, &holder)?;
    let marks = record.marks_in(&holder).iter().flat_map(|some| &some.marks);
    let marks = marks.map(|one| (one.mark, one.priority, one.lost));
    check(
        marks.eq((1..=FRAMES).map(|len| (len as u32, PRIORITY, 1))),
        "other marks of frames",
    )?;
    let of_receiver = FurtherOptions {
        switches: FurtherSwitches::LOSSES,
        lost: 1,
        ..further(holder.clone())
    };
    let of_sender = FurtherOptions {
        switches: FurtherSwitches::PRIORITY,
        mark: -9i32 as u32,
        cpu: 1,
        budget: 65_535,
        locks: [false, true],
        ..further(Holder::packet(sender.number))
    };
    for wanted in [of_receiver, of_sender] {
        check(
            record.further_options_of(&wanted.socket) == Some(&wanted),
            "other further options of a packet socket",
        )?;
    }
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
    let [own] = &record.packet_rings[..] else {
        return Err("other rings of packet sockets");
    };
    let ring = own.ring.as_ref().ok_or("no ring")?;
    let request = [
        ring.block_size,
        ring.blocks,
        ring.frame_size,
        ring.frames,
        ring.timeout,
        ring.private,
        ring.features,
    ];
    check(
        (own.socket, own.reserve, request) == (sender.number, RESERVE, REQUEST)
            && (ring.memory.pages, ring.next, &ring.open) == (2, 0, &None),
        "another ring of a packet socket",
    )?;
    check(
        sender.interface == LOOPBACK && sender.is_running && sender.user == USER,
        "another sender of frames",
    )
}

/// Numbers these sockets of `record` in the order of its files, which are in
/// theirs.
pub fn put_in_order(record: &mut Record) {
    let (mut sockets, mut netlink) = <(Order, Order)>::default();
    for file in &mut record.files {
        match &mut file.to {
            To::PacketSocket(number) => sockets.put(number),
            To::NetlinkSocket(number) => netlink.put(number),
            _ => {}
        }
    }
    let own = record.netlink_sockets.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| netlink.put(number));
    record.netlink_sockets.sort_by_key(|one| one.number);
    let own = record.packet_sockets.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| sockets.put(number));
    record.packet_sockets.sort_by_key(|one| one.number);
    let frames = record.frames.iter_mut().map(|some| &mut some.socket);
    let bytes = record.waiting.iter_mut().map(|part| &mut part.holder);
    let filters = record.socket_filters.iter_mut().map(|one| &mut one.socket);
    let notices = record.notices.iter_mut().map(|some| &mut some.socket);
    let attributes = record.socket_attributes.iter_mut();
    let others = filters.chain(attributes.map(|own| &mut own.socket));
    let options = record.further_options.iter_mut();
    let others = others.chain(options.map(|own| &mut own.socket));
    let marks = record.frame_marks.iter_mut();
    let others = others.chain(marks.map(|some| &mut some.socket));
    for holder in frames.chain(notices).chain(bytes).chain(others) {
        if *holder == Holder::packet(holder.number) {
            sockets.put(&mut holder.number);
        } else if *holder == Holder::netlink(holder.number) {
            netlink.put(&mut holder.number);
        }
    }
    for own in &mut record.packet_rings {
        sockets.put(&mut own.socket);
    }
    record.packet_rings.sort_by_key(|own| own.socket);
    record.frames.sort_by_key(|some| some.socket.number);
    record.notices.sort_by_key(|some| some.socket.number);
    record.frame_marks.sort_by_key(|some| some.socket.number);
    let key = |holder: &Holder| (holder.kind, holder.number);
    record.further_options.sort_by_key(|own| key(&own.socket));
}
