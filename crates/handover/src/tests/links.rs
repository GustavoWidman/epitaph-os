//! Sockets of the link layer and of netlink for the samples, and what the
//! checks say of others.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use super::sample;
use crate::{
    parts::*,
    section::MOST_BYTES,
    waiting::Writer,
    wire::{Field, Output},
    Costs, Record,
};

/// What is wrong with it.
type Damage<T> = fn(&mut T);

fn frame(len: u32, tag: Option<[u16; 2]>) -> WaitingFrame {
    WaitingFrame {
        len,
        whole: 1514,
        from: [17, 0, 8, 0, 3, 0, 0, 0, 1, 0, 0, 6, 2, 0, 0, 0, 0, 9, 0, 0],
        checksums: 1 << 7,
        packet_at: 14,
        tag,
        offloads: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        at: tag.map(|_| 1_790_000_000_123_456_789),
    }
}

/// One with all that it can have.
fn socket(record: &Record) -> PacketSocket {
    let kept = &record.unix_sockets[0].options;
    PacketSocket {
        number: 1,
        net: INITIAL,
        file: Nameless {
            inode: 86,
            user: 0,
            group: 0,
            mode: 0o777,
        },
        user: 0,
        is_raw: true,
        options: LinkOptions {
            send_buffer: 212_992,
            receive_buffer: 1 << 33,
            receive_timeout: Some(1),
            send_timeout: None,
            passes_credentials: true,
            low_water: 1,
            kept: kept.kept.clone(),
            stamps: kept.stamps.clone(),
        },
        protocol: 3,
        interface: 3,
        is_running: true,
        ignores_outgoing: true,
        tells_more: true,
        version: 2,
        virtio_header: 12,
        queued: 5,
        dropped: 1,
        last_read: Some(None),
        error: 100,
        members: vec![PacketMember {
            interface: 3,
            kind: 1,
            len: 0,
            address: [1, 2, 3, 4, 5, 6],
            times: 2,
        }],
        waiting: 14,
    }
}

/// Gives `record` a packet socket with two frames.
pub fn add(record: &mut Record) {
    record.packet_sockets = vec![socket(record)];
    record.frames = vec![Frames {
        socket: Holder::packet(1),
        frames: vec![frame(10, Some([5, 0x8100])), frame(4, None)],
    }];
    record.files.push(File {
        number: record.files.len() as u32 + 1,
        flags: 0o2,
        notice: None,
        to: To::PacketSocket(1),
    });
    let mut writer = Writer::new(&mut record.waiting, Holder::packet(1));
    writer.add(b"a frame and it").unwrap();
    record.sort_waiting();
}

/// Gives that socket and its frames, and the one of [`add_netlink`], what else
/// they can have.
pub fn add_options(record: &mut Record) {
    let of_packets = FurtherOptions {
        socket: Holder::packet(1),
        switches: FurtherSwitches::LOSSES.with(FurtherSwitches::MARK),
        mark: 0x8000_0001,
        rate: 1 << 33,
        departures: Some(3),
        cpu: 2,
        polling: 50,
        budget: 64,
        locks: [true, false],
        lost: 3,
    };
    let of_netlink = FurtherOptions {
        socket: Holder::netlink(1),
        switches: FurtherSwitches::default(),
        mark: 0,
        rate: u64::MAX,
        departures: None,
        cpu: -1,
        polling: 0,
        budget: 0,
        locks: [false, true],
        lost: 0,
    };
    record.further_options = vec![of_packets, of_netlink];
    let mark = |mark, lost| FrameMark {
        mark,
        priority: 6,
        lost,
    };
    record.frame_marks = vec![FrameMarks {
        socket: Holder::packet(1),
        marks: vec![mark(0, 0), mark(7, 2)],
    }];
}

/// Gives `record` a socket of netlink with two messages, one of which another
/// program sent.
pub fn add_netlink(record: &mut Record) {
    let options = socket(record).options;
    record.netlink_sockets = vec![NetlinkSocket {
        number: 1,
        net: INITIAL,
        file: Nameless {
            inode: 87,
            user: 0,
            group: 0,
            mode: 0o777,
        },
        is_raw: true,
        protocol: 15,
        opener: record.credentials[0].number,
        port: 1 << 31,
        groups: 0b11,
        peer: Some(NetlinkPeer { port: 7, group: 64 }),
        options,
        tells_groups: true,
        fails_senders: false,
        hides_losses: true,
        has_short_answers: false,
        explains_errors: true,
        is_strict: false,
        room: 32_768,
        is_congested: true,
        error: 105,
        last_event: 4000,
        waiting: 8,
    }];
    let sender = Sender {
        process: record.processes[0].serial,
        user: 1000,
        group: 100,
    };
    let message = |len, port, sender| NetlinkMessage {
        len,
        group: 2,
        port,
        sender,
    };
    record.notices = vec![Notices {
        socket: Holder::netlink(1),
        notices: vec![message(5, 0, None), message(3, 9, Some(sender))],
    }];
    record.files.push(File {
        number: record.files.len() as u32 + 1,
        flags: 0o2,
        notice: None,
        to: To::NetlinkSocket(1),
    });
    let mut writer = Writer::new(&mut record.waiting, Holder::netlink(1));
    writer.add(b"links---").unwrap();
    record.sort_waiting();
}

fn after(change: impl FnOnce(&mut Record)) -> String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn a_packet_socket_fits_itself() {
    let cases: [(&str, Damage<PacketSocket>); 8] = [
        ("packet socket: no such error", |one| one.error = 4096),
        ("packet socket: no such version", |one| one.version = 3),
        ("packet socket: no such header of virtio", |one| {
            one.virtio_header = 11
        }),
        ("packet socket: something that nobody asked for", |one| {
            one.members[0].times = 0
        }),
        ("packet socket: up on no interface", |one| one.interface = 2),
        ("fits", |one| (one.interface, one.is_running) = (2, false)),
        ("fits", |one| one.interface = 0),
        ("waiting bytes: a part out of place", |one| one.waiting = 15),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        let said = after(|record| change(&mut record.packet_sockets[0]));
        assert_eq!(said, wanted, "case {at}");
    }
}

#[test]
fn frames_are_those_of_a_socket() {
    let order = "frames: frames out of order";
    let bytes = "waiting bytes: not the bytes of the frames";
    let cases: [(&str, Damage<Record>); 9] = [
        (bytes, |record| record.frames.clear()),
        ("packet socket: numbers out of order", |record| {
            let other = PacketSocket {
                number: 2,
                waiting: 0,
                ..record.packet_sockets[0].clone()
            };
            record.packet_sockets.insert(0, other)
        }),
        (bytes, |record| {
            record.frames[0].frames.pop();
        }),
        (order, |record| record.frames[0].frames.clear()),
        ("frames: no such socket", |record| {
            record.frames[0].socket = Holder::packet(2)
        }),
        ("frames: one that takes no frames", |record| {
            record.frames[0].socket = Holder::raw(1)
        }),
        ("fits", |record| {
            let frames = record.frames[0].frames.split_off(1);
            let socket = Holder::packet(1);
            record.frames.insert(1, Frames { socket, frames });
        }),
        ("file: not one file for each socket", |record| {
            let of_it = |file: &&mut File| file.to == To::PacketSocket(1);
            record.files.iter_mut().find(of_it).unwrap().to = To::PacketSocket(2)
        }),
        ("fits", |record| {
            record.socket_filters[1].socket = Holder::packet(1)
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "case {at}");
    }
}

#[test]
fn a_netlink_socket_fits_itself() {
    let cases: [(&str, Damage<NetlinkSocket>); 7] = [
        ("netlink socket: no such error", |one| one.error = 4096),
        ("netlink socket: one that nobody opened", |one| {
            one.opener = 0
        }),
        ("netlink socket: no such credentials", |one| one.opener = 99),
        ("netlink socket: no such group", |one| {
            one.peer = Some(NetlinkPeer { port: 0, group: 65 })
        }),
        ("fits", |one| one.peer = None),
        ("fits", |one| (one.port, one.groups) = (0, 0)),
        ("waiting bytes: a part out of place", |one| one.waiting = 9),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        let said = after(|record| change(&mut record.netlink_sockets[0]));
        assert_eq!(said, wanted, "case {at}");
    }
}

#[test]
fn messages_are_those_of_a_socket() {
    /// Another socket with the port of the first one.
    fn double(record: &mut Record, protocol: u32) {
        let number = record.netlink_sockets.len() as u32 + 1;
        let first = &record.netlink_sockets[0];
        let other = NetlinkSocket {
            number,
            protocol,
            waiting: 0,
            ..first.clone()
        };
        record.netlink_sockets.push(other);
        record.files.push(File {
            number: record.files.len() as u32 + 1,
            flags: 0o2,
            notice: None,
            to: To::NetlinkSocket(number),
        });
    }
    let order = "netlink messages: messages out of order";
    let bytes = "waiting bytes: not the bytes of the messages";
    let cases: [(&str, Damage<Record>); 11] = [
        (bytes, |record| record.notices.clear()),
        ("netlink socket: numbers out of order", |record| {
            record.netlink_sockets.swap(0, 1)
        }),
        (order, |record| record.notices[0].notices.clear()),
        ("netlink messages: no such socket", |record| {
            record.notices[0].socket = Holder::netlink(9)
        }),
        ("netlink messages: one that takes no messages", |record| {
            record.notices[0].socket = Holder::packet(1)
        }),
        ("fits", |record| {
            let notices = record.notices[0].notices.split_off(1);
            let socket = Holder::netlink(1);
            record.notices.push(Notices { socket, notices });
        }),
        ("netlink messages: a sender whom nobody knows", |record| {
            let sender = record.notices[0].notices[1].sender.as_mut();
            sender.unwrap().process = record.machine.next_serial
        }),
        ("file: not one file for each socket", |record| {
            let of_it = |file: &&mut File| file.to == To::NetlinkSocket(1);
            record.files.iter_mut().find(of_it).unwrap().to = To::NetlinkSocket(2)
        }),
        ("netlink socket: two at one port", |record| {
            double(record, 15)
        }),
        ("fits", |record| double(record, 0)),
        ("fits", |record| {
            let last = record.socket_filters.last_mut().unwrap();
            last.socket = Holder::netlink(1)
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "case {at}");
    }
}

#[test]
fn further_options_are_of_a_socket() {
    let order = "further socket options: sockets out of order";
    let none = "further socket options: no such socket";
    let cases: [(&str, Damage<Vec<FurtherOptions>>); 6] = [
        (order, |all| all.swap(0, 1)),
        (order, |all| all[1].socket = Holder::packet(1)),
        (none, |all| all[1].socket = Holder::netlink(99)),
        (
            "further socket options: those of something that has none",
            |all| all[0].socket = Holder::tcp(1),
        ),
        (
            "further socket options: frames that one of netlink lost",
            |all| all[1].lost = 1,
        ),
        ("fits", Vec::clear),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        let said = after(|record| change(&mut record.further_options));
        assert_eq!(said, wanted, "case {at}");
    }
    let record = sample::x86();
    let of = |holder| record.further_options_of(&holder);
    assert_eq!(of(Holder::packet(1)), record.further_options.first());
    assert_eq!(of(Holder::netlink(1)), record.further_options.last());
    assert_eq!(of(Holder::packet(2)), None);
}

#[test]
fn marks_are_those_of_all_frames() {
    let order = "marks of frames: frames out of order";
    let others = "marks of frames: not those of the frames";
    let cases: [(&str, Damage<Vec<FrameMarks>>); 6] = [
        (order, |all| all[0].marks.clear()),
        (order, |all| {
            let mut other = all[0].clone();
            other.socket = Holder::netlink(1);
            all.insert(0, other)
        }),
        (others, |all| {
            all[0].marks.pop();
        }),
        // A device has nobody to tell them.
        (others, |all| all[0].socket = Holder::tun(1)),
        ("fits", |all| {
            let marks = all[0].marks.split_off(1);
            let socket = Holder::packet(1);
            all.push(FrameMarks { socket, marks });
        }),
        ("fits", Vec::clear),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        let said = after(|record| change(&mut record.frame_marks));
        assert_eq!(said, wanted, "case {at}");
    }
}

/// However many of its values each has, a section takes that many.
#[test]
fn a_section_has_room_for_the_most() {
    let is_full = |section: &dyn Fn(&mut Output), most: usize| {
        let mut body = Output::default();
        section(&mut body);
        body.len() <= MOST_BYTES && body.len() + body.len() / most > MOST_BYTES
    };
    let frames = Frames {
        socket: Holder::packet(1),
        frames: vec![frame(0, Some([0; 2])); Frames::MOST],
    };
    assert!(is_full(&|body| frames.put(body).unwrap(), Frames::MOST));
    let mark = FrameMark {
        mark: 1,
        priority: 2,
        lost: 3,
    };
    let marks = FrameMarks {
        socket: Holder::packet(1),
        marks: vec![mark; FrameMarks::MOST],
    };
    assert!(is_full(&|body| marks.put(body).unwrap(), FrameMarks::MOST));
    let notice = NetlinkMessage {
        len: 0,
        group: 0,
        port: 0,
        sender: Some(Sender {
            process: 0,
            user: 0,
            group: 0,
        }),
    };
    let notices = Notices {
        socket: Holder::netlink(1),
        notices: vec![notice; Notices::MOST],
    };
    assert!(is_full(&|body| notices.put(body).unwrap(), Notices::MOST));
}

#[test]
fn sockets_count() {
    let record = sample::x86();
    let count = record.bytes_to_go_on(&Costs::of(|costs| costs.link_socket = 1));
    let sockets = record.packet_sockets.len() + record.netlink_sockets.len();
    let queues = record.tun_queues.len();
    assert_eq!(count, (sockets + queues) as u64);
}
