//! Sockets of the link layer for the samples, and what the checks say of
//! others.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use super::sample;
use crate::{
    parts::*,
    section::{Section, MOST_BYTES},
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
            record.frames.push(Frames { socket, frames });
        }),
        ("file: not one file for each socket", |record| {
            record.files.last_mut().unwrap().to = To::PacketSocket(2)
        }),
        ("fits", |record| {
            record.socket_filters[1].socket = Holder::packet(1)
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "case {at}");
    }
}

/// However many of its values each has, a section takes that many.
#[test]
fn a_section_has_room_for_the_most() {
    let all = Frames {
        socket: Holder::packet(1),
        frames: vec![frame(0, Some([0; 2])); Frames::MOST],
    };
    let mut body = Output::default();
    all.put(&mut body).unwrap();
    assert!(body.len() <= MOST_BYTES);
    assert!(body.len() + body.len() / Frames::MOST > MOST_BYTES);
    assert_eq!(Frames::NAME, "frames");
}

#[test]
fn sockets_count() {
    let record = sample::x86();
    let count = record.bytes_to_go_on(&Costs::of(|costs| costs.link_socket = 1));
    let sockets: Vec<_> = record.packet_sockets.iter().collect();
    assert_eq!(count, sockets.len() as u64);
}
