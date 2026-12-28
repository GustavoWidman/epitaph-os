//! Raw sockets for the samples, and what the checks say of others.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use super::{sample, udp};
use crate::{parts::*, waiting::Writer, Record};

/// What is wrong with it.
type Damage = fn(&mut [RawSocket; 2]);

const V6: Host = Host::V6([0xfe; 16]);

/// One for echo requests, with a reply that waits, and one for a routing
/// protocol.
fn sockets(options: SocketOptions) -> [RawSocket; 2] {
    let ping = RawSocket {
        number: 1,
        net: INITIAL,
        file: Nameless {
            inode: 85,
            user: 2,
            group: 3,
            mode: 0o777,
        },
        is_v6: false,
        protocol: 1,
        is_ping: true,
        place: 1,
        options,
        groups: vec![10, 20],
        control_group: 1,
        local: Some(Host::V4([192, 0, 2, 1])),
        has_chosen_address: false,
        remote: Some(Host::V4([192, 0, 2, 2])),
        ident: 7,
        brings_header: false,
        checksum_at: None,
        blocked_types: [0; 8],
        last_read: Some(None),
        error: 113,
        path: None,
        joined: Vec::new(),
        waiting: 3,
    };
    let other = RawSocket {
        number: 2,
        is_v6: true,
        protocol: 89,
        is_ping: false,
        place: 0,
        local: Some(V6),
        has_chosen_address: true,
        remote: None,
        ident: 0,
        brings_header: true,
        checksum_at: Some(12),
        blocked_types: [1, 2, 3, 4, 5, 6, 7, 1 << 31],
        last_read: None,
        error: 0,
        joined: vec![JoinedGroup {
            interface: 3,
            group: Host::V6([0xff; 16]),
            is_include: false,
            sources: Vec::new(),
        }],
        waiting: 0,
        ..ping.clone()
    };
    [ping, other]
}

/// Gives `record` both.
pub fn add(record: &mut Record) {
    record.raw_sockets = sockets(record.tcp_sockets[0].options.clone()).into();
    record.datagrams.push(Datagrams {
        socket: Holder::raw(1),
        datagrams: vec![udp::datagram(3)],
    });
    for number in [1, 2] {
        record.files.push(File {
            number: record.files.len() as u32 + 1,
            flags: 0o2,
            notice: None,
            to: To::RawSocket(number),
        });
    }
    let mut writer = Writer::new(&mut record.waiting, Holder::raw(1));
    writer.add(b"raw").unwrap();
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
fn a_socket_fits_itself() {
    let family = "raw socket: an address of another family";
    let cases: [(&str, Damage); 14] = [
        ("raw socket: numbers out of order", |all| all.swap(0, 1)),
        (family, |[ping, _]| ping.local = Some(V6)),
        (family, |[ping, _]| ping.remote = Some(V6)),
        ("fits", |[_, other]| other.remote = Some(Host::V4([1; 4]))),
        (
            "raw socket: an address that it does not have",
            |[_, other]| other.local = None,
        ),
        (
            "raw socket: echo requests of another protocol",
            |[ping, _]| ping.is_v6 = true,
        ),
        ("fits", |[ping, _]| (ping.is_v6, ping.protocol) = (true, 58)),
        (
            "raw socket: a number for echo requests that it does not send",
            |[_, other]| other.ident = 1,
        ),
        ("fits", |[ping, _]| ping.ident = 0),
        ("raw socket: no such error", |[ping, _]| ping.error = 4096),
        ("raw socket: no such control group", |[ping, _]| {
            ping.control_group = 2
        }),
        ("raw socket: a group on no interface", |[_, other]| {
            other.joined[0].interface = 2
        }),
        ("raw socket: two at one place", |[ping, _]| ping.place = 0),
        ("waiting bytes: a part out of place", |[ping, _]| {
            ping.waiting = 4
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        let said = after(|record| {
            let all = &mut record.raw_sockets[..];
            change(all.try_into().expect("a sample with others"));
        });
        assert_eq!(said, wanted, "case {at}");
    }
}

#[test]
fn a_socket_has_one_file_and_its_datagrams() {
    let file = after(|record| {
        let of_last = |file: &&mut File| file.to == To::RawSocket(2);
        record.files.iter_mut().find(of_last).unwrap().to = To::RawSocket(1);
    });
    assert_eq!(file, "file: not one file for each socket");
    let of_other = after(|record| record.datagrams[1].socket = Holder::raw(2));
    assert_eq!(of_other, "waiting bytes: not the bytes of the datagrams");
    let of_none = after(|record| record.datagrams[1].socket = Holder::raw(3));
    assert_eq!(of_none, "datagrams: no such socket");
    let filter = after(|record| record.socket_filters[1].socket = Holder::raw(2));
    assert_eq!(filter, "fits");
}
