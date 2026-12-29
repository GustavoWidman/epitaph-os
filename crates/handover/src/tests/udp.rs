//! Sockets of UDP for the samples, and what the checks say of others.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use super::{read, sample, written};
use crate::{
    parts::*,
    section::{Section, MOST_BYTES},
    waiting::Writer,
    wire::{Field, Output},
    Bytes, Costs, Record,
};

/// What is wrong with it.
type Damage<T> = fn(&mut T);

fn v6(last: u8) -> Host {
    Host::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}

fn address(host: Host, port: u16) -> Address {
    Address {
        host,
        port,
        flow: 0,
        scope: 3,
    }
}

pub fn arrival() -> DatagramArrival {
    DatagramArrival {
        to: v6(1),
        port: 5353,
        priority: 6,
        mark: 7,
        drops: 1,
        interface: 3,
        hops: 255,
        type_of_service: 0x10,
        segment: Some(2),
        fragment: 1280,
        at: Some(1_790_000_000_123_456_789),
    }
}

pub fn datagram(len: u32) -> Datagram {
    Datagram {
        len,
        from: address(v6(2), 5353),
        arrival: arrival(),
    }
}

/// One with a peer and all that it can have.
fn connected(options: SocketOptions) -> UdpSocket {
    UdpSocket {
        number: 1,
        net: INITIAL,
        file: Nameless {
            inode: 75,
            user: 2,
            group: 3,
            mode: 0o777,
        },
        is_v6: true,
        options,
        groups: vec![10, 20],
        control_group: 7,
        local: Some(address(v6(1), 5353)),
        hold: Some(UdpHold {
            host: v6(1),
            port: PortHold {
                place: 0,
                rights: super::tcp::rights(),
            },
        }),
        has_chosen_port: true,
        remote: Some(address(v6(2), 5353)),
        wildcard: Some(Host::V6([0; 16])),
        is_read_shut: false,
        is_write_shut: true,
        drops: 1 << 32,
        segment: 1200,
        takes_batches: true,
        is_corked: true,
        next_sent: 8,
        last_read: Some(Some(1_790_000_000_000_000_000)),
        error: 111,
        path: Some(PathMtu {
            to: address(v6(2), 0),
            mtu: 1280,
        }),
        joined: vec![
            JoinedGroup {
                interface: 3,
                group: Host::V4([224, 0, 0, 251]),
                is_include: true,
                sources: vec![Host::V4([192, 0, 2, 1])],
            },
            JoinedGroup {
                interface: 1,
                group: Host::V6([0xff; 16]),
                is_include: false,
                sources: Vec::new(),
            },
        ],
        waiting: 7,
    }
}

fn sent() -> SentDatagram {
    SentDatagram {
        socket: Holder::udp(1),
        data: Bytes(b"query".to_vec()),
        told: vec![ControlMessage {
            level: 41,
            kind: 25,
            data: Bytes(vec![111, 0, 0, 0]),
        }],
        to: Some(address(v6(2), 5353)),
        arrival: Some(arrival()),
        error: 111,
    }
}

/// Gives `record` a socket with datagrams and one that is new.
pub fn add(record: &mut Record) {
    let connected = connected(record.tcp_sockets[0].options.clone());
    let new = UdpSocket {
        number: 2,
        groups: Vec::new(),
        local: None,
        hold: None,
        has_chosen_port: false,
        remote: None,
        wildcard: None,
        last_read: None,
        path: None,
        joined: Vec::new(),
        waiting: 0,
        ..connected.clone()
    };
    record.udp_sockets = vec![connected, new];
    record.datagrams = vec![Datagrams {
        socket: Holder::udp(1),
        datagrams: vec![datagram(5), datagram(0), datagram(2)],
    }];
    record.sent_datagrams = vec![sent()];
    for number in [1, 2] {
        record.files.push(File {
            number: record.files.len() as u32 + 1,
            flags: 0o2,
            notice: None,
            to: To::UdpSocket(number),
        });
    }
    let mut writer = Writer::new(&mut record.waiting, Holder::udp(1));
    writer.add(b"firstit").unwrap();
    record.sort_waiting();
}

/// Takes the datagrams, frames and messages of netlink out of all sockets.
pub fn empty(record: &mut Record) {
    record.datagrams.clear();
    let sockets = record.udp_sockets.iter_mut();
    sockets.for_each(|socket| socket.waiting = 0);
    let sockets = record.raw_sockets.iter_mut();
    sockets.for_each(|socket| socket.waiting = 0);
    record.frames.clear();
    record.frame_marks.clear();
    let sockets = record.packet_sockets.iter_mut();
    sockets.for_each(|socket| socket.waiting = 0);
    let queues = record.tun_queues.iter_mut();
    queues.for_each(|queue| queue.waiting = 0);
    record.notices.clear();
    let sockets = record.netlink_sockets.iter_mut();
    sockets.for_each(|socket| socket.waiting = 0);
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
    let of_first =
        |change: fn(&mut UdpSocket)| after(move |record| change(&mut record.udp_sockets[0]));
    let port = "udp socket: a port that it does not have";
    let family = "udp socket: an address of another family";
    let cases: [(&str, Damage<UdpSocket>); 11] = [
        (port, |socket| socket.hold = None),
        (port, |socket| socket.local = None),
        (port, |socket| socket.local.as_mut().unwrap().port = 0),
        (family, |socket| socket.is_v6 = false),
        ("fits", |socket| {
            socket.hold.as_mut().unwrap().host = Host::V4([0; 4])
        }),
        ("udp socket: no such error", |socket| socket.error = 4096),
        ("udp socket: no such control group", |socket| {
            socket.control_group = 2
        }),
        ("udp socket: a group on no interface", |socket| {
            socket.joined[1].interface = 2
        }),
        ("udp socket: groups out of order", |socket| {
            socket.joined.swap(0, 1)
        }),
        ("udp socket: groups out of order", |socket| {
            socket.joined[1] = socket.joined[0].clone()
        }),
        ("fits", |socket| {
            let other = JoinedGroup {
                interface: 3,
                ..socket.joined[1].clone()
            };
            socket.joined.push(other)
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(of_first(change), wanted, "case {at}");
    }
    let swapped = after(|record| record.udp_sockets.swap(0, 1));
    assert_eq!(swapped, "udp socket: numbers out of order");
}

/// Each of the addresses, of which one of IPv4 has none of IPv6.
#[test]
fn all_addresses_are_of_the_family() {
    let of_v4 = |change: fn(&mut UdpSocket)| {
        after(move |record| {
            let socket = &mut record.udp_sockets[1];
            socket.is_v6 = false;
            change(socket);
        })
    };
    assert_eq!(of_v4(|_| ()), "fits");
    let v4 = |host| Some(address(host, 0));
    let wrong = "udp socket: an address of another family";
    assert_eq!(of_v4(|socket| socket.wildcard = Some(v6(1))), wrong);
    let local = v4(v6(1));
    assert_eq!(
        after(move |record| {
            let socket = &mut record.udp_sockets[1];
            (socket.is_v6, socket.local) = (false, local);
        }),
        wrong
    );
}

#[test]
fn two_have_no_one_place() {
    let with = |place| {
        after(move |record| {
            let [first, second] = &mut record.udp_sockets[..] else {
                panic!("a sample with others");
            };
            (second.local, second.hold) = (first.local.clone(), first.hold.clone());
            second.hold.as_mut().unwrap().port.place = place;
        })
    };
    assert_eq!(with(1), "fits");
    assert_eq!(with(0), "udp socket: two at one place of a port");
    // The ports of TCP are others.
    let shared = after(|record| {
        let own = record.udp_sockets[0].local.as_mut().unwrap();
        own.port = record.tcp_sockets[0].local.as_ref().unwrap().port;
        record.udp_sockets[0].hold.as_mut().unwrap().port.place = 1;
    });
    assert_eq!(shared, "fits");
}

#[test]
fn a_socket_has_one_file() {
    let wanted = "file: not one file for each socket";
    let last = |to: fn() -> To| {
        after(move |record| {
            let of_last = |file: &&mut File| file.to == To::UdpSocket(2);
            record.files.iter_mut().find(of_last).unwrap().to = to();
        })
    };
    assert_eq!(last(|| To::UdpSocket(1)), wanted);
    assert_eq!(last(|| To::UdpSocket(3)), wanted);
    assert_eq!(last(|| To::Signals(0)), wanted);
}

#[test]
fn datagrams_are_those_of_a_socket() {
    let bytes = "waiting bytes: not the bytes of the datagrams";
    let order = "datagrams: datagrams out of order";
    let cases: [(&str, Damage<Record>); 9] = [
        (bytes, |record| {
            record.datagrams[0].datagrams.pop();
        }),
        (bytes, |record| record.datagrams.clear()),
        (order, |record| record.datagrams[0].datagrams.clear()),
        ("datagrams: no such socket", |record| {
            record.datagrams[0].socket = Holder::udp(3)
        }),
        ("datagrams: one that takes no datagrams", |record| {
            record.datagrams[0].socket = Holder::pipe(1)
        }),
        // They may be in several sections.
        ("fits", |record| {
            let rest = record.datagrams[0].datagrams.split_off(1);
            let socket = Holder::udp(1);
            let datagrams = rest;
            record.datagrams.insert(1, Datagrams { socket, datagrams });
        }),
        ("sent datagram: no such socket", |record| {
            record.sent_datagrams[0].socket = Holder::udp(3)
        }),
        ("sent datagram: no such error", |record| {
            record.sent_datagrams[0].error = 5000
        }),
        ("sent datagram: datagrams out of order", |record| {
            let mut other = sent();
            other.socket = Holder::udp(2);
            record.sent_datagrams.insert(0, other);
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "case {at}");
    }
}

/// However long each is, a section takes that many.
#[test]
fn a_section_has_room_for_the_most() {
    let mut record = sample::x86();
    let one = datagram(0);
    record.datagrams[0].datagrams = vec![one; Datagrams::MOST];
    let mut body = Output::default();
    record.datagrams[0].put(&mut body).unwrap();
    assert!(body.len() <= MOST_BYTES);
    assert!(body.len() + body.len() / Datagrams::MOST > MOST_BYTES);
    let (bytes, sum) = written(&record);
    assert!(read(&bytes, sum) == Ok(record));
    assert_eq!(Datagrams::NAME, "datagrams");
}

#[test]
fn sockets_and_datagrams_count() {
    let mut record = sample::x86();
    // Names of events count by themselves.
    record.heard.clear();
    let count = |change: fn(&mut Costs)| record.bytes_to_go_on(&Costs::of(change));
    assert_eq!(count(|costs| costs.datagram_socket = 1), 2 + 2);
    // Three that wait and one that was sent, and two groups with one source. The
    // raw ones have one that waits and one group, and the socket of the link
    // layer two frames and one that it asked an interface for. That of netlink
    // has two messages, and a TUN device two packets. Routers hear of three
    // groups, one of which has two sources.
    assert_eq!(count(|costs| costs.datagram = 1), 4 + 3 + 2 + 3 + 2 + 2 + 5);
    let mut without = record.clone();
    without.sent_datagrams.clear();
    empty(&mut without);
    let bytes = |record: &Record| record.bytes_to_go_on(&Costs::of(|costs| costs.byte = 1));
    assert_eq!(bytes(&record) - bytes(&without), 7 + 9 + 3 + 14 + 8 + 33);
}
