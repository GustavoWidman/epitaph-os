//! TUN devices with their queues for the samples, and what the checks say of
//! others.

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use std::time::{Duration, Instant};

use super::sample;
use crate::{parts::*, waiting::Writer, Record};

/// The numbers of the interfaces.
const TAP: u32 = 4;
const TUN: u32 = 5;

/// What is wrong with it.
type Damage = fn(&mut Record);

fn frame(len: u32) -> WaitingFrame {
    WaitingFrame {
        len,
        whole: len,
        from: [0; 20],
        checksums: 0,
        packet_at: 14,
        tag: None,
        offloads: [1, 1, 0, 0, 0xb4, 5, 34, 0, 16, 0],
        at: None,
    }
}

/// Gives `record` a device with one queue that has packets and one that rests,
/// one that lasts without a queue, and an opening without a device.
pub fn add(record: &mut Record) {
    let first = &record.interfaces[0];
    let interface = |number, name: &[u8]| Interface {
        number,
        name: crate::Bytes(name.into()),
        ..first.clone()
    };
    let interfaces = [interface(TAP, b"tap0"), interface(TUN, b"vpn")];
    record.interfaces.extend(interfaces);
    let tap = TunDevice {
        net: INITIAL,
        interface: TAP,
        address: [2, 0, 0, 7, 8, 9],
        marks: (TunMarks::TAP.with(TunMarks::NO_PI))
            .with(TunMarks::VNET_HDR)
            .with(TunMarks::MULTI_QUEUE),
        virtio_header: 12,
        offloads: 0b111,
        send_buffer: 1 << 20,
        is_little_endian: true,
        speed: 10_000,
        owner: Some(1000),
        group: None,
        has_carrier: true,
    };
    let tun = TunDevice {
        net: INITIAL,
        interface: TUN,
        address: [0; 6],
        marks: TunMarks::PERSIST,
        virtio_header: 10,
        offloads: 0,
        send_buffer: i32::MAX,
        is_little_endian: false,
        speed: u32::MAX,
        owner: None,
        group: Some(100),
        has_carrier: false,
    };
    record.tun_devices = vec![tap, tun];
    let of_tap = |place| {
        Some(TunPlace {
            net: INITIAL,
            interface: TAP,
            place,
        })
    };
    let queue = |number, device, waiting| TunQueue {
        number,
        net: INITIAL,
        wanted: 7 * (number - 1),
        device,
        waiting,
    };
    record.tun_queues = vec![
        queue(1, of_tap(Some(0)), 33),
        queue(2, of_tap(None), 0),
        queue(3, None, 0),
    ];
    record.frames.push(Frames {
        socket: Holder::tun(1),
        frames: vec![frame(15), frame(18)],
    });
    let mut writer = Writer::new(&mut record.waiting, Holder::tun(1));
    writer.add(b"a frame of tap0, and the next one").unwrap();
    record.sort_waiting();
    let node = record.files.iter().find_map(|file| match &file.to {
        To::Node(node) => Some(node.clone()),
        _ => None,
    });
    let node = node.expect("a file with a place");
    for queue in 1..=3 {
        record.files.push(File {
            number: record.files.len() as u32 + 1,
            flags: 0o2,
            notice: None,
            to: To::Tun(TunOpening {
                node: node.clone(),
                queue,
            }),
        });
    }
}

fn after(change: impl FnOnce(&mut Record)) -> String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

fn look(cases: &[(&str, Damage)]) {
    for (at, (wanted, change)) in cases.iter().enumerate() {
        assert_eq!(after(change), *wanted, "case {at}");
    }
}

#[test]
fn a_device_is_an_interface() {
    look(&[
        ("tun device: no such interface", |record| {
            let other = TunDevice {
                interface: 6,
                ..record.tun_devices[1].clone()
            };
            record.tun_devices.push(other)
        }),
        (
            "interface: neither lo nor a card nor one of a program",
            |record| {
                record.tun_devices.pop();
            },
        ),
        (
            "interface: neither lo nor a card nor one of a program",
            |record| {
                let mut card = record.interfaces[1].card.clone().unwrap();
                card.place = crate::Bytes(b"elsewhere".as_slice().into());
                record.interfaces[2].card = Some(card)
            },
        ),
        ("tun device: numbers out of order", |record| {
            record.tun_devices.push(record.tun_devices[1].clone())
        }),
        ("tun device: no such header of virtio", |record| {
            record.tun_devices[0].virtio_header = 65
        }),
        ("tun device: no send buffer", |record| {
            record.tun_devices[0].send_buffer = 0
        }),
        ("tun device: one without a queue", |record| {
            record.tun_devices[1].marks = TunMarks::NO_PI
        }),
    ]);
}

/// So many that a look at every other one for each takes minutes.
const MANY: u32 = 200_000;

#[test]
fn many_devices_have_a_name_each() {
    let with = |name_of: fn(u32) -> String| {
        let mut record = sample::x86();
        let (interface, device) = (&record.interfaces[2], &record.tun_devices[1]);
        let numbers = TUN + 1..TUN + MANY;
        let interfaces: Vec<_> = (numbers.clone())
            .map(|number| Interface {
                number,
                name: crate::Bytes(name_of(number).into_bytes()),
                ..interface.clone()
            })
            .collect();
        let devices: Vec<_> = numbers
            .map(|interface| TunDevice {
                interface,
                ..device.clone()
            })
            .collect();
        let at = of_net(&record.interfaces, INITIAL).len();
        record.interfaces.splice(at..at, interfaces);
        let at = of_net(&record.tun_devices, INITIAL).len();
        record.tun_devices.splice(at..at, devices);
        let start = Instant::now();
        let result = sample::check(&record).map_err(|error| error.to_string());
        (result, start.elapsed())
    };
    let (result, took) = with(|number| format!("tun{number}"));
    assert_eq!(result, Ok(()));
    assert!(took < Duration::from_secs(10), "{took:?}");
    let (result, _) = with(|number| format!("tun{}", number.min(TUN + MANY - 2)));
    assert_eq!(result, Err("interface: two of one name".to_string()));
}

#[test]
fn queues_are_those_of_a_device() {
    look(&[
        ("tun queue: no such device", |record| {
            record.tun_queues[0].device.as_mut().unwrap().interface = 3
        }),
        ("tun queue: packets of no device", |record| {
            record.tun_queues[0].device = None
        }),
        ("tun queue: packets where it takes none", |record| {
            record.tun_queues[0].device.as_mut().unwrap().place = None
        }),
        ("tun device: queues out of order", |record| {
            record.tun_queues[0].device.as_mut().unwrap().place = Some(1)
        }),
        ("tun device: queues out of order", |record| {
            record.tun_queues[1].device = record.tun_queues[0].device.clone()
        }),
        ("fits", |record| {
            record.tun_queues[1].device.as_mut().unwrap().place = Some(1)
        }),
        ("tun device: too many queues", |record| {
            record.tun_devices[0].marks = TunMarks::TAP
        }),
        ("file: not one file for each socket", |record| {
            record
                .files
                .retain(|file| !matches!(&file.to, To::Tun(at) if at.queue == 3))
        }),
        ("frames: no such queue", |record| {
            record.frames[1].socket = Holder::tun(4)
        }),
        ("waiting bytes: not the bytes of the frames", |record| {
            record.frames[1].frames.pop();
        }),
    ]);
}

/// Each device has at most 256 queues, whether they take packets or rest.
#[test]
fn a_device_has_no_more_queues_than_it_can() {
    let with = |count: u32| {
        after(|record| {
            let is_tun = |file: &&File| matches!(file.to, To::Tun(_));
            let last = record.files.iter().find(is_tun).unwrap().clone();
            for number in 4..=count + 1 {
                let place = Some(TunPlace {
                    net: INITIAL,
                    interface: TAP,
                    place: Some(number as u16 - 3),
                });
                record.tun_queues.push(TunQueue {
                    number,
                    net: INITIAL,
                    wanted: 0,
                    device: place,
                    waiting: 0,
                });
                let To::Tun(opening) = &last.to else {
                    unreachable!()
                };
                record.files.push(File {
                    number: record.files.len() as u32 + 1,
                    to: To::Tun(TunOpening {
                        queue: number,
                        ..opening.clone()
                    }),
                    ..last.clone()
                });
            }
        })
    };
    // One of the openings has no device.
    assert_eq!(with(256), "fits");
    assert_eq!(with(257), "tun device: too many queues");
}
