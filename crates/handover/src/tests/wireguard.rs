//! WireGuard interfaces with their peers for the samples, and what the checks
//! say of others.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};
use std::time::{Duration, Instant};

use super::sample;
use crate::{parts::*, Record};

/// The numbers of the interfaces.
const FIRST: u32 = 11;
const SECOND: u32 = 3;
/// The network namespace that the second one is in, with its sockets in the
/// first one.
const OTHER: u32 = 7;

/// What is wrong with it.
type Damage = fn(&mut Record);

fn key(first: u8) -> SecretKey {
    let mut key = SecretKey::zeroes().unwrap();
    *key.bytes_mut() = core::array::from_fn(|at| first ^ at as u8);
    key
}

fn session(local: u32) -> WireguardSession {
    WireguardSession {
        is_initiator: true,
        local,
        remote: 0x4000_0000 + local,
        born: 5_000_000_000,
        sending: Some(key(0x50)),
        receiving: key(0xa0),
        next: 1 << 33,
        end: 70_000,
    }
}

fn peer(place: u32) -> WireguardPeer {
    WireguardPeer {
        net: INITIAL,
        interface: FIRST,
        place,
        key: [0xc0_u8.wrapping_sub(place as u8); 32],
        preshared: SecretKey::zeroes().unwrap(),
        endpoint: None,
        latest: [0; 12],
        last_accepted: None,
        last_handshake: 0,
        received: 0,
        sent: 0,
        timers: WireguardTimers {
            interval: None,
            retry: None,
            keepalive: None,
            unanswered: None,
            wipe: None,
            persistent: None,
            retries: 0,
            last_message: None,
            asked_late: false,
        },
        previous: None,
        current: None,
        next: None,
    }
}

/// Gives `record` an interface with a peer that shares keys with it and one
/// that never came.
pub fn add(record: &mut Record) {
    let interface = Interface {
        number: FIRST,
        name: crate::Bytes(b"wg0".into()),
        ..record.interfaces[0].clone()
    };
    let at = of_net(&record.interfaces, INITIAL).len();
    record.interfaces.insert(at, interface);
    record.wireguard_devices = vec![WireguardDevice {
        net: INITIAL,
        interface: FIRST,
        origin: INITIAL,
        private: Some(key(0x10)),
        port: 51820,
        mark: 0xca6c,
    }];
    let known = WireguardPeer {
        preshared: key(0x20),
        endpoint: Some(WireguardEndpoint {
            address: Address {
                host: Host::V4([192, 0, 2, 7]),
                port: 51821,
                flow: 0,
                scope: 0,
            },
            source: Some(Host::V4([192, 0, 2, 1])),
            interface: 2,
        }),
        latest: [0x40, 0, 0, 0, 0x65, 0, 0, 1, 2, 3, 4, 0],
        last_accepted: Some(4_000_000_000),
        last_handshake: 1_700_000_000_000_000_000,
        received: 123_456,
        sent: 654_321,
        timers: WireguardTimers {
            interval: Some(25_000_000_000),
            retry: Some(11_000_000_000),
            keepalive: Some(12_000_000_000),
            unanswered: Some(13_000_000_000),
            wipe: Some(14_000_000_000),
            persistent: Some(15_000_000_000),
            retries: 3,
            last_message: Some(6_000_000_000),
            asked_late: true,
        },
        previous: Some(WireguardSession {
            sending: None,
            ..session(9)
        }),
        current: Some(session(4)),
        next: Some(session(7)),
        ..peer(0)
    };
    record.wireguard_peers = vec![known, peer(2)];
    let v6 = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];
    record.wireguard_prefixes = vec![WireguardPrefixes {
        net: INITIAL,
        interface: FIRST,
        prefixes: vec![
            prefix(0, Host::V6(v6), 128),
            prefix(0, Host::V4([10, 0, 0, 0]), 8),
            prefix(2, Host::V4([10, 1, 0, 0]), 16),
        ],
    }];
}

fn prefix(peer: u32, host: Host, len: u8) -> WireguardPrefix {
    WireguardPrefix {
        peer,
        to: RoutePrefix { host, len },
    }
}

/// Another one in another network namespace, with its sockets in the first one.
fn add_elsewhere(record: &mut Record) {
    record.interfaces.push(Interface {
        net: OTHER,
        number: SECOND,
        name: crate::Bytes(b"tunnel".into()),
        ..record.interfaces[0].clone()
    });
    record.wireguard_devices.push(WireguardDevice {
        net: OTHER,
        interface: SECOND,
        origin: INITIAL,
        private: None,
        port: 0,
        mark: 0,
    });
    record.wireguard_peers.push(WireguardPeer {
        net: OTHER,
        interface: SECOND,
        ..peer(0)
    });
    record.wireguard_prefixes.push(WireguardPrefixes {
        net: OTHER,
        interface: SECOND,
        prefixes: vec![prefix(0, Host::V4([0; 4]), 0)],
    });
}

fn after(change: impl FnOnce(&mut Record)) -> String {
    let mut record = sample::x86();
    add_elsewhere(&mut record);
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
        ("fits", |_| {}),
        ("WireGuard device: no such interface", |record| {
            let interface = FIRST + 1;
            let other = WireguardDevice {
                interface,
                ..record.wireguard_devices[0].clone()
            };
            record.wireguard_devices.insert(1, other)
        }),
        ("interface: not of one kind", |record| {
            record.wireguard_devices.pop();
        }),
        ("interface: not of one kind", |record| {
            let interface = record.tun_devices[0].interface;
            let other = WireguardDevice {
                interface,
                ..record.wireguard_devices[0].clone()
            };
            record.wireguard_devices.insert(0, other)
        }),
        ("WireGuard device: numbers out of order", |record| {
            let first = record.wireguard_devices[0].clone();
            record.wireguard_devices.insert(0, first)
        }),
        ("WireGuard device: no such network namespace", |record| {
            record.wireguard_devices[1].origin = OTHER + 1
        }),
    ]);
}

#[test]
fn a_peer_is_known_by_its_keys() {
    look(&[
        ("WireGuard peer: no such device", |record| {
            record.wireguard_peers[1].interface = FIRST + 1
        }),
        ("WireGuard peer: numbers out of order", |record| {
            record.wireguard_peers[1].place = 0
        }),
        ("WireGuard peer: two of one key", |record| {
            record.wireguard_peers[1].key = record.wireguard_peers[0].key
        }),
        // Those of another interface are nothing to it.
        ("fits", |record| {
            record.wireguard_peers[2].key = record.wireguard_peers[0].key;
            record.wireguard_peers[2].current = Some(session(4))
        }),
        ("WireGuard peer: two keys of one name", |record| {
            record.wireguard_peers[0].next.as_mut().unwrap().local = 9
        }),
        ("WireGuard peer: two keys of one name", |record| {
            record.wireguard_peers[1].current = Some(session(7))
        }),
        (
            "WireGuard peer: a key to send with that was replaced",
            |record| record.wireguard_peers[0].previous.as_mut().unwrap().sending = Some(key(1)),
        ),
        ("fits", |record| {
            record.wireguard_peers[0].current.as_mut().unwrap().sending = None
        }),
        ("fits", |record| {
            record.wireguard_peers[0].current.as_mut().unwrap().next = u64::MAX - 8192
        }),
        // No counter is as high, and the highest means that the key was left.
        ("WireGuard peer: a counter that is too high", |record| {
            record.wireguard_peers[0].current.as_mut().unwrap().next = u64::MAX - 8191
        }),
        ("WireGuard peer: a counter that is too high", |record| {
            record.wireguard_peers[0].next.as_mut().unwrap().end = u64::MAX
        }),
        ("WireGuard peer: addresses of two families", |record| {
            let endpoint = record.wireguard_peers[0].endpoint.as_mut().unwrap();
            endpoint.source = Some(Host::V6([0; 16]))
        }),
    ]);
}

#[test]
fn a_prefix_is_of_a_peer() {
    look(&[
        ("WireGuard prefixes: no such device", |record| {
            record.wireguard_prefixes[0].interface = 1
        }),
        ("WireGuard prefixes: no such peer", |record| {
            record.wireguard_prefixes[0].prefixes[1].peer = 1
        }),
        ("WireGuard prefixes: namespaces out of order", |record| {
            record.wireguard_prefixes.reverse()
        }),
        ("WireGuard prefixes: no prefixes", |record| {
            record.wireguard_prefixes[1].prefixes.clear()
        }),
        ("WireGuard prefixes: prefixes out of order", |record| {
            record.wireguard_prefixes[0].prefixes.reverse()
        }),
        (
            "WireGuard prefixes: bits past the end of a prefix",
            |record| record.wireguard_prefixes[1].prefixes[0].to.host = Host::V4([1, 0, 0, 0]),
        ),
        // Those of one peer go on in another section.
        ("fits", |record| {
            let mut rest = record.wireguard_prefixes[0].clone();
            rest.prefixes.remove(0);
            record.wireguard_prefixes[0].prefixes.truncate(1);
            record.wireguard_prefixes.insert(1, rest)
        }),
    ]);
}

/// So many that a look at every other one for each takes minutes.
const MANY: u32 = 200_000;

#[test]
fn many_peers_are_told_apart() {
    let with = |last_like: u32| {
        let mut record = sample::x86();
        let peers = (3..MANY).map(|place| {
            let number = match place == MANY - 1 {
                true => last_like,
                false => place,
            };
            let mut key = [0; 32];
            key[..4].copy_from_slice(&number.wrapping_mul(0x9e37_79b1).to_le_bytes());
            WireguardPeer {
                key,
                current: Some(session(1000 + place)),
                ..peer(place)
            }
        });
        let peers: Vec<_> = peers.collect();
        let at = of_net(&record.wireguard_peers, INITIAL).len();
        record.wireguard_peers.splice(at..at, peers);
        let start = Instant::now();
        let result = sample::check(&record).map_err(|error| error.to_string());
        (result, start.elapsed())
    };
    let (result, took) = with(MANY);
    assert_eq!(result, Ok(()));
    assert!(took < Duration::from_secs(10), "{took:?}");
    let (result, _) = with(5);
    assert_eq!(result, Err("WireGuard peer: two of one key".to_string()));
}
