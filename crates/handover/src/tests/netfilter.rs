//! A packet filter for the samples, and what the checks say of others.

use alloc::{
    string::{String, ToString},
    vec,
};

use super::sample;
use crate::{parts::*, wire::Bytes, Record};

/// What is wrong with it.
type Damage = fn(&mut Record);

/// The port of the socket that tables of it belong to.
const OWNER: u32 = 4242;

/// Gives `record` a filter in two parts with tables of `iptables-legacy`, and a
/// socket that tables belong to.
pub fn add(record: &mut Record) {
    let number = record.netlink_sockets.len() as u32 + 1;
    record.netlink_sockets.push(NetlinkSocket {
        number,
        protocol: 12,
        port: OWNER,
        waiting: 0,
        ..record.netlink_sockets[0].clone()
    });
    record.files.push(File {
        number: record.files.len() as u32 + 1,
        flags: 0o2,
        notice: None,
        to: To::NetlinkSocket(number),
    });
    let part = |owners, messages: &[u8]| PacketFilter {
        net: INITIAL,
        owners,
        memory: 4096,
        messages: Bytes(messages.into()),
    };
    record.packet_filter = vec![part(vec![OWNER], b"rules"), part(vec![], b"more")];
    let part = |messages: &[u8]| LegacyTables {
        net: INITIAL,
        messages: Bytes(messages.into()),
    };
    record.legacy_tables = vec![part(b"table"), part(b"entries")];
    let part = |connections: &[u8]| TrackedConnections {
        net: INITIAL,
        memory: 1024,
        connections: Bytes(connections.into()),
    };
    record.tracked_connections = vec![part(b"one"), part(b"another")];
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
fn a_filter_fits_its_owners() {
    let gone = "packet filter: a table of a socket that is not there";
    let cases: [(&str, Damage); 14] = [
        ("fits", |record| record.tracked_connections.clear()),
        ("tracked connections: a part that says nothing", |record| {
            record.tracked_connections[1].connections.0.clear()
        }),
        ("fits", |record| record.legacy_tables.clear()),
        (
            "tables of iptables-legacy: a part that says nothing",
            |record| record.legacy_tables[1].messages.0.clear(),
        ),
        (
            "tables of iptables-legacy: tables without a filter",
            |record| record.packet_filter.clear(),
        ),
        ("fits", |record| {
            record.packet_filter.clear();
            record.legacy_tables.clear();
        }),
        ("fits", |record| record.packet_filter[0].owners.clear()),
        ("packet filter: one that says nothing", |record| {
            record.packet_filter[1].messages.0.clear()
        }),
        (
            "packet filter: owners that are not in the first",
            |record| record.packet_filter.swap(0, 1),
        ),
        ("packet filter: owners out of order", |record| {
            record.packet_filter[0].owners = vec![OWNER, OWNER]
        }),
        (gone, |record| {
            record.packet_filter[0].owners.push(OWNER + 1)
        }),
        (gone, |record| record.packet_filter[0].owners = vec![0]),
        (gone, |record| {
            record.netlink_sockets.last_mut().unwrap().protocol = 15
        }),
        // Who has the same port in another part of the kernel.
        (gone, |record| {
            record.packet_filter[0].owners = vec![record.netlink_sockets[0].port]
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "case {at}");
    }
}

#[test]
fn the_next_kernel_needs_what_the_parts_say() {
    assert_eq!(sample::x86().bytes_for_packets(), 2 * 4096 + 2 * 1024);
}
