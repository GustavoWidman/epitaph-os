//! Filters of sockets for the samples, and what the checks say of others.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use super::sample;
use crate::{parts::*, Bytes, Record};

fn returns(operand: u32) -> FilterInstruction {
    FilterInstruction {
        code: 6,
        jump_true: 0,
        jump_false: 0,
        operand,
    }
}

/// Gives a socket of TCP and one of UDP in `record` a filter, and a raw one a
/// program.
pub fn add(record: &mut Record) {
    let of_tcp = SocketFilter {
        socket: Holder::tcp(1),
        is_locked: true,
        program: Vec::new(),
    };
    let load = FilterInstruction {
        code: 0x28,
        jump_true: 1,
        jump_false: 2,
        operand: 0xffff_f004,
    };
    let of_udp = SocketFilter {
        socket: Holder::udp(2),
        is_locked: false,
        program: vec![load, returns(96)],
    };
    record.socket_filters = vec![of_tcp, of_udp];
    record.socket_programs = vec![SocketProgram {
        socket: Holder::raw(1),
        is_locked: true,
        program: 14,
    }];
}

/// Gives a socket of TCP and one of netlink in `record` attributes.
pub fn add_attributes(record: &mut Record) {
    let attribute = |name: &[u8], value: &[u8]| Attribute {
        name: Bytes(name.to_vec()),
        value: Bytes(value.to_vec()),
    };
    let of_tcp = SocketAttributes {
        socket: Holder::tcp(1),
        attributes: vec![attribute(b"user.origin", b"a"), attribute(b"user.job", b"")],
    };
    let of_netlink = SocketAttributes {
        socket: Holder::netlink(1),
        attributes: vec![attribute(b"user.of", &[0, 255])],
    };
    record.socket_attributes = vec![of_tcp, of_netlink];
}

type Change = fn(&mut Vec<SocketFilter>);
type ProgramChange = fn(&mut Vec<SocketProgram>);

fn after(change: Change) -> String {
    let mut record = sample::x86();
    change(&mut record.socket_filters);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn a_filter_is_of_a_socket() {
    let order = "socket filter: sockets out of order";
    let none = "socket filter: no such socket";
    let cases: [(&str, Change); 11] = [
        (order, |all| all.swap(0, 1)),
        (order, |all| all[1].socket = Holder::tcp(1)),
        (none, |all| all[0].socket = Holder::tcp(99)),
        (none, |all| all[1].socket = Holder::udp(99)),
        ("socket filter: one of something that has none", |all| {
            all[0].socket = Holder::pipe(1)
        }),
        ("socket filter: one that does nothing", |all| {
            all[0].is_locked = false
        }),
        ("fits", |all| all[1].is_locked = true),
        ("fits", |all| all[0].socket = Holder::unix(1)),
        ("fits", |all| all.clear()),
        ("fits", |all| {
            all[1].program = vec![returns(0); SocketFilter::MOST]
        }),
        (
            "socket filter: more instructions than a program has",
            |all| all[1].program = vec![returns(0); SocketFilter::MOST + 1],
        ),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "case {at}");
    }
}

#[test]
fn a_socket_finds_its_filter() {
    let record = sample::x86();
    let of = |holder| record.filter_of(&holder);
    assert_eq!(of(Holder::tcp(1)), Some(&record.socket_filters[0]));
    assert_eq!(of(Holder::udp(2)), Some(&record.socket_filters[1]));
    assert_eq!(of(Holder::udp(1)), None);
    // The bytes of a connection go by another kind than its socket.
    assert_eq!(of(Holder::connection(1)), None);
}

#[test]
fn a_program_filters_for_a_socket() {
    let record = sample::x86();
    let of = |holder| record.program_of(&holder);
    assert_eq!(of(Holder::raw(1)), Some(&record.socket_programs[0]));
    assert_eq!(of(Holder::tcp(1)), None);
    let after = |change: ProgramChange| {
        let mut record = sample::x86();
        change(&mut record.socket_programs);
        match sample::check(&record) {
            Ok(()) => "fits".to_string(),
            Err(error) => error.to_string(),
        }
    };
    let cases: [(&str, ProgramChange); 9] = [
        ("sockets out of order", |all| all.push(all[0].clone())),
        ("no such socket", |all| all[0].socket = Holder::unix(99)),
        ("one of something that has none", |all| {
            all[0].socket = Holder::pipe(1)
        }),
        ("no such program", |all| all[0].program = 99),
        ("a program for something else", |all| all[0].program = 13),
        ("a second filter of a socket", |all| {
            all[0].socket = Holder::tcp(1)
        }),
        ("fits", |all| all[0].socket = Holder::unix(1)),
        ("fits", |all| all[0].is_locked = false),
        ("fits", |all| all.clear()),
    ];
    for (wanted, change) in cases {
        let said = after(change);
        let said = said.trim_start_matches("BPF program of a socket: ");
        assert_eq!(said, wanted);
    }
}

#[test]
fn attributes_are_of_a_socket() {
    let after = |change: fn(&mut Vec<SocketAttributes>)| {
        let mut record = sample::x86();
        change(&mut record.socket_attributes);
        match sample::check(&record) {
            Ok(()) => "fits".to_string(),
            Err(error) => error.to_string(),
        }
    };
    let none = "socket attributes: no such socket";
    let order = "socket attributes: sockets out of order";
    assert_eq!(after(|all| all.swap(0, 1)), order);
    assert_eq!(after(|all| all[1].socket = Holder::tcp(1)), order);
    assert_eq!(after(|all| all[0].socket = Holder::tcp(99)), none);
    assert_eq!(after(|all| all[1].socket = Holder::netlink(99)), none);
    // Those of a UNIX socket are with the socket.
    let of_unix = "socket attributes: one of something that has none";
    assert_eq!(after(|all| all[0].socket = Holder::unix(1)), of_unix);
    let empty = "socket attributes: one without any";
    assert_eq!(after(|all| all[0].attributes.clear()), empty);
    assert_eq!(after(|all| all.clear()), "fits");
}

#[test]
fn a_socket_finds_its_attributes() {
    let record = sample::x86();
    let of = |holder| record.attributes_of(&holder);
    assert_eq!(of(Holder::tcp(1)), record.socket_attributes[0].attributes);
    assert_eq!(
        of(Holder::netlink(1)),
        record.socket_attributes[1].attributes
    );
    assert_eq!(of(Holder::udp(1)), []);
}
