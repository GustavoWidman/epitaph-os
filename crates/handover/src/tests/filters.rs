//! Filters of sockets for the samples, and what the checks say of others.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use super::sample;
use crate::{parts::*, Record};

fn returns(operand: u32) -> FilterInstruction {
    FilterInstruction {
        code: 6,
        jump_true: 0,
        jump_false: 0,
        operand,
    }
}

/// Gives a socket of TCP and one of UDP in `record` a filter.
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
}

type Change = fn(&mut Vec<SocketFilter>);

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
    let cases: [(&str, Change); 10] = [
        (order, |all| all.swap(0, 1)),
        (order, |all| all[1].socket = Holder::tcp(1)),
        (none, |all| all[0].socket = Holder::tcp(99)),
        (none, |all| all[1].socket = Holder::udp(99)),
        (
            "socket filter: one of something that takes no filter",
            |all| all[0].socket = Holder::pipe(1),
        ),
        ("socket filter: one that does nothing", |all| {
            all[0].is_locked = false
        }),
        ("fits", |all| all[1].is_locked = true),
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
