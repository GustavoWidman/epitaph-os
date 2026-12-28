//! The packet filter that a kernel leaves to the next one.

use alloc::{vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr};

use abi::Errno;
use filter::{
    conntrack::{netlink::request as request_about, tuple, Conn},
    ruleset::run_batch,
    wire::{Answer, Asker},
};
use handover::{
    parts::{TrackedConnections, INITIAL},
    Bytes,
};
use net::netlink::messages;

use super::network::with_each_refused;
use crate::{
    inet::netfilter::{
        limits,
        record::{check as check_connections, in_the_way, recorded},
        Machine,
    },
    inet::now,
    namespace::Net,
    test::{check, TestResult},
};

/// `NFNL_SUBSYS_NFTABLES`
const SUBSYSTEM: u16 = 10 << 8;
const BEGIN: u16 = 16;
const END: u16 = 17;
const NEW_TABLE: u16 = SUBSYSTEM;
const DEL_TABLE: u16 = SUBSYSTEM | 2;
const NEW_SET: u16 = SUBSYSTEM | 9;
const NEW_ELEMENT: u16 = SUBSYSTEM | 12;
/// `NFPROTO_INET`
const INET: u8 = 1;
const IPV4: u8 = 2;
/// More than a piece of the record has.
const ELEMENTS: u32 = 50_000;
const CONNECTIONS: u32 = 5000;
/// Where nobody is.
const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
const ASKER: Asker = Asker {
    port: 1,
    pid: 0,
    name: *b"ktest\0\0\0\0\0\0\0\0\0\0\0",
};
/// In one message, whose attributes have 16 bits for their length.
const AT_ONCE: u32 = 3000;

fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let length = 4 + value.len() as u16;
    let mut all = [length.to_ne_bytes(), kind.to_ne_bytes()].concat();
    all.extend(value);
    all.resize(all.len().next_multiple_of(4), 0);
    all
}

fn message(kind: u16, family: u8, resource: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
    const REQUEST_AND_CREATE: u16 = 0x401;
    let body = [
        &[family, 0][..],
        &resource.to_be_bytes(),
        &attributes.concat(),
    ];
    let body = body.concat();
    let mut all = (16 + body.len() as u32).to_ne_bytes().to_vec();
    all.extend([kind.to_ne_bytes(), REQUEST_AND_CREATE.to_ne_bytes()].concat());
    // The sequence and the port.
    all.extend([0; 8]);
    all.extend(body);
    all
}

/// Changes the rules of the machine as a batch of messages does.
fn change(messages: &[Vec<u8>]) -> TestResult {
    let edge = |kind| message(kind, 0, SUBSYSTEM >> 8, &[]);
    let batch = [edge(BEGIN), messages.concat(), edge(END)].concat();
    let net = &Net::INITIAL;
    let _writer = net.netfilter.writer();
    let (config, old) = (net.config(), net.netfilter.ruleset());
    let machine = Machine::of(net, &config);
    let outcome = run_batch(&old, &batch, &ASKER, &machine, limits(net), false);
    let ruleset = outcome.ruleset.ok_or("a batch is not taken")?;
    net.netfilter.publish(net, old, ruleset);
    outcome.leaving.leave();
    Ok(())
}

fn table() -> Vec<u8> {
    attribute(1, b"ktest\0")
}

fn set() -> Vec<u8> {
    let word = |kind, value: u32| attribute(kind, &value.to_be_bytes());
    let attributes = [
        table(),
        attribute(2, b"set\0"),
        word(4, 0),
        word(5, 4),
        word(10, 1),
    ];
    message(NEW_SET, INET, 0, &attributes)
}

fn elements(first: u32) -> Vec<u8> {
    let element = |number: u32| {
        let key = attribute(1, &attribute(1, &number.to_be_bytes()));
        attribute(1, &key)
    };
    let all: Vec<_> = (first..first + AT_ONCE).map(element).collect();
    let attributes = [table(), attribute(2, b"set\0"), attribute(3, &all.concat())];
    message(NEW_ELEMENT, INET, 0, &attributes)
}

/// Only a filter that somebody has looked at since its last change is left, and
/// a request for memory that is refused leaves nothing behind.
pub fn a_filter_is_left_as_it_was_seen() -> TestResult {
    check(
        in_the_way(&Net::INITIAL).is_none(),
        "a filter in the way of a start",
    )?;
    let mut messages = vec![message(NEW_TABLE, INET, 0, &[table()]), set()];
    messages.extend((0..ELEMENTS).step_by(AT_ONCE as usize).map(elements));
    change(&messages)?;
    let result = look();
    let net = &Net::INITIAL;
    let is_own = |conn: &Conn| tuple::ip(conn.original.dst, false) == PEER;
    net.netfilter.space.forget(now(), is_own);
    change(&[message(DEL_TABLE, INET, 0, &[table()])])?;
    result?;
    check(
        in_the_way(&Net::INITIAL).is_none(),
        "no rules are in the way of a start",
    )
}

/// Has the machine know of a connection, as `conntrack -I` does.
fn connect(number: u32) -> TestResult {
    const NEW: u16 = 1 << 8;
    const UDP: u8 = 17;
    let nested = |kind: u16, all: &[Vec<u8>]| attribute(kind | 0x8000, &all.concat());
    let tuple = |kind, from: (Ipv4Addr, u16), to: (Ipv4Addr, u16)| {
        let addresses = [attribute(1, &from.0.octets()), attribute(2, &to.0.octets())];
        let ports = [
            attribute(1, &[UDP]),
            attribute(2, &from.1.to_be_bytes()),
            attribute(3, &to.1.to_be_bytes()),
        ];
        nested(kind, &[nested(1, &addresses), nested(2, &ports)])
    };
    let IpAddr::V4(peer) = PEER else {
        return Err("a peer of IPv6");
    };
    let (own, peer) = ((Ipv4Addr::LOCALHOST, number as u16), (peer, 53));
    let attributes = [
        tuple(1, own, peer),
        tuple(2, peer, own),
        attribute(7, &600_u32.to_be_bytes()),
    ];
    let request = message(NEW, IPV4, 0, &attributes);
    let message = messages(&request).next().ok_or("no message")?;
    let net = &Net::INITIAL;
    let config = net.config();
    let machine = Machine::of(net, &config);
    let result = request_about(&net.netfilter.space, &ASKER, &message, &machine);
    check(matches!(result, Ok(Answer::Done)), "no connection is made")
}

fn look() -> TestResult {
    let recorded = || recorded(&Net::INITIAL, INITIAL);
    let is_refused = || matches!(recorded(), Err(Errno::EIO));
    check(is_refused(), "a filter is left that nobody has looked at")?;
    check(
        in_the_way(&Net::INITIAL).is_none(),
        "a set is in the way of a start",
    )?;
    let space = &Net::INITIAL.netfilter.space;
    let had = space.count();
    (0..CONNECTIONS).try_for_each(connect)?;
    // The first pieces of both, and the lists of those.
    let left = with_each_refused(4, recorded)?;
    check(
        space.count() == had + CONNECTIONS as usize,
        "a connection is gone",
    )?;
    let pieces = &left.connections;
    let bytes: usize = pieces.iter().map(|part| part.connections.0.len()).sum();
    check(
        pieces.len() > 1 && bytes > CONNECTIONS as usize * 48,
        "a part of the connections is lost",
    )?;
    check(
        pieces[0].memory > u64::from(CONNECTIONS) * 256,
        "another need of memory for connections",
    )?;
    // Holds no rules when it returns, as the next change waits for that.
    let try_again = |connections: Vec<u8>| {
        let left = TrackedConnections {
            net: INITIAL,
            memory: 0,
            connections: Bytes(connections),
        };
        check_connections(&[left], &Net::INITIAL.netfilter.ruleset())
    };
    let first = &pieces[0].connections.0;
    check(
        try_again(first.clone()).is_ok(),
        "nobody can make connections again",
    )?;
    check(
        try_again([&first[..], &[0xff]].concat()) == Err(Errno::EIO),
        "connections are left that nobody can make",
    )?;
    let pieces = &left.filter;
    let bytes: usize = pieces.iter().map(|piece| piece.messages.0.len()).sum();
    check(
        pieces.len() > 1 && bytes > ELEMENTS as usize * 16,
        "a part of a set is lost",
    )?;
    check(
        pieces[0].memory > 0 && pieces[0].owners.is_empty(),
        "another need of memory, or an owner",
    )?;
    let again = recorded().map_err(|_| "nothing is left the second time")?;
    check(again == left, "something else is left the second time")?;
    change(&[elements(ELEMENTS + AT_ONCE)])?;
    check(is_refused(), "a filter is left that somebody changed")
}
