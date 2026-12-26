//! The packet filter that a kernel leaves to the next one.

use alloc::{vec, vec::Vec};

use abi::Errno;
use filter::{ruleset::run_batch, wire::Asker};

use super::network::with_each_refused;
use crate::{
    inet::netfilter::{
        limits,
        record::{in_the_way, recorded},
        Machine,
    },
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
/// More than a piece of the record has.
const ELEMENTS: u32 = 50_000;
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
    let asker = Asker {
        port: 1,
        pid: 0,
        name: *b"ktest\0\0\0\0\0\0\0\0\0\0\0",
    };
    let outcome = run_batch(&old, &batch, &asker, &machine, limits(net), false);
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
    check(in_the_way().is_none(), "a filter in the way of a start")?;
    let mut messages = vec![message(NEW_TABLE, INET, 0, &[table()]), set()];
    messages.extend((0..ELEMENTS).step_by(AT_ONCE as usize).map(elements));
    change(&messages)?;
    let result = look();
    change(&[message(DEL_TABLE, INET, 0, &[table()])])?;
    result?;
    check(in_the_way().is_none(), "no rules are in the way of a start")
}

fn look() -> TestResult {
    let is_refused = || matches!(recorded(), Err(Errno::EIO));
    check(is_refused(), "a filter is left that nobody has looked at")?;
    check(in_the_way().is_none(), "a set is in the way of a start")?;
    let pieces = with_each_refused(2, recorded)?;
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
    check(again == pieces, "something else is left the second time")?;
    change(&[elements(ELEMENTS + AT_ONCE)])?;
    check(is_refused(), "a filter is left that somebody changed")
}
