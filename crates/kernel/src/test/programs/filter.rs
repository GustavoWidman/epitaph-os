//! The packet filter that a kernel leaves to the next one.

use alloc::{boxed::Box, vec, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::atomic::Ordering,
    time::Duration,
};

use abi::Errno;
use buffer::Bytes as Contents;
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

use super::{datagrams, network::with_each_refused};
use crate::{
    inet::netfilter::{
        limits, pause,
        record::{check as check_connections, in_the_way, recorded},
        Machine,
    },
    inet::{now, udp::UdpSocket, Asked, Family, Owner},
    namespace::{Net, NetNs},
    sched,
    test::{check, TestResult},
    time::{self, skip},
};

/// `NFNL_SUBSYS_NFTABLES`
const SUBSYSTEM: u16 = 10 << 8;
const BEGIN: u16 = 16;
const END: u16 = 17;
const NEW_TABLE: u16 = SUBSYSTEM;
const DEL_TABLE: u16 = SUBSYSTEM | 2;
const NEW_CHAIN: u16 = SUBSYSTEM | 3;
const NEW_RULE: u16 = SUBSYSTEM | 6;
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

/// The timer that takes away what timed out runs only while something can, and
/// the first packet or change that brings such a thing starts it.
pub fn a_filter_looks_while_something_times_out() -> TestResult {
    let net = &Net::INITIAL;
    let _skips = skip::idle_time();
    rests_within(Duration::from_secs(17))?;
    check(net.netfilter.space.count() == 0, "there are connections")?;
    let table_of_rules = [
        message(NEW_TABLE, INET, 0, &[table()]),
        chain(),
        tracking_rule(),
        timed_set(),
    ];
    change(&table_of_rules)?;
    let result = looks_for_each();
    net.netfilter.space.forget(now(), |_| true);
    change(&[message(DEL_TABLE, INET, 0, &[table()])])?;
    result
}

fn looks_for_each() -> TestResult {
    let filter = &Net::INITIAL.netfilter;
    // Rules alone have nothing that times out.
    check(!filter.is_sweeping(), "the timer runs for rules alone")?;
    // Twice, as the timer ends after each.
    for _ in 0..2 {
        change(&[timed_element()])?;
        check(filter.is_sweeping(), "an element starts no timer")?;
        rests_within(Duration::from_secs(20))?;
        check(!filter.ruleset().is_timed(), "an element is left")?;
        send()?;
        check(filter.space.count() == 1, "nobody tracks a connection")?;
        check(filter.is_sweeping(), "a connection starts no timer")?;
        // It has 30 seconds, and the timer comes 16 later at most.
        rests_within(Duration::from_secs(50))?;
        check(filter.space.count() == 0, "a connection is left")?;
    }
    comes_more_often_for_many()?;
    change(&[timed_element()])?;
    let result = one_comes_as_it_ends();
    pause::set(None);
    result
}

/// A connection that comes after the timer looked, and finds it running, has it
/// go on.
fn one_comes_as_it_ends() -> TestResult {
    let net = &Net::INITIAL;
    pause::set(Some(Box::new(|| {
        let _ = connect(1);
        net.netfilter.sweep(net);
    })));
    let end = time::now() + Duration::from_secs(20);
    while net.netfilter.space.count() == 0 {
        check(time::now() < end, "the timer never ends")?;
        sched::sleep(Duration::from_millis(100));
    }
    // Until the timer that brought it is through.
    sched::sleep(Duration::from_millis(100));
    let goes_on = net.netfilter.is_sweeping();
    net.netfilter.space.forget(now(), |_| true);
    check(goes_on, "a connection is forgotten as the timer ends")?;
    rests_within(Duration::from_secs(2))
}

/// One look at a few connections is enough for a while, and many get one at a
/// part of them each second.
fn comes_more_often_for_many() -> TestResult {
    let net = &Net::INITIAL;
    let runs_in = |seconds| {
        let before = pause::RUNS.load(Ordering::Relaxed);
        sched::sleep(Duration::from_secs(seconds));
        pause::RUNS.load(Ordering::Relaxed) - before
    };
    connect(0)?;
    net.netfilter.sweep(net);
    // Until the first look, which comes soon.
    sched::sleep(Duration::from_secs(2));
    let for_one = runs_in(64);
    (1..2000).try_for_each(connect)?;
    // Until the next one, which finds many.
    sched::sleep(Duration::from_secs(17));
    let for_many = runs_in(8);
    net.netfilter.space.forget(now(), |_| true);
    check((3..=4).contains(&for_one), "not every 16 seconds for one")?;
    check((7..=8).contains(&for_many), "not every second for many")?;
    rests_within(Duration::from_secs(2))
}

fn rests_within(limit: Duration) -> TestResult {
    let end = time::now() + limit;
    while Net::INITIAL.netfilter.is_sweeping() {
        check(time::now() < end, "the timer goes on")?;
        sched::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// A chain that packets of this machine go through.
fn chain() -> Vec<u8> {
    const OUTPUT: u32 = 3;
    let word = |kind, value: u32| attribute(kind, &value.to_be_bytes());
    let hook = [word(1, OUTPUT), word(2, 0)].concat();
    let attributes = [
        table(),
        attribute(3, b"out\0"),
        attribute(4, &hook),
        attribute(7, b"filter\0"),
    ];
    message(NEW_CHAIN, INET, 0, &attributes)
}

/// A rule that asks for the state of a connection, so that there are some.
fn tracking_rule() -> Vec<u8> {
    let word = |kind, value: u32| attribute(kind, &value.to_be_bytes());
    // `NFT_CT_STATE` into a register.
    let state = [word(1, 1), word(2, 0)].concat();
    let expression = [attribute(1, b"ct\0"), attribute(2, &state)].concat();
    let attributes = [
        table(),
        attribute(2, b"out\0"),
        attribute(4, &attribute(1, &expression)),
    ];
    message(NEW_RULE, INET, 0, &attributes)
}

/// A set that rules may add to and whose elements may time out.
fn timed_set() -> Vec<u8> {
    const TIMEOUT_AND_EVAL: u32 = 0x30;
    let word = |kind, value: u32| attribute(kind, &value.to_be_bytes());
    let attributes = [
        table(),
        attribute(2, b"timed\0"),
        word(3, TIMEOUT_AND_EVAL),
        word(4, 0),
        word(5, 4),
        word(10, 1),
    ];
    message(NEW_SET, INET, 0, &attributes)
}

/// An element that goes after three seconds.
fn timed_element() -> Vec<u8> {
    let key = attribute(1, &attribute(1, &7_u32.to_be_bytes()));
    let timeout = attribute(4, &3000_u64.to_be_bytes());
    let element = attribute(1, &[key, timeout].concat());
    let attributes = [table(), attribute(2, b"timed\0"), attribute(3, &element)];
    message(NEW_ELEMENT, INET, 0, &attributes)
}

/// Sends a datagram to this machine, where nobody takes it.
fn send() -> TestResult {
    let owner = Owner { uid: 0, gid: 0 };
    let socket = UdpSocket::opened(Family::V4, owner, NetNs::INITIAL, Default::default(), None);
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    socket.bind(any).map_err(|_| "no port")?;
    let to = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let asked = Asked::default();
    let sent = socket.send(Contents::copy_from(b"?"), Some(to), &asked, false, true);
    datagrams::close(&socket)?;
    check(sent == Ok(1), "a datagram is not sent")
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
