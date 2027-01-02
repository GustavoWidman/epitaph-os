//! Connections that the next kernel goes on with: programs and packets see of
//! them what they would without the change.
//!
//! What all other tests know of connections goes through a record as well, as
//! [`World::run`] has another kernel go on after every batch.

#[path = "all/common/mod.rs"]
mod common;
#[path = "../../asked/tests/scarce/mod.rs"]
mod scarce;

use std::{net::IpAddr, time::Duration};

use abi::Errno;
use common::{
    datagram, equals, expression, extension, hook, load, masquerading, packet, payload, tcp, udp,
    verdict, Batch, World, ACCEPT, ACK, DROP, INSIDE, OUTSIDE, ROUTER, RST, SYN,
};
use filter::{
    conntrack::{record as connections, settings::Setting, Event, Space},
    context::{family, Hook, Host, Meta, State},
    hooks::Outcome,
    record::Unfit,
    set::flag,
    wire::{message_type, Answer, Generic, Put},
};
use net::netlink::{flags, messages, Header, Writer};

const FIN: u8 = 1;
const PSH: u8 = 8;
const RAW: i32 = -300;
const MANGLE: i32 = -150;

/// What a step does before its packet comes.
const SHORT: Duration = Duration::from_millis(1100);
/// UDP that nobody answers is over by then, and TCP is not.
const LONG: Duration = Duration::from_secs(45);

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

fn client(port: u16) -> (IpAddr, u16) {
    (ip("10.0.0.5"), port)
}

fn server(port: u16) -> (IpAddr, u16) {
    (ip("192.0.2.9"), port)
}

/// The client as the server sees it.
fn router(port: u16) -> (IpAddr, u16) {
    (ROUTER.into(), port)
}

/// Everything that programs see of connections.
fn seen(world: &World) -> (String, Vec<u8>) {
    let space = &world.space;
    let mut list = format!("{} connections\n{}", space.count(), space.counters());
    for conn in space.all() {
        space.show(&conn, world.machine.now(), &mut list).unwrap();
    }
    let mut writer = Writer::new(usize::MAX);
    let header = Header {
        kind: message_type(1, 1),
        flags: flags::REQUEST | flags::DUMP,
        ..Header::default()
    };
    writer.message(header, &Generic::default(), |_| {});
    let request = writer.into_bytes();
    let message = messages(&request).next().unwrap();
    let answer =
        filter::conntrack::netlink::request(space, &common::ASKER, &message, &world.machine);
    let Ok(Answer::Dump(header, mut fill)) = answer else {
        panic!("no list");
    };
    let mut messages = Writer::new(usize::MAX);
    assert_eq!(fill(space, &mut messages, header), Ok(true));
    (list, messages.into_bytes())
}

/// Has the next kernel go on with the connections alone, where the same sockets
/// listen to what becomes of them.
fn only_connections_go_on(world: &mut World) {
    let pieces = world.record_connections();
    world.resume_connections(&pieces).expect("connections");
    world.space.listen(!0);
}

/// Takes a packet through the machine: what becomes of it, what it is in the end
/// and of which connection.
fn pass(world: &World, bytes: &[u8], mark: u32, out: bool) -> impl PartialEq + core::fmt::Debug {
    let mut packet = datagram(bytes.to_vec());
    let mut meta = Meta {
        mark,
        ..Meta::default()
    };
    let (from, to) = match out {
        true => (&INSIDE, &OUTSIDE),
        false => (&OUTSIDE, &INSIDE),
    };
    let mut outcome = world.hook(Hook::Prerouting, &mut packet, &mut meta, Some(from), None);
    if outcome == Outcome::Accept {
        outcome = world.hook(Hook::Postrouting, &mut packet, &mut meta, None, Some(to));
    }
    let track = meta.track;
    let id = track.conn.map(|conn| conn.id);
    let bytes = packet.packet.to_wire();
    (outcome, bytes, track.state, track.reply, id)
}

/// `struct xt_ct_target_info_v1` for the zone with the number of a packet's
/// mark, of both directions or of one.
fn zone_by_mark(direction: u16) -> Vec<u8> {
    const BY_MARK: u16 = 16;
    let mut info = [0; 72];
    info[..2].copy_from_slice(&(BY_MARK | direction).to_ne_bytes());
    extension("target", "CT", 2, &info)
}

/// Rules that put packets in zones and mark connections, and a table that
/// translates what leaves.
fn world(family: u8, direction: u16) -> World {
    const MARK: u32 = 3;
    let mut world = masquerading(family);
    let set_mark = expression("ct", |out| {
        out.be32(2, MARK);
        out.be32(4, 1);
    });
    world.load(
        &Batch::named(family, "raw")
            .table()
            .base("raw", "filter", (hook::PREROUTING, RAW), ACCEPT)
            .rule("raw", &[zone_by_mark(direction)])
            .base("mark", "filter", (hook::PREROUTING, MANGLE), ACCEPT)
            .rule("mark", &[load(1, &77_u32.to_ne_bytes()), set_mark])
            .end(),
    );
    for setting in [Setting::Accounting, Setting::Timestamp] {
        world.space.settings.set(setting, 1);
    }
    world.space.listen(!0);
    world
}

struct Step {
    after: Duration,
    bytes: Vec<u8>,
    mark: u32,
    out: bool,
}

/// What a client and a server say to each other, in all protocols that the
/// machine follows and in every state of theirs.
fn talk() -> Vec<Step> {
    let mut steps = Vec::new();
    let mut step = |after, mark, out, bytes| {
        steps.push(Step {
            after,
            bytes,
            mark,
            out,
        });
    };
    let go = |port, flags, seq, ack| tcp(client(port), server(80), flags, seq, ack);
    let come = |port, flags, seq, ack| tcp(server(80), router(port), flags, seq, ack);
    // From the first packet to the last, and once more from the same port.
    step(SHORT, 0, true, go(1000, SYN, 10, 0));
    step(SHORT, 0, false, come(1000, SYN | ACK, 900, 11));
    step(SHORT, 0, true, go(1000, ACK, 11, 901));
    step(SHORT, 0, true, go(1000, ACK | PSH, 11, 901));
    // Far outside of the window.
    step(SHORT, 0, true, go(1000, ACK, 11 + (1 << 30), 901));
    step(SHORT, 0, true, go(1000, ACK | FIN, 11, 901));
    step(SHORT, 0, false, come(1000, ACK, 901, 12));
    step(SHORT, 0, false, come(1000, ACK | FIN, 901, 12));
    step(SHORT, 0, true, go(1000, ACK, 12, 902));
    step(SHORT, 0, true, go(1000, SYN, 5000, 0));
    // One that is refused, one that is reset and one from its middle on.
    step(SHORT, 0, true, go(1001, SYN, 10, 0));
    step(SHORT, 0, false, come(1001, RST | ACK, 0, 11));
    step(SHORT, 0, true, go(1002, ACK, 700, 300));
    step(SHORT, 0, false, come(1002, ACK, 300, 700));
    step(SHORT, 0, true, go(1002, RST, 700, 300));
    step(SHORT, 0, true, go(1003, SYN, 10, 0));
    // Both ends begin.
    step(SHORT, 0, true, go(1004, SYN, 10, 0));
    step(SHORT, 0, false, come(1004, SYN, 900, 0));
    step(SHORT, 0, true, go(1004, SYN | ACK, 10, 901));
    // The same ports in two zones, one of which nobody answers.
    let ask = || udp(client(2000), server(53), b"?");
    let answer = || udp(server(53), router(2000), b"yes");
    for mark in [1, 2, 0] {
        step(SHORT, mark, true, ask());
    }
    for _ in 0..3 {
        step(SHORT, 2, false, answer());
        step(SHORT, 2, true, ask());
    }
    // A ping, and an error about what somebody asked.
    let echo = |kind| vec![kind, 0, 0, 0, 0, 9, 0, 1];
    let (inside, outside) = (client(0).0, server(0).0);
    let router = ROUTER.into();
    step(SHORT, 0, true, packet(inside, outside, 1, &echo(8), 2));
    step(SHORT, 0, false, packet(outside, router, 1, &echo(0), 2));
    let mut error = vec![3, 1, 0, 0, 0, 0, 0, 0];
    error.extend(udp(self::router(2000), server(53), b"?"));
    for mark in [2, 3] {
        step(SHORT, mark, false, packet(outside, router, 1, &error, 2));
    }
    // Some are over by then.
    step(LONG, 1, true, ask());
    step(SHORT, 2, false, answer());
    step(SHORT, 0, false, come(1003, SYN | ACK, 900, 11));
    steps
}

fn talk_in_v6() -> Vec<Step> {
    let (client, server) = (ip("fd00::5"), ip("2001:db8:2::9"));
    let router = common::ROUTER6.into();
    let mut steps = Vec::new();
    for (flags, back, seq, ack) in [
        (SYN, false, 10, 0),
        (SYN | ACK, true, 900, 11),
        (ACK, false, 11, 901),
        (ACK | FIN, true, 901, 11),
    ] {
        let bytes = match back {
            false => tcp((client, 1000), (server, 80), flags, seq, ack),
            true => tcp((server, 80), (router, 1000), flags, seq, ack),
        };
        steps.push(Step {
            after: SHORT,
            bytes,
            mark: 0,
            out: !back,
        });
    }
    let asks = udp((client, 2000), (server, 53), b"?");
    for (after, mark) in [(SHORT, 5), (LONG, 5), (SHORT, 6)] {
        steps.push(Step {
            after,
            bytes: asks.clone(),
            mark,
            out: true,
        });
    }
    steps
}

/// One machine starts another kernel between any two packets, and the other one
/// never does.
#[test]
fn nobody_can_tell_that_another_kernel_goes_on() {
    const BOTH: u16 = 0;
    const ORIGINAL: u16 = 4;
    const REPLY: u16 = 8;
    let mut states = std::collections::BTreeSet::new();
    for (family, steps) in [(family::IPV4, talk()), (family::IPV6, talk_in_v6())] {
        for direction in [BOTH, ORIGINAL, REPLY] {
            let [stays, mut goes] = [world(family, direction), world(family, direction)];
            for (at, step) in steps.iter().enumerate() {
                for world in [&stays, &goes] {
                    world.machine.wait(step.after);
                    world.space.sweep(world.machine.now(), at);
                }
                let [one, other] =
                    [&stays, &goes].map(|world| pass(world, &step.bytes, step.mark, step.out));
                assert_eq!(one, other, "packet {at} in family {family}");
                let list = seen(&stays);
                assert_eq!(list, seen(&goes), "after packet {at} in family {family}");
                let [one, other] = [&stays, &goes].map(|world| world.space.events());
                assert_eq!(one, other, "told of packet {at} in family {family}");
                states.extend(list.0.split(' ').filter_map(|word| {
                    let is_state = word.len() > 3
                        && word
                            .bytes()
                            .all(|byte| matches!(byte, b'A'..=b'Z' | b'_' | b'2'));
                    is_state.then(|| word.to_string())
                }));
                only_connections_go_on(&mut goes);
                assert!(
                    list == seen(&goes),
                    "before packet {} in family {family}",
                    at + 1
                );
            }
            for world in [&stays, &goes] {
                world.machine.wait(Duration::from_secs(1_000_000));
                (0..16).for_each(|share| world.space.sweep(world.machine.now(), share));
                assert_eq!(world.space.count(), 0);
            }
            assert_eq!(stays.space.events(), goes.space.events(), "of the end");
        }
    }
    let states: Vec<&str> = states.iter().map(String::as_str).collect();
    let wanted = [
        "CLOSE",
        "CLOSE_WAIT",
        "ESTABLISHED",
        "FIN_WAIT",
        "LAST_ACK",
        "SYN_RECV",
        "SYN_SENT",
        "SYN_SENT2",
        "TIME_WAIT",
    ];
    assert_eq!(states, wanted);
}

/// Time goes on while the machine stands still: the next kernel forgets what
/// ended meanwhile, and tells of it.
#[test]
fn what_ends_while_the_machine_stands_still_is_told() {
    let mut world = world(family::IPV4, 0);
    pass(&world, &udp(client(1), server(53), b"?"), 0, true);
    pass(&world, &tcp(client(2), server(80), SYN, 1, 0), 0, true);
    assert_eq!(world.space.events().len(), 2);
    let pieces = world.record_connections();
    world.machine.wait(LONG);
    world.resume_connections(&pieces).unwrap();
    world.space.listen(!0);
    assert_eq!(world.space.count(), 2);
    assert_eq!(seen(&world).0.lines().count(), 4, "it is in no list");
    (0..16).for_each(|share| world.space.sweep(world.machine.now(), share));
    let events = world.space.events();
    let events: Vec<_> = events.iter().map(|(event, _)| *event).collect();
    assert_eq!((events, world.space.count()), (vec![Event::Destroy], 1));
}

/// A packet that is still on its way has no connection in the table. The next
/// packet of the same ends begins one, by the rules.
#[test]
fn a_connection_that_nobody_confirmed_begins_again() {
    let mut world = world(family::IPV4, 0);
    let bytes = tcp(client(1), server(80), SYN, 1, 0);
    let (mut packet, mut meta) = (datagram(bytes.clone()), Meta::default());
    world.hook(
        Hook::Prerouting,
        &mut packet,
        &mut meta,
        Some(&INSIDE),
        None,
    );
    assert_eq!((meta.track.state, world.space.count()), (State::New, 0));
    only_connections_go_on(&mut world);
    assert_eq!(world.space.count(), 0);
    pass(&world, &bytes, 0, true);
    assert_eq!(world.space.count(), 1);
}

/// The packets of one connection may look like the answers of another, whose zone
/// is of both directions: it gets in after that one, and would not before it.
/// The table has them in any order, and the next kernel takes all.
#[test]
fn connections_that_came_in_one_order_alone_go_on() {
    const PAIRS: u16 = 100;
    const BOTH: u16 = 0;
    const ORIGINAL: u16 = 4;
    let mut world = World::new();
    let mut batch = Batch::named(family::IPV4, "raw");
    batch.table();
    batch.base("raw", "filter", (hook::PREROUTING, RAW), ACCEPT);
    let own = [10, 0, 0, 5];
    let of_client = [payload(1, 12, 4), equals(&own), zone_by_mark(BOTH)];
    batch.rule("raw", &of_client);
    batch.rule("raw", &[zone_by_mark(ORIGINAL)]);
    world.load(&batch.end());
    for port in 1..=PAIRS {
        pass(&world, &udp(client(port), server(53), b"?"), 5, true);
        pass(&world, &udp(server(53), client(port), b"?"), 5, false);
    }
    assert_eq!(world.space.count(), 2 * usize::from(PAIRS));
    world.go_on().unwrap();
    assert_eq!(world.space.count(), 2 * usize::from(PAIRS));
    world.machine.wait(LONG);
    (0..16).for_each(|share| world.space.sweep(world.machine.now(), share));
    assert_eq!(world.space.count(), 0);
}

/// `ct count over` this many.
fn over(most: u32) -> Vec<u8> {
    expression("connlimit", |out| {
        out.be32(1, most);
        out.be32(2, 1);
    })
}

/// Rules that drop what an address has over three connections, by whatever way
/// there is to count them.
fn counting() -> Vec<(&'static str, World)> {
    let alone = |rule: &dyn Fn(&mut Batch) -> Vec<Vec<u8>>| {
        let mut world = World::new();
        let mut batch = Batch::new(family::IPV4);
        batch.table();
        let mut rule = rule(&mut batch);
        rule.push(verdict(DROP, None));
        batch.base("a", "filter", (hook::PREROUTING, MANGLE), ACCEPT);
        // Of another rule, whose lists nobody may take for those of the other.
        batch.rule("a", &[over(1000)]);
        batch.rule("a", &rule);
        world.load(&batch.end());
        world
    };
    let iptables = |_: &mut Batch| {
        let mut info = [0; 32];
        info[..16].fill(0xff);
        info[16..20].copy_from_slice(&3_u32.to_ne_bytes());
        vec![extension("match", "connlimit", 1, &info)]
    };
    let object = |batch: &mut Batch| {
        batch.message(18, flags::CREATE, |out| {
            out.string(1, b"t");
            out.string(2, b"limit");
            out.be32(3, 5);
            out.nested(4, |out| {
                out.be32(1, 3);
                out.be32(2, 1);
            });
        });
        vec![expression("objref", |out| {
            out.be32(1, 5);
            out.string(2, b"limit");
        })]
    };
    // `add @s { ip saddr ct count over 3 }`
    let set = |batch: &mut Batch| {
        batch.message(9, flags::CREATE, |out| {
            out.string(1, b"t");
            out.string(2, b"s");
            out.be32(3, flag::EVAL);
            out.be32(4, 0);
            out.be32(5, 4);
            out.be32(10, 1);
        });
        let add = expression("dynset", |out| {
            out.string(1, b"s");
            out.be32(3, 0);
            out.be32(4, 1);
            out.bytes(7, &over(3));
        });
        vec![payload(1, 12, 4), add]
    };
    vec![
        ("a rule", alone(&|_| vec![over(3)])),
        ("a match of iptables", alone(&iptables)),
        ("an object", alone(&object)),
        ("the elements of a set", alone(&set)),
    ]
}

/// Whether a packet of this connection gets through.
fn asks(world: &World, from: IpAddr, port: u16) -> bool {
    let bytes = udp((from, port), server(53), b"?");
    let (mut packet, mut meta) = (datagram(bytes), Meta::default());
    world.hook(
        Hook::Prerouting,
        &mut packet,
        &mut meta,
        Some(&INSIDE),
        None,
    ) == Outcome::Accept
        && world.hook(
            Hook::Postrouting,
            &mut packet,
            &mut meta,
            None,
            Some(&OUTSIDE),
        ) == Outcome::Accept
}

#[test]
fn who_counts_connections_goes_on_counting() {
    for (what, mut world) in counting() {
        let of_each = matches!(what, "a match of iptables" | "the elements of a set");
        let (one, other) = (client(0).0, ip("10.0.0.6"));
        for port in 1..=3 {
            assert!(asks(&world, one, port), "{what}: connection {port}");
            world.go_on().unwrap();
        }
        assert!(!asks(&world, one, 4), "{what}: one too many");
        world.go_on().unwrap();
        assert!(!asks(&world, one, 4), "{what}: still one too many");
        world.machine.wait(SHORT);
        assert!(asks(&world, one, 2), "{what}: one that it has");
        assert_eq!(asks(&world, other, 1), of_each, "{what}: of another");
        world.go_on().unwrap();
        // Those of one that is gone make room again.
        world.machine.wait(LONG);
        assert!(asks(&world, one, 5), "{what}: after a while");
    }
}

/// All programs rest while the last kernel writes its connections and looks at
/// what it has written, and no memory for that is no reason to stop.
#[test]
fn no_memory_leaves_connections_alone() {
    for (what, world) in counting() {
        assert!(asks(&world, client(0).0, 1), "{what}");
        let pieces = world.record_connections();
        let written = scarce::each_request_fails(
            || {
                let room = &mut |bytes| Ok(asked::room(bytes)?);
                connections::write(&world.space, &world.ruleset, room, &mut |_| Ok(()))
            },
            |result| *result == Err(Unfit::Errno(Errno::ENOMEM)),
        );
        assert!(written > 0, "{what}: {written}");
        let checked = scarce::each_request_fails(
            || connections::check(pieces.iter().map(Vec::as_slice), &world.ruleset),
            |result| *result == Err(Errno::ENOMEM),
        );
        let has_set = what == "the elements of a set";
        assert_eq!(checked > 0, has_set, "{what}: {checked}");
    }
}

/// More connections than any buffer or piece of a record has room for at once.
#[test]
fn many_connections_go_on() {
    const COUNT: u16 = 5000;
    let mut world = World::new();
    let mut batch = Batch::new(family::IPV4);
    batch.table();
    batch.base("a", "filter", (hook::PREROUTING, MANGLE), ACCEPT);
    batch.rule("a", &[over(COUNT.into()), verdict(DROP, None)]);
    world.load(&batch.end());
    for port in 0..COUNT {
        assert!(asks(&world, client(0).0, port + 1));
    }
    assert!(world.record_connections().len() > 1);
    world.go_on().unwrap();
    assert_eq!(world.space.count(), COUNT.into());
    for port in 0..COUNT {
        assert!(asks(&world, client(0).0, port + 1), "{port}");
    }
    assert!(!asks(&world, client(0).0, COUNT + 1));
}

/// What a kernel writes that another one spoils is refused, or makes connections
/// that packets can come for.
#[test]
fn spoiled_records() {
    let mut world = world(family::IPV4, 0);
    for step in talk() {
        pass(&world, &step.bytes, step.mark, step.out);
    }
    let piece = world.record_connections().concat();
    let resume = |world: &mut World, piece: &[u8]| {
        let space = Space::default();
        let result = connections::read([piece], &space, &world.ruleset);
        let check = connections::check([piece], &world.ruleset);
        let check = check
            .map_err(|errno| Unfit::Because(format!("a connection cannot be made: {errno:?}")));
        assert_eq!(check, result, "the kernel that leaves them sees it as well");
        world.space = space;
        result
    };
    let mut state = 1_u64;
    let mut random = |below: usize| {
        state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
        (state >> 33) as usize % below
    };
    const TIMES: usize = 3000;
    let mut refused = 0;
    for _ in 0..TIMES {
        let mut piece = piece.clone();
        for _ in 0..1 + random(3) {
            let at = random(piece.len());
            piece[at] = [0, 0xff, piece[at] ^ 1 << random(8)][random(3)];
        }
        if resume(&mut world, &piece).is_err() {
            refused += 1;
            continue;
        }
        for step in talk().iter().step_by(7) {
            pass(&world, &step.bytes, step.mark, step.out);
        }
        seen(&world);
        (0..16).for_each(|share| world.space.sweep(world.machine.now(), share));
    }
    assert!((TIMES / 20..TIMES).contains(&refused), "{refused}");
    for length in [1, 5, piece.len() - 1] {
        let result = resume(&mut world, &piece[..length]);
        assert!(matches!(result, Err(Unfit::Because(_))), "{length}");
    }
    let twice = [&piece[..], &piece[..]].concat();
    assert!(resume(&mut world, &twice).is_err());
    // The last item is the only connection, which has two places then.
    let mut world = self::world(family::IPV4, 0);
    let nothing = world.record_connections().concat();
    pass(&world, &udp(client(1), server(53), b"?"), 0, true);
    let piece = world.record_connections().concat();
    let twice = [&piece[..], &piece[nothing.len()..]].concat();
    let alone = &piece[nothing.len()..];
    assert!(resume(&mut world, alone).is_err(), "without a table");
    resume(&mut world, &twice).unwrap();
    assert_eq!(world.space.count(), 2);
    world.machine.wait(LONG);
    (0..16).for_each(|share| world.space.sweep(world.machine.now(), share));
    assert_eq!(world.space.count(), 0);
}

/// A machine without connections has nothing to say of them.
#[test]
fn no_connections_take_no_record() {
    let world = World {
        space: Space::default(),
        ..World::new()
    };
    assert!(world.record_connections().is_empty());
}
