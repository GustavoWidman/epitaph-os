//! A filter that the next kernel goes on with: what it says of itself and what
//! it does with packets are what they would be without the change.
//!
//! The rules of all other tests go through a record as well, as [`World::run`]
//! has another kernel go on after every batch.

mod common;

use std::{net::IpAddr, time::Duration};

use abi::Errno;
use common::{
    datagram, equals, expression, extension, hook, ipset, ipset_addr, load, meta, payload, to_port,
    udp, verdict, Batch, World, ACCEPT, CONTINUE, DROP, INSIDE, OUTSIDE,
};
use filter::{
    context::family::{self, INET, IPV4, IPV6, NETDEV},
    hooks::Outcome,
    ipset::Reply,
    record::{self, attribute, Unfit},
    ruleset::{self, Limits},
    set::flag,
    wire::{message_type, Generic, Put},
};
use net::netlink::{attributes, flags, messages, AttributeWriter, Header, Writer};

const NEW_SET: u16 = 9;
const NEW_ELEMENTS: u16 = 12;
const NEW_OBJECT: u16 = 18;
/// Tables, chains, rules, sets, objects and the generation.
const LISTS: [u8; 6] = [1, 4, 7, 10, 19, 16];

const NESTED: u16 = 0x8000;

/// Everything that programs see of the rules, sets and lists.
fn seen(world: &World) -> Vec<u8> {
    let ask = |family, kind, fill: &dyn Fn(&mut AttributeWriter)| {
        let mut writer = Writer::new(usize::MAX);
        let header = Header {
            kind: message_type(ruleset::SUBSYSTEM, kind),
            flags: flags::REQUEST | flags::DUMP,
            ..Header::default()
        };
        let body = Generic {
            family,
            ..Generic::default()
        };
        writer.message(header, &body, fill);
        writer.into_bytes()
    };
    let mut all = Vec::new();
    for kind in LISTS {
        let list = ask(0, kind, &|_| {});
        all.extend(world.ask(&list).expect("a list"));
    }
    // The elements of each set.
    for (_, table) in world.ruleset.tables(0) {
        for (_, set) in table.sets() {
            let list = ask(table.family, 13, &|out| {
                out.string(1, &table.name);
                out.string(2, &set.name);
            });
            all.extend(world.ask(&list).expect("the elements"));
        }
    }
    if let Reply::Dump(mut dump) = world.ipset(&ipset(8, 7, b"", |_| {})) {
        loop {
            let mut writer = Writer::new(4096);
            let is_over = dump.fill(&mut writer);
            all.extend(writer.into_bytes());
            if is_over {
                break;
            }
        }
    }
    let lists = &world.machine.recent;
    for (name, number) in lists.names() {
        all.extend_from_slice(&name);
        let list = lists.numbered(number).expect("a list");
        let (mut text, mut reader) = (String::new(), filter::recent::Reader::default());
        while reader.read(&list, &mut text) {}
        all.extend(text.into_bytes());
    }
    all
}

/// Loads a batch that has to work, and has no other kernel go on.
fn only_load(world: &mut World, batch: &[u8]) {
    let (_, leaving, acks) = world.begin(batch);
    leaving.leave();
    let refused: Vec<_> = acks.iter().filter(|ack| ack.error.is_some()).collect();
    assert!(refused.is_empty(), "{refused:?}");
}

fn add_set(batch: &mut Batch, name: &str, flags: u32, length: u32, more: &[(u16, u64)]) {
    batch.message(NEW_SET, flags::CREATE, |out| {
        out.string(1, b"t");
        out.string(2, name.as_bytes());
        out.be32(3, flags);
        out.be32(4, 0);
        out.be32(5, length);
        out.be32(10, 1);
        for &(kind, value) in more {
            out.be64(kind, value);
        }
    });
}

fn add_element(batch: &mut Batch, set: &str, key: &[u8], fill: impl FnOnce(&mut AttributeWriter)) {
    batch.message(NEW_ELEMENTS, flags::CREATE, |out| {
        out.string(1, b"t");
        out.string(2, set.as_bytes());
        out.nested(3, |out| {
            out.nested(1, |out| {
                out.nested(1, |out| out.bytes(1, key));
                fill(out);
            });
        });
    });
}

fn counter() -> Vec<u8> {
    expression("counter", |_| {})
}

/// So many packets in a second, and one more.
fn limit(rate: u64) -> Vec<u8> {
    expression("limit", |out| {
        out.be64(1, rate);
        out.be64(2, 1);
        out.be32(3, 1);
    })
}

const FROM: [u8; 4] = [10, 0, 0, 5];

fn send(world: &World, from: impl Into<IpAddr>, port: u16) -> Outcome {
    let from = from.into();
    let to: IpAddr = match from {
        IpAddr::V4(_) => [192, 0, 2, 5].into(),
        IpAddr::V6(_) => "2001:db8::5".parse().unwrap(),
    };
    let mut packet = datagram(udp((from, 1000), (to, port), b"hello"));
    world.forward(&mut packet, &INSIDE, &OUTSIDE)
}

/// Each kind of expression, with one of it, and the port whose packets come to
/// it. None of them needs a connection.
fn samples() -> Vec<(&'static str, Vec<u8>)> {
    let one = |name: &'static str, fill: &dyn Fn(&mut AttributeWriter)| {
        (name, expression(name, |out| fill(out)))
    };
    let value = |out: &mut AttributeWriter, kind, bytes: &[u8]| {
        out.nested(kind, |out| out.bytes(1, bytes));
    };
    let numbers = |list: &'static [(u16, u32)]| {
        move |out: &mut AttributeWriter| {
            for &(kind, number) in list {
                out.be32(kind, number);
            }
        }
    };
    vec![
        ("immediate", load(1, &[1, 2, 3, 4])),
        one("cmp", &|out| {
            numbers(&[(1, 1), (2, 5)])(out);
            value(out, 3, &[0, 0, 0, 0]);
        }),
        one("range", &|out| {
            numbers(&[(1, 1), (2, 0)])(out);
            value(out, 3, &[0, 0, 0, 0]);
            value(out, 4, &[9, 9, 9, 9]);
        }),
        one("bitwise", &|out| {
            numbers(&[(1, 1), (2, 1), (3, 4)])(out);
            value(out, 4, &[0xff, 0xff, 0, 0]);
            value(out, 5, &[0, 0, 1, 1]);
        }),
        one(
            "byteorder",
            &numbers(&[(1, 1), (2, 1), (3, 0), (4, 4), (5, 4)]),
        ),
        ("payload", payload(1, 12, 4)),
        one(
            "exthdr",
            &numbers(&[(1, 2), (2, 2), (3, 0), (4, 1), (5, 1), (6, 1)]),
        ),
        ("meta", meta(3)),
        one("rt", &numbers(&[(1, 2), (2, 0)])),
        one("fib", &numbers(&[(1, 2), (2, 3), (3, 1)])),
        one("hash", &numbers(&[(1, 1), (2, 2), (3, 4), (4, 7)])),
        one("numgen", &numbers(&[(1, 2), (2, 5), (3, 0)])),
        one("numgen", &numbers(&[(1, 2), (2, 5), (3, 1), (4, 3)])),
        one("log", &|out| out.string(2, b"seen")),
        ("counter", counter()),
        ("limit", limit(1_000_000)),
        one("quota", &|out| {
            out.be64(1, 1 << 30);
            out.be32(2, 0);
        }),
        one("last", &|_| {}),
        one("objref", &|out| {
            out.be32(1, 1);
            out.string(2, b"c");
        }),
        one("lookup", &|out| {
            out.string(1, b"plain");
            out.be32(2, 1);
            out.be32(5, 1);
        }),
        one("dynset", &|out| {
            out.string(1, b"seen");
            out.be32(3, 1);
            out.be32(4, 1);
            out.be64(6, 30_000);
            out.nested(10, |out| {
                out.bytes(1, &counter());
                out.bytes(1, &limit(1_000_000));
            });
        }),
        ("match", extension("match", "comment", 0, &[b'a'; 256])),
        (
            "match",
            extension("match", "limit", 0, &{
                let mut info = [0; 40];
                info[..4].copy_from_slice(&1_u32.to_ne_bytes());
                info[4..8].copy_from_slice(&500_u32.to_ne_bytes());
                info
            }),
        ),
        (
            "match",
            extension("match", "statistic", 0, &{
                // Every third, from the second on.
                let mut info = [0; 24];
                info[0] = 1;
                info[2] = 1;
                info[4..8].copy_from_slice(&2_u32.to_ne_bytes());
                info[12..16].copy_from_slice(&1_u32.to_ne_bytes());
                info
            }),
        ),
        (
            "match",
            extension("match", "recent", 1, &{
                let mut info = [0; 228];
                info[8] = 2;
                info[10..14].copy_from_slice(b"seen");
                info[212..].fill(0xff);
                info
            }),
        ),
        ("match", extension("match", "set", 1, &[0, 0, 1, 1])),
        (
            "target",
            extension("target", "MARK", 2, &{
                let mut info = [0; 8];
                info[0] = 7;
                info[4..].fill(0xff);
                info
            }),
        ),
    ]
}

/// The first port of the rules with [`samples`].
const PORT: u16 = 2000;

/// A batch with one rule for each of [`samples`], sets with elements of all
/// kinds, objects, comments and a chain that others jump to.
fn everything(world: &World) -> Vec<u8> {
    let create = ipset(2, 7, b"some", |out| {
        out.string(3, b"hash:ip");
        out.u8(4, 0);
        out.u8(5, 2);
        out.nested(7 | NESTED, |out| {
            // Counters and comments.
            out.be32(0x4008, 8 | 16);
            out.be32(0x4006, 0);
        });
    });
    assert!(matches!(world.ipset(&create), Reply::Done));
    for (last, seconds) in [(5, 0), (6, 8), (7, 100)] {
        let add = ipset(9, 7, b"some", |out| {
            out.nested(7 | NESTED, |out| {
                ipset_addr(out, 1, u32::from_be_bytes([10, 0, 0, last]));
                out.be32(0x4006, seconds);
                out.string(26, b"who this is");
            });
        });
        assert!(matches!(world.ipset(&add), Reply::Done));
    }
    let mut batch = Batch::new(IPV4);
    batch.table();
    batch.message(NEW_OBJECT, flags::CREATE, |out| {
        out.string(1, b"t");
        out.string(2, b"c");
        out.be32(3, 1);
        out.nested(4, |_| {});
        out.bytes(8, b"for who reads it");
    });
    batch.message(NEW_OBJECT, flags::CREATE, |out| {
        out.string(1, b"t");
        out.string(2, b"q");
        out.be32(3, 2);
        out.nested(4, |out| out.be64(1, 5000));
    });
    add_set(&mut batch, "plain", 0, 4, &[]);
    add_set(
        &mut batch,
        "seen",
        flag::TIMEOUT | flag::EVAL,
        4,
        &[(11, 20_000)],
    );
    add_set(&mut batch, "ranges", flag::INTERVAL, 4, &[]);
    for last in 0..200 {
        add_element(&mut batch, "plain", &[10, 0, 0, last], |out| {
            out.bytes(6, &[last; 5]);
        });
    }
    for (last, time) in [(1, 0), (2, 9_000), (3, 500_000)] {
        add_element(&mut batch, "seen", &[10, 9, 0, last], |out| {
            if time != 0 {
                out.be64(4, time);
            }
        });
    }
    // From 10.1.0.0 to 10.1.255.255, and all from 192.0.2.0 on.
    for (key, end) in [([10, 1, 0, 0], 0), ([10, 2, 0, 0], 1), ([192, 0, 2, 0], 0)] {
        add_element(&mut batch, "ranges", &key, |out| {
            if end != 0 {
                out.be32(3, end);
            }
        });
    }
    batch.chain("other").rule("other", &[counter()]);
    batch.base("f", "filter", (hook::FORWARD, 0), DROP);
    batch.base("g", "filter", (hook::FORWARD, 0), ACCEPT);
    batch.rule("f", &[verdict(common::JUMP, Some("other"))]);
    for (port, (_, sample)) in (PORT..).zip(samples()) {
        let mut rule = to_port(port);
        rule.push(payload(1, 12, 4));
        rule.push(sample);
        rule.push(verdict(ACCEPT, None));
        batch.rule("f", &rule);
    }
    batch.end()
}

#[test]
fn everything_goes_on_as_it_was() {
    // One stays under its kernel, the other gets a new one again and again.
    let [mut stays, mut goes] = [World::new(), World::new()];
    for world in [&mut stays, &mut goes] {
        let batch = everything(world);
        only_load(world, &batch);
    }
    let ports = PORT..PORT + samples().len() as u16 + 1;
    for round in 0..40_u8 {
        assert_eq!(goes.go_on(), Ok(()));
        assert!(seen(&stays) == seen(&goes), "other lists in round {round}");
        for port in ports.clone() {
            let from = [10, 0, 0, round % 7];
            let fates = [&stays, &goes].map(|world| send(world, from, port));
            assert_eq!(fates[0], fates[1], "port {port} in round {round}");
        }
        for world in [&stays, &goes] {
            world.machine.wait(Duration::from_millis(777));
            world
                .ruleset
                .sweep(filter::context::Host::now(&world.machine));
        }
    }
    let lines = stays.machine.lines.borrow();
    assert_eq!(*lines, *goes.machine.lines.borrow());
    assert!(!lines.is_empty());
}

/// Whether the value of an attribute is nothing but attributes.
fn nests(value: &[u8]) -> bool {
    let whole: usize = attributes(value)
        .map(|(_, value)| (4 + value.len()).next_multiple_of(4))
        .sum();
    whole != 0 && whole == value.len()
}

/// Whether `bytes` has an attribute, inside of others or not, that only
/// messages of a record have.
fn has_own(bytes: &[u8]) -> bool {
    attributes(bytes).any(|(kind, value)| {
        attribute::ALL.contains(&(kind & 0x3fff)) || nests(value) && has_own(value)
    })
}

#[test]
fn no_list_has_what_only_a_record_has() {
    let mut world = World::new();
    let batch = everything(&world);
    world.load(&batch);
    for port in PORT..PORT + samples().len() as u16 {
        send(&world, FROM, port);
    }
    let is_own = |bytes: &[u8]| messages(bytes).any(|one| has_own(&one.body()[4..]));
    let record = world.record().unwrap();
    assert!(record.iter().any(|piece| is_own(piece)));
    // Lists of `recent` are text.
    world.load(&{
        let mut batch = Batch::new(IPV4);
        batch.message(8, 0, |out| {
            out.string(1, b"t");
            out.string(2, b"f");
        });
        batch.end()
    });
    assert!(world.machine.recent.names().is_empty());
    assert!(!is_own(&seen(&world)));
}

/// `bytes` with one more attribute at the end of every list of attributes in
/// turn, given to `visit`: the message's own and all inside of others.
fn with_one_more(bytes: &[u8], more: &[u8], visit: &mut dyn FnMut(Vec<u8>)) {
    visit([bytes, more].concat());
    let mut at = 0;
    for (kind, value) in attributes(bytes) {
        let end = at + (4 + value.len()).next_multiple_of(4);
        if nests(value) {
            with_one_more(value, more, &mut |inner| {
                let mut one = bytes[..at].to_vec();
                one.extend((4 + inner.len() as u16).to_ne_bytes());
                one.extend(kind.to_ne_bytes());
                one.extend(inner);
                one.resize(one.len().next_multiple_of(4), 0);
                one.extend(&bytes[end.min(bytes.len())..]);
                visit(one);
            });
        }
        at = end;
    }
}

/// A program that sends an attribute of a record gets what it gets for one that
/// nobody knows.
#[test]
fn programs_have_no_say_in_what_only_a_record_has() {
    const UNKNOWN: u16 = 0x3e00;
    let batch = {
        let mut batch = Batch::new(IPV4);
        batch.table();
        batch.message(NEW_OBJECT, flags::CREATE, |out| {
            out.string(1, b"t");
            out.string(2, b"q");
            out.be32(3, 2);
            out.nested(4, |out| out.be64(1, 5000));
        });
        add_set(
            &mut batch,
            "s",
            flag::TIMEOUT | flag::EVAL,
            4,
            &[(11, 20_000)],
        );
        add_set(&mut batch, "ranges", flag::INTERVAL, 4, &[]);
        add_element(&mut batch, "s", &FROM, |out| out.be64(4, 9000));
        add_element(&mut batch, "ranges", &FROM, |_| {});
        batch.base("f", "filter", (hook::FORWARD, 0), DROP);
        batch.rule("f", &[limit(5), expression("last", |_| {})]);
        batch.end()
    };
    let whole: Vec<Vec<u8>> = messages(&batch).map(|one| one.whole.to_vec()).collect();
    let result = |at: usize, body: &[u8]| {
        let mut batch = whole.clone();
        let one = &mut batch[at];
        one.truncate(20);
        one.extend(body);
        let length = one.len() as u32;
        one[..4].copy_from_slice(&length.to_ne_bytes());
        let mut world = World::new();
        let acks = world.run(&batch.concat());
        let acks: Vec<_> = acks.iter().map(|ack| (ack.error, ack.offset)).collect();
        // All that there is, whether programs see it or not.
        (acks, world.record())
    };
    let mut tried = 0;
    for (at, message) in whole.iter().enumerate() {
        for own in attribute::ALL {
            let value: &[u8] = match own {
                attribute::GENERATION => &[0, 0, 0, 77],
                attribute::SECRET => &[7; 16],
                // A value of four bytes.
                attribute::OPEN => &[8, 0, 1, 0, 10, 0, 0, 1],
                _ => &[0, 0, 0, 0, 0, 0, 0, 77],
            };
            let [mut bodies, mut unknown] = [own, UNKNOWN].map(|kind| {
                let mut more = (4 + value.len() as u16).to_ne_bytes().to_vec();
                more.extend(kind.to_ne_bytes());
                more.extend(value);
                let mut all = Vec::new();
                with_one_more(&message[20..], &more, &mut |one| all.push(one));
                all
            });
            for (own, unknown) in bodies.drain(..).zip(unknown.drain(..)) {
                assert!(result(at, &own) == result(at, &unknown), "message {at}");
                tried += 1;
            }
        }
    }
    assert!(tried > 140, "{tried}");
}

#[test]
fn what_ends_while_the_machine_stands_still_is_gone_at_the_first_look() {
    let recent = |flags: u8, seconds: u32| {
        let mut info = [0; 228];
        info[..4].copy_from_slice(&seconds.to_ne_bytes());
        info[8] = flags;
        info[10] = b'r';
        info[212..].fill(0xff);
        extension("match", "recent", 1, &info)
    };
    let [mut stays, mut goes] = [World::new(), World::new()];
    for world in [&mut stays, &mut goes] {
        let mut batch = Batch::new(IPV4);
        batch.table();
        add_set(&mut batch, "s", flag::TIMEOUT, 4, &[]);
        add_element(&mut batch, "s", &FROM, |out| out.be64(4, 5000));
        add_element(&mut batch, "s", &[10, 0, 0, 6], |out| out.be64(4, 60_000));
        let lookup = expression("lookup", |out| {
            out.string(1, b"s");
            out.be32(2, 1);
        });
        batch.base("f", "filter", (hook::FORWARD, 0), DROP);
        let rule = |port, one: Vec<u8>| {
            let mut rule = to_port(port);
            rule.extend([payload(1, 12, 4), one, verdict(ACCEPT, None)]);
            rule
        };
        batch.rule("f", &rule(1, lookup));
        batch.rule("f", &rule(2, recent(2, 0)));
        batch.rule("f", &rule(3, recent(1, 5)));
        only_load(world, &batch.end());
        assert_eq!(send(world, FROM, 1), Outcome::Accept);
        assert_eq!(send(world, FROM, 2), Outcome::Accept);
        assert_eq!(send(world, FROM, 3), Outcome::Accept);
    }
    let pieces = goes.record().unwrap();
    let before = goes.ruleset.clone();
    for world in [&stays, &goes] {
        world.machine.wait(Duration::from_secs(6));
    }
    goes.resume(&pieces).unwrap();
    // At the first look at each, and nobody hears of it: the generation is
    // the one of before.
    assert!(seen(&stays) == seen(&goes));
    for (port, last, fate) in [
        (1, 5, Outcome::Drop),
        (1, 6, Outcome::Accept),
        (3, 5, Outcome::Drop),
    ] {
        for world in [&stays, &goes] {
            assert_eq!(send(world, [10, 0, 0, last], port), fate, "port {port}");
        }
    }
    let now = filter::context::Host::now(&goes.machine);
    for world in [&stays, &goes] {
        world.ruleset.sweep(now);
        let table = world.ruleset.table(0).unwrap();
        assert_eq!(table.set(0).unwrap().count(), 1);
    }
    assert!(seen(&stays) == seen(&goes));
    drop(before);
}

/// A kernel with lower limits goes on with what one with higher ones wrote, and
/// only says no to more.
#[test]
fn lower_limits_refuse_no_record() {
    let mut world = World::new();
    let batch = everything(&world);
    world.load(&batch);
    let before = seen(&world);
    let pieces = world.record().unwrap();
    world.limits = Limits { memory: 1000 };
    world.resume(&pieces).unwrap();
    assert!(seen(&world) == before);
    let mut one = Batch::new(IPV4);
    one.chain("late");
    let acks = world.run(&one.end());
    assert!(acks.iter().any(|ack| ack.error == Some(Errno::ENOMEM)));
    let add = ipset(9, 7, b"some", |out| {
        out.nested(7 | NESTED, |out| ipset_addr(out, 1, 1));
    });
    assert!(matches!(world.ipset(&add), Reply::Error(_)));
}

fn why(world: &World) -> String {
    match world.record() {
        Err(Unfit::Because(why)) => why,
        other => panic!("a record: {:?}", other.map(|pieces| pieces.len())),
    }
}

#[test]
fn what_needs_connections_is_refused_by_name() {
    let state = expression("ct", |out| {
        out.be32(1, 1);
        out.be32(2, 0);
    });
    let connlimit = expression("connlimit", |out| out.be32(1, 5));
    let mut of_iptables = [0; 32];
    of_iptables[16] = 5;
    let of_iptables = extension("match", "connlimit", 1, &of_iptables);
    for (one, what) in [
        (state, "needs tracked connections: ct"),
        (connlimit, "needs tracked connections: connlimit"),
        (of_iptables, "needs tracked connections: connlimit"),
    ] {
        let mut world = World::new();
        let mut batch = Batch::new(IPV4);
        batch.table().chain("a").rule("a", &[counter()]);
        batch.rule("a", &[one]);
        only_load(&mut world, &batch.end());
        let rule = "the rule with handle 3 in chain a of table ip t";
        assert_eq!(why(&world), format!("{rule} {what}"));
    }
    let mut world = World::new();
    let mut batch = Batch::new(IPV6);
    batch.table();
    batch.base("p", "nat", (hook::POSTROUTING, 100), ACCEPT);
    only_load(&mut world, &batch.end());
    let wanted = "chain p of table ip6 t translates addresses";
    assert_eq!(why(&world), wanted);
}

#[test]
fn an_owned_table_stays_its_owners() {
    const OWNER: u32 = 2;
    let mut world = World::new();
    let mut batch = Batch::new(INET);
    batch.message(0, flags::CREATE, |out| {
        out.string(1, b"t");
        out.be32(2, OWNER);
    });
    world.load(&batch.end());
    let port = common::ASKER.port;
    assert!(world.ruleset.has_owner(port) && !world.ruleset.has_owner(port + 1));
    world.load(&Batch::new(INET).chain("still").end());
}

/// What a kernel writes that another one spoils is refused, or makes a filter
/// that works.
#[test]
fn spoiled_records() {
    let mut world = World::new();
    let batch = everything(&world);
    world.load(&batch);
    for port in PORT..PORT + samples().len() as u16 {
        send(&world, FROM, port);
    }
    let pieces = world.record().unwrap();
    let mut state = 1_u64;
    let mut random = |below: usize| {
        state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
        (state >> 33) as usize % below
    };
    let mut refused = 0;
    const TIMES: usize = 3000;
    for _ in 0..TIMES {
        let mut pieces = pieces.clone();
        let piece = &mut pieces[0];
        for _ in 0..1 + random(3) {
            let at = random(piece.len());
            piece[at] = [0, 0xff, piece[at] ^ 1 << random(8)][random(3)];
        }
        let mut other = World::new();
        if other.resume(&pieces).is_err() {
            refused += 1;
            continue;
        }
        for port in [1, PORT, PORT + 20] {
            send(&other, FROM, port);
        }
        seen(&other);
    }
    assert!((TIMES / 10..TIMES).contains(&refused), "{refused}");
}

/// A kernel looks whether it can write a record while programs run, which may
/// take all memory meanwhile, and asks for no more than there is.
#[test]
fn a_check_asks_for_its_memory() {
    let mut world = World::new();
    let mut batch = Batch::new(IPV4);
    batch.table();
    add_set(&mut batch, "s", 0, 4, &[]);
    for number in 0..5000_u32 {
        add_element(&mut batch, "s", &number.to_be_bytes(), |_| {});
    }
    only_load(&mut world, &batch.end());
    let pieces = world.record().unwrap();
    let host = common::Machine::new();
    for room in [0, 60 << 10] {
        host.room.set(room);
        let result = record::check(&pieces, &host, world.limits);
        assert_eq!(result, Err(Unfit::Errno(Errno::ENOMEM)));
    }
    host.room.set(4 << 20);
    assert_eq!(record::check(&pieces, &host, world.limits), Ok(()));
    host.steps.set(10);
    let result = record::check(&pieces, &host, world.limits);
    assert_eq!(result, Err(Unfit::Errno(Errno::EINTR)));
}

/// The start of a piece, or some of its messages, is no record.
#[test]
fn half_a_record_is_none() {
    let mut world = World::new();
    let batch = everything(&world);
    world.load(&batch);
    let piece = world.record().unwrap().concat();
    let first = messages(&piece).next().unwrap().whole.len();
    for length in [0, 4, first - 4, first, piece.len() - 4] {
        let part = piece[..length].to_vec();
        let result = World::new().resume(&[part]);
        assert!(matches!(result, Err(Unfit::Because(_))), "{length}");
    }
}

#[test]
fn all_families_and_places_go_on() {
    let mut world = World::new();
    for (family, name, at, value) in [
        (IPV4, "f", (hook::INPUT, -5), 1),
        (IPV6, "f", (hook::INPUT, 5), 2),
        (INET, "f", (hook::OUTPUT, 0), 3),
        (family::ARP, "f", (0, 0), 4),
        (family::BRIDGE, "f", (hook::FORWARD, 0), 5),
    ] {
        let mut batch = Batch::new(family);
        batch.table().base(name, "filter", at, ACCEPT);
        batch.rule(name, &[load(1, &[value; 4]), equals(&[value; 4])]);
        batch.rule(name, &[verdict(CONTINUE, None)]);
        world.load(&batch.end());
    }
    let mut batch = Batch::new(NETDEV);
    batch.table();
    batch.message(3, flags::CREATE, |out| {
        out.string(1, b"t");
        out.string(3, b"in");
        out.nested(4, |out| {
            out.be32(1, 0);
            out.be32(2, 0);
            out.nested(4, |out| {
                out.string(1, b"in0");
                out.string(1, b"out0");
            });
        });
        out.string(7, b"filter");
    });
    let to_other = expression("fwd", |out| out.be32(1, 1));
    batch.rule("in", &[load(1, &3_u32.to_ne_bytes()), to_other]);
    let before = {
        let batch = batch.end();
        only_load(&mut world, &batch);
        seen(&world)
    };
    world.go_on().unwrap();
    assert!(seen(&world) == before);
    assert_eq!(world.ruleset.tables(0).len(), 6);
}
