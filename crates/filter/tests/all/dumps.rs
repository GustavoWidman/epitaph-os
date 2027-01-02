//! Lists of connections and of a ruleset that change while a program reads
//! them: what goes hides nothing else, and a changed ruleset says so.

use crate::common;

use std::collections::BTreeSet;

use common::{masquerading, udp, Batch, World, ASKER, INSIDE, OUTSIDE};
use filter::{
    conntrack::netlink,
    context::family,
    ruleset,
    wire::{message_type, Answer, Attrs, Fill, Generic},
};
use net::netlink::{attributes, flags, messages, Header, Message, Writer};

/// A request for a list.
fn get(kind: u16, family: u8) -> Vec<u8> {
    let mut writer = Writer::new(usize::MAX);
    let header = Header {
        kind,
        flags: flags::REQUEST | flags::DUMP,
        seq: 1,
        port: 0,
    };
    let body = Generic {
        family,
        ..Generic::default()
    };
    writer.message(header, &body, |_| {});
    writer.into_bytes()
}

/// The next part of a list, of `room` bytes, and whether it is the last.
fn part<S>(fill: &mut Fill<S>, of: &S, header: Header, room: usize) -> (Vec<u8>, bool) {
    let mut writer = Writer::new(room);
    let is_over = fill(of, &mut writer, header).unwrap();
    writer.done(1, 0, 0, None, None);
    (writer.into_bytes(), is_over)
}

/// A request that deletes the connection that `message` is about.
fn deletion(message: &Message) -> Vec<u8> {
    let (body, rest) = message.parse::<Generic>().unwrap();
    let original = attributes(rest).find(|(kind, _)| *kind == 1);
    let mut writer = Writer::new(usize::MAX);
    let header = Header {
        kind: message_type(netlink::SUBSYSTEM, 2),
        flags: flags::REQUEST,
        seq: 2,
        port: 0,
    };
    writer.message(header, &body, |out| {
        out.bytes(1, original.unwrap().1);
    });
    writer.into_bytes()
}

/// The source port of the connection that a message is about.
fn port(message: &Message) -> u16 {
    let (_, rest) = message.parse::<Generic>().unwrap();
    let original = Attrs::new(rest).nested(1).unwrap();
    let protocol = original.nested(2).unwrap();
    protocol.be16(2).unwrap().unwrap()
}

/// The room of a part that a program reads into a page.
const ROOM: usize = 3776;

#[test]
fn a_connection_that_goes_hides_no_other() {
    without(8000);
    without(40_000);
}

/// Lists `count` connections and deletes those of each part before the next,
/// as `conntrack -D` does.
fn without(count: u16) {
    const FIRST: u16 = 1024;
    let world = masquerading(family::IPV4);
    let open = |port: u16| {
        let client = ("10.0.0.5".parse().unwrap(), port);
        let server = ("192.0.2.9".parse().unwrap(), 53);
        let mut packet = common::datagram(udp(client, server, b"?"));
        world.forward(&mut packet, &INSIDE, &OUTSIDE);
    };
    let ports = FIRST..FIRST + count;
    ports.clone().for_each(open);
    assert_eq!(world.space.count(), usize::from(count));
    const GET: u16 = message_type(netlink::SUBSYSTEM, 1);
    let request = get(GET, family::IPV4);
    let request = messages(&request).next().unwrap();
    let answer = netlink::request(&world.space, &ASKER, &request, &world.machine);
    let Ok(Answer::Dump(header, mut fill)) = answer else {
        panic!("a list");
    };
    let mut found = BTreeSet::new();
    // The table grows while some of it is listed already.
    let mut late = ports.end..ports.end + 20_000;
    loop {
        let (bytes, is_over) = part(&mut fill, &world.space, header, ROOM);
        let listed = messages(&bytes).filter(|message| message.header.kind == header.kind);
        for message in listed {
            let port = port(&message);
            assert!(found.insert(port), "{port} twice");
            let delete = deletion(&message);
            let delete = messages(&delete).next().unwrap();
            let answer = netlink::request(&world.space, &ASKER, &delete, &world.machine);
            assert!(matches!(answer, Ok(Answer::Done)), "{port} stays");
        }
        late.by_ref().take(20).for_each(open);
        if is_over {
            break;
        }
    }
    let missing: Vec<u16> = ports.filter(|port| !found.contains(port)).collect();
    assert_eq!(missing, []);
}

const NEW_CHAIN: u16 = message_type(ruleset::SUBSYSTEM, 3);
const GET_CHAIN: u16 = message_type(ruleset::SUBSYSTEM, 4);
const DELETE_CHAIN: u16 = 5;

/// The numbers of the chains that a list of them has, with `after_part` done
/// after each part, and the flags of its last message.
fn chains(world: &mut World, mut after_part: impl FnMut(&mut World, &[u32])) -> (Vec<u32>, u16) {
    let request = get(GET_CHAIN, family::IPV4);
    let request = messages(&request).next().unwrap();
    let answer = ruleset::request(&world.ruleset, &ASKER, &request);
    let Ok(Answer::Dump(header, mut fill)) = answer else {
        panic!("a list");
    };
    let mut all = Vec::new();
    loop {
        let (bytes, is_over) = part(&mut fill, &world.ruleset, header, 1000);
        let mut some = Vec::new();
        let mut last = 0;
        for message in messages(&bytes) {
            last = message.header.flags;
            if message.header.kind == NEW_CHAIN {
                let (_, rest) = message.parse::<Generic>().unwrap();
                let name = Attrs::new(rest).string(3, 32).unwrap().unwrap();
                let name = std::str::from_utf8(name).unwrap();
                some.push(name[1..].parse().unwrap());
            }
        }
        all.extend_from_slice(&some);
        if is_over {
            break (all, last);
        }
        after_part(world, &some);
    }
}

#[test]
fn a_chain_that_goes_hides_no_other() {
    const COUNT: u32 = 500;
    let mut world = World::new();
    let mut batch = Batch::new(family::IPV4);
    batch.table();
    for number in 0..COUNT {
        batch.chain(&format!("n{number}"));
    }
    world.load(&batch.end());
    let (all, flags) = chains(&mut world, |_, _| {});
    assert_eq!(all, (0..COUNT).collect::<Vec<_>>());
    assert_eq!(flags & flags::DUMP_INTR, 0);

    let mut next = COUNT;
    let (all, flags) = chains(&mut world, |world, listed| {
        let mut batch = Batch::new(family::IPV4);
        for number in listed {
            batch.message(DELETE_CHAIN, 0, |out| {
                out.string(1, b"t");
                out.string(3, format!("n{number}").as_bytes());
            });
        }
        // It takes the place of one of those in the table.
        if next < 2 * COUNT {
            batch.chain(&format!("n{next}"));
            next += 1;
        }
        world.load(&batch.end());
    });
    let old: Vec<u32> = all.iter().copied().filter(|&one| one < COUNT).collect();
    assert_eq!(old, (0..COUNT).collect::<Vec<_>>());
    let each: BTreeSet<u32> = all.iter().copied().collect();
    assert_eq!(each.len(), all.len(), "one is there twice");
    assert_ne!(flags & flags::DUMP_INTR, 0, "the end says nothing");
}
