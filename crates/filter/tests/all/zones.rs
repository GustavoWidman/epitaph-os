//! What the target `CT` says of connections: the zones that keep those with
//! the same addresses apart, and the changes to tell of.
use crate::common;

use std::net::IpAddr;

use abi::Errno;
use common::{
    datagram, ends, expression, extension, hook, load, masquerading, packet, udp, Batch, World,
    ACCEPT, INSIDE, OUTSIDE, ROUTER,
};
use filter::{
    conntrack::{netlink, zone::Zone, Event},
    context::{family, Hook, Host, Meta, State},
    hooks::Outcome,
    wire::{Answer, Put},
};
use net::ip::Datagram;

const NOTRACK: u16 = 1;
const NOTRACK_ALIAS: u16 = 2;
const ORIGINAL: u16 = 4;
const REPLY: u16 = 8;
const BY_MARK: u16 = 16;
const RAW: i32 = -300;

/// `struct xt_ct_target_info_v1`
fn ct(flags: u16, zone: u16, events: [u32; 2], helper: &[u8], policy: &[u8]) -> Vec<u8> {
    let mut info = [0; 72];
    info[..2].copy_from_slice(&flags.to_ne_bytes());
    info[2..4].copy_from_slice(&zone.to_ne_bytes());
    info[4..8].copy_from_slice(&events[0].to_ne_bytes());
    info[8..12].copy_from_slice(&events[1].to_ne_bytes());
    info[12..][..helper.len()].copy_from_slice(helper);
    info[28..][..policy.len()].copy_from_slice(policy);
    extension("target", "CT", 2, &info)
}

fn raw(target: Vec<u8>) -> Vec<u8> {
    Batch::named(family::IPV4, "raw")
        .table()
        .base("raw", "filter", (hook::PREROUTING, RAW), ACCEPT)
        .rule("raw", &[target])
        .end()
}

/// Masquerades connections that `target` says something of.
fn world(target: Vec<u8>) -> World {
    let mut world = masquerading(family::IPV4);
    world.load(&raw(target));
    world
}

fn client() -> (IpAddr, u16) {
    ("10.0.0.5".parse().unwrap(), 1000)
}

fn server() -> (IpAddr, u16) {
    ("192.0.2.9".parse().unwrap(), 53)
}

/// Takes a packet with that mark through the machine.
fn pass(world: &World, bytes: Vec<u8>, mark: u32, out: bool) -> (Outcome, Datagram, Meta) {
    let mut packet = datagram(bytes);
    let mut meta = Meta {
        mark,
        ..Meta::default()
    };
    let (from, to) = match out {
        true => (&INSIDE, &OUTSIDE),
        false => (&OUTSIDE, &INSIDE),
    };
    world.hook(Hook::Prerouting, &mut packet, &mut meta, Some(from), None);
    let outcome = world.hook(Hook::Postrouting, &mut packet, &mut meta, None, Some(to));
    (outcome, packet, meta)
}

fn ask(world: &World, mark: u32) -> (Outcome, Datagram, Meta) {
    pass(world, udp(client(), server(), b"?"), mark, true)
}

fn answer(world: &World, port: u16, mark: u32) -> (Outcome, Datagram, Meta) {
    let router = (ROUTER.into(), port);
    pass(world, udp(server(), router, b"!"), mark, false)
}

fn list(world: &World) -> String {
    let mut list = String::new();
    for conn in world.space.all() {
        let shown = world.space.show(&conn, world.machine.now(), &mut list);
        shown.unwrap();
    }
    list
}

#[test]
fn a_zone_of_both_directions_has_its_own_addresses() {
    let world = world(ct(BY_MARK, 0, [0, 0], b"", b""));
    for mark in [1, 2] {
        let (outcome, packet, meta) = ask(&world, mark);
        assert_eq!(outcome, Outcome::Accept);
        assert_eq!(meta.track.state, State::New);
        assert_eq!(ends(&packet).0, (ROUTER.into(), 1000), "nobody has it here");
    }
    assert_eq!(world.space.count(), 2);
    let (_, packet, meta) = answer(&world, 1000, 2);
    assert_eq!(meta.track.state, State::Established);
    assert_eq!(ends(&packet).1, client());
    assert_eq!(ask(&world, 1).2.track.state, State::New, "no answer there");
    assert_eq!(ask(&world, 2).2.track.state, State::Established);
    let (_, _, meta) = answer(&world, 1000, 3);
    assert_eq!(meta.track.state, State::New, "a zone without connections");
    let list = list(&world);
    for zone in [1, 2] {
        assert!(
            list.contains(&format!(" mark=0 zone={zone} use=")),
            "{list}"
        );
    }
}

#[test]
fn a_zone_of_one_direction_shares_the_other() {
    let world = world(ct(BY_MARK | ORIGINAL, 0, [0, 0], b"", b""));
    let ports = [1, 2].map(|mark| {
        let (outcome, packet, _) = ask(&world, mark);
        assert_eq!(outcome, Outcome::Accept);
        ends(&packet).0 .1
    });
    assert_eq!(ports[0], 1000);
    assert_ne!(ports[1], 1000, "the answers of both go to one zone");
    for port in ports {
        let (_, packet, meta) = answer(&world, port, 9);
        assert_eq!(meta.track.state, State::Established);
        assert_eq!(ends(&packet).1, client());
    }
    let list = list(&world);
    assert!(list.contains("sport=1000 dport=53 zone-orig=1 "), "{list}");
    assert!(!list.contains(" zone="), "{list}");
}

#[test]
fn an_error_belongs_to_the_connection_in_its_zone() {
    let world = world(ct(BY_MARK, 0, [0, 0], b"", b""));
    ask(&world, 1);
    let error = |mark| {
        let mut message = vec![3, 1, 0, 0, 0, 0, 0, 0];
        message.extend(udp((ROUTER.into(), 1000), server(), b"?"));
        let bytes = packet(server().0, ROUTER.into(), 1, &message, 2);
        pass(&world, bytes, mark, false).2.track.state
    };
    assert_eq!(error(1), State::Related);
    assert_eq!(error(2), State::Invalid);
}

#[test]
fn a_zone_goes_into_messages_and_out_of_them() {
    for (flags, only) in [(0, None), (ORIGINAL, Some(false)), (REPLY, Some(true))] {
        let world = world(ct(flags, 7, [0, 0], b"", b""));
        world.space.listen(1 << Event::New.group());
        ask(&world, 0);
        let (_, bytes) = world.space.events().pop_front().unwrap();
        let message = net::netlink::messages(&bytes).next().unwrap();
        let other = World::new();
        let made = netlink::request(&other.space, &common::ASKER, &message, &other.machine);
        assert!(matches!(made, Ok(Answer::Done)));
        let conn = other.space.all().next().unwrap();
        assert_eq!((conn.zone.id, conn.zone.only), (7, only));
        let again = netlink::request(&other.space, &common::ASKER, &message, &other.machine);
        assert_eq!(again.err().map(|error| error.errno), Some(Errno::EEXIST));
    }
}

#[test]
fn only_changes_that_a_rule_names_are_told() {
    let changes = |events: [u32; 2]| {
        let world = world(ct(0, 0, events, b"", b""));
        world.space.listen(!0);
        ask(&world, 0);
        answer(&world, 1000, 0);
        world.space.forget(world.machine.now(), |_| true);
        let events = world.space.events().into_iter();
        events.map(|(event, _)| event).collect::<Vec<_>>()
    };
    let (new, destroy, reply) = (1 << 0, 1 << 2, 1 << 3);
    let all = [Event::New, Event::Update, Event::Destroy];
    assert_eq!(changes([0, 0]), all);
    assert_eq!(changes([new | destroy, 0]), [Event::New, Event::Destroy]);
    assert_eq!(changes([reply, 0]), [Event::Update]);
    assert_eq!(changes([0, new]), [], "only of what the connection expects");
}

#[test]
fn a_rule_says_only_what_there_is() {
    for (target, error) in [
        (ct(NOTRACK, 0, [0, 0], b"ftp", b""), None),
        (ct(NOTRACK_ALIAS, 0, [0, 0], b"", b""), None),
        (ct(0x20, 0, [0, 0], b"", b""), Some(Errno::EINVAL)),
        (ct(0, 0, [0, 0], b"ftp", b""), Some(Errno::ENOENT)),
        (ct(0, 0, [0, 0], b"", b"slow"), Some(Errno::EINVAL)),
        (
            ct(0, 0, [0, 0], &[b'a'; 16], b""),
            Some(Errno::ENAMETOOLONG),
        ),
    ] {
        let found = World::new().run(&raw(target));
        assert_eq!(found.iter().find_map(|ack| ack.error), error);
    }
}

#[test]
fn the_first_rule_that_speaks_of_a_packet_decides() {
    let zone = |id| ct(0, id, [0, 0], b"", b"");
    let none = || ct(NOTRACK, 0, [0, 0], b"", b"");
    let old = || extension("target", "NOTRACK", 0, &[]);
    let native = || expression("notrack", |_| {});
    for (first, second, tracked) in [
        (zone(7), none(), Some(7)),
        (zone(7), old(), Some(7)),
        (zone(7), native(), Some(7)),
        (zone(7), zone(8), Some(7)),
        (none(), zone(7), None),
        (old(), zone(7), None),
        (native(), zone(7), None),
    ] {
        let mut world = world(first);
        world.load(
            &Batch::named(family::IPV4, "raw")
                .table()
                .rule("raw", &[second])
                .end(),
        );
        let track = ask(&world, 0).2.track;
        assert_eq!(track.conn.map(|conn| conn.zone.id), tracked);
        let state = match tracked {
            Some(_) => State::New,
            None => State::Untracked,
        };
        assert_eq!(track.state, state);
    }
}

/// `ct zone set`, for the packets of one direction if one is given.
fn set_zone(id: u16, direction: Option<u8>) -> Vec<Vec<u8>> {
    const ZONE: u32 = 17;
    let set = expression("ct", |out| {
        out.be32(2, ZONE);
        out.be32(4, 1);
        if let Some(direction) = direction {
            out.u8(3, direction);
        }
    });
    vec![load(1, &id.to_ne_bytes()), set]
}

#[test]
fn rules_of_nftables_set_a_zone() {
    let native = |id, direction| set_zone(id, direction);
    let none = || vec![expression("notrack", |_| {})];
    let zone = |id, only| Some(Zone { id, only });
    for (first, second, found) in [
        (native(7, None), native(8, None), zone(7, None)),
        (native(7, Some(0)), vec![], zone(7, Some(false))),
        (native(7, Some(1)), vec![], zone(7, Some(true))),
        (native(7, None), none(), zone(7, None)),
        // Linux looks for a connection alone, which such a packet has none of.
        (none(), native(7, None), zone(7, None)),
    ] {
        let mut world = masquerading(family::IPV4);
        world.load(
            &Batch::named(family::IPV4, "raw")
                .table()
                .base("raw", "filter", (hook::PREROUTING, RAW), ACCEPT)
                .rule("raw", &first)
                .rule("raw", &second)
                .end(),
        );
        let track = ask(&world, 0).2.track;
        assert_eq!(track.conn.map(|conn| conn.zone), found);
        assert_eq!(track.state, State::New);
    }
}
