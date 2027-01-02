//! What counts connections: the expression `ct count` of nftables, and the
//! match `connlimit` of iptables, which counts them for each address.
use crate::common;

use std::{net::IpAddr, time::Duration};

use common::{
    datagram, expression, extension, hook, tcp, udp, verdict, Batch, World, ACCEPT, ACK, DROP,
    INSIDE, OUTSIDE, RST, SYN,
};
use filter::{
    context::{family, Hook, Meta},
    hooks::Outcome,
    ruleset::Limits,
    wire::Put,
};

const MANGLE: i32 = -150;
/// `XT_CONNLIMIT_*`
const INVERTED: u32 = 1;
const DESTINATION: u32 = 2;

const EACH: [u8; 16] = [0xff; 16];
const SERVER: [u8; 4] = [192, 0, 2, 9];
/// Longer than any connection here is kept.
const LONG: Duration = Duration::from_secs(1000);

/// `ct count over`
fn over(most: u32) -> Vec<u8> {
    const OVER: u32 = 1;
    expression("connlimit", |out| {
        out.be32(1, most);
        out.be32(2, OVER);
    })
}

/// The mask of a network whose prefix has so many bytes.
fn mask(bytes: usize) -> [u8; 16] {
    let mut mask = [0; 16];
    mask[..bytes].fill(0xff);
    mask
}

fn limit(most: u32, flags: u32, mask: [u8; 16]) -> Vec<u8> {
    let mut info = [0; 32];
    info[..16].copy_from_slice(&mask);
    info[16..20].copy_from_slice(&most.to_ne_bytes());
    info[20..24].copy_from_slice(&flags.to_ne_bytes());
    extension("match", "connlimit", 1, &info)
}

fn rules(family: u8, count: Vec<u8>) -> Vec<u8> {
    Batch::new(family)
        .table()
        .base("a", "filter", (hook::PREROUTING, MANGLE), ACCEPT)
        .rule("a", &[count, verdict(DROP, None)])
        .end()
}

/// The same in a table of its own, for a world that has one.
fn later(count: Vec<u8>) -> Vec<u8> {
    Batch::named(family::IPV4, "later")
        .table()
        .base("a", "filter", (hook::PREROUTING, MANGLE), ACCEPT)
        .rule("a", &[count, verdict(DROP, None)])
        .end()
}

/// Drops the packets that `count` holds for.
fn world(family: u8, count: Vec<u8>) -> World {
    let mut world = World::new();
    world.load(&rules(family, count));
    world
}

/// Whether a packet gets through the machine.
fn passes(world: &World, bytes: Vec<u8>) -> bool {
    let (mut packet, mut meta) = (datagram(bytes), Meta::default());
    let (from, to) = (Some(&INSIDE), Some(&OUTSIDE));
    world.hook(Hook::Prerouting, &mut packet, &mut meta, from, None) == Outcome::Accept
        && world.hook(Hook::Postrouting, &mut packet, &mut meta, None, to) == Outcome::Accept
}

fn asks(world: &World, from: impl Into<IpAddr>, port: u16, to: impl Into<IpAddr>) -> bool {
    passes(world, udp((from.into(), port), (to.into(), 53), b"?"))
}

/// The client with this number.
fn client(number: u8) -> [u8; 4] {
    [10, 0, number, 5]
}

/// Has a client connect to the server, up to the packet that ends the
/// handshake, and says whether that one passes.
fn connects(world: &World, port: u16) -> bool {
    let (client, server) = ((client(0).into(), port), (SERVER.into(), 80));
    passes(world, tcp(client, server, SYN, 1, 0))
        && passes(world, tcp(server, client, SYN | ACK, 1, 2))
        && passes(world, tcp(client, server, ACK, 2, 2))
}

#[test]
fn connections_from_before_the_rule_do_not_count_beside_others() {
    for count in [over(1), limit(1, 0, EACH)] {
        let mut world = world(family::IPV4, over(9));
        assert!(connects(&world, 1000));
        world.load(&later(count));
        assert!(asks(&world, client(0), 1000, SERVER), "the first to count");
        let old = tcp((client(0).into(), 1000), (SERVER.into(), 80), ACK, 2, 2);
        assert!(passes(&world, old), "it was there before");
        assert!(!asks(&world, client(0), 1001, SERVER), "the second");
    }
}

#[test]
fn an_address_has_so_many_connections_at_a_time() {
    let world = world(family::IPV4, limit(2, 0, EACH));
    for _ in 0..2 {
        assert!(asks(&world, client(1), 1000, SERVER) && asks(&world, client(1), 1001, SERVER));
        assert!(!asks(&world, client(1), 1002, SERVER), "one too many");
        assert!(asks(&world, client(1), 1000, SERVER), "one that it has");
        assert!(asks(&world, client(2), 1000, SERVER), "another address");
        world.machine.wait(LONG);
    }
}

#[test]
fn a_connection_that_a_later_rule_drops_counts_for_none() {
    let mut world = world(family::IPV4, over(1));
    // Packets come to the newer of two chains with one priority first.
    world.load(&later(over(100)));
    assert!(asks(&world, client(0), 1000, SERVER));
    for port in 1001..1010 {
        assert!(!asks(&world, client(0), port, SERVER), "one too many");
    }
    world.machine.wait(Duration::from_millis(10));
    assert!(asks(&world, client(0), 1000, SERVER), "one that it has");
}

#[test]
fn a_long_list_is_looked_at_once_in_a_while() {
    const TICK: Duration = Duration::from_millis(4);
    // Below this many each packet has the whole list looked at.
    const SHORT: u16 = 60;
    const LONG_LIST: u16 = 300;
    for of in [SHORT, LONG_LIST] {
        for count in [limit(of.into(), 0, EACH), over(of.into())] {
            let world = world(family::IPV4, count);
            let (client, server) = (client(0).into(), SERVER.into());
            for port in 0..of {
                let bytes = tcp((client, port), (server, 80), SYN, 1, 0);
                assert!(passes(&world, bytes), "{port} of {of}");
            }
            world.machine.wait(TICK);
            assert!(!asks(&world, client, 1000, SERVER), "they are all open");
            for port in 0..of {
                let bytes = tcp((server, 80), (client, port), RST | ACK, 0, 2);
                world.hook(
                    Hook::Prerouting,
                    &mut datagram(bytes),
                    &mut Meta::default(),
                    Some(&OUTSIDE),
                    None,
                );
            }
            let sees_it = asks(&world, client, 1001, SERVER);
            assert_eq!(sees_it, of == SHORT, "right after {of} of them closed");
            world.machine.wait(TICK);
            for port in 1..of {
                assert!(asks(&world, client, 2000 + port, SERVER), "{port} of {of}");
            }
        }
    }
}

#[test]
fn networks_destinations_and_the_opposite_count_too() {
    let network = world(family::IPV4, limit(1, 0, mask(2)));
    assert!(asks(&network, client(1), 1000, SERVER));
    assert!(
        !asks(&network, client(2), 1000, SERVER),
        "of the same network"
    );
    assert!(asks(&network, [10, 1, 0, 5], 1000, SERVER));

    let server = world(family::IPV4, limit(1, DESTINATION, EACH));
    assert!(asks(&server, client(1), 1000, SERVER));
    assert!(!asks(&server, client(2), 1000, SERVER));
    assert!(asks(&server, client(2), 1000, [192, 0, 2, 10]));

    let few = world(family::IPV4, limit(1, INVERTED, EACH));
    assert!(!asks(&few, client(1), 1000, SERVER), "no more than one");

    let v6 = world(family::IPV6, limit(1, 0, mask(8)));
    let address = |text: &str| text.parse::<IpAddr>().unwrap();
    let to = address("2001:db8:2::9");
    assert!(asks(&v6, address("2001:db8:1::1"), 1000, to));
    assert!(!asks(&v6, address("2001:db8:1::2"), 1000, to));
    assert!(asks(&v6, address("2001:db8:1:1::1"), 1000, to));
}

#[test]
fn a_rule_holds_no_more_than_the_namespace_has_connections() {
    let world = world(family::IPV4, limit(9, 0, EACH));
    world.machine.most_connections.set(100);
    for number in 0..100 {
        assert!(asks(&world, client(number), 1000, SERVER));
    }
    assert!(!asks(&world, client(100), 1000, SERVER), "no room");
    assert!(
        !asks(&world, client(0), 1001, SERVER),
        "none for these either"
    );
    assert!(asks(&world, client(0), 1000, SERVER), "it has its place");
    world.machine.wait(LONG);
    // One packet makes some room, and the next ones the rest.
    assert!(asks(&world, client(100), 1000, SERVER));
    world.machine.most_connections.set(20);
    let tries = (101..).take_while(|&number| !asks(&world, client(number), 1000, SERVER));
    let tries = tries.count();
    assert!((1..8).contains(&tries), "{tries} tries");
}

#[test]
fn a_long_list_is_cleaned_in_pieces() {
    let world = world(family::IPV4, limit(200, 0, EACH));
    world.machine.most_connections.set(100);
    for port in 0..100 {
        assert!(asks(&world, client(0), 1000 + port, SERVER));
    }
    world.machine.wait(LONG);
    world.machine.most_connections.set(20);
    let tries = (1..).take_while(|&number| !asks(&world, client(number), 1000, SERVER));
    let tries = tries.count();
    assert!((4..8).contains(&tries), "{tries} tries");
}

#[test]
fn what_a_rule_holds_counts_as_memory_of_the_namespace() {
    let mut world = World::new();
    world.limits = Limits {
        memory: 32 << 10,
        ..common::LIMITS
    };
    let rules = rules(family::IPV4, limit(9, 0, EACH));
    let fill = |world: &World| {
        let passed = (0..200).take_while(|&number| asks(world, client(number), 1000, SERVER));
        passed.count()
    };
    world.load(&rules);
    let room = fill(&world);
    assert!((10..200).contains(&room), "{room}");
    world.machine.wait(LONG);
    const DELETE_TABLE: u16 = 2;
    let mut batch = Batch::new(family::IPV4);
    batch.message(DELETE_TABLE, 0, |out| out.string(1, b"t"));
    world.load(&batch.end());
    world.load(&rules);
    assert_eq!(fill(&world), room, "the first rule gave it back");
}
