//! Packets through rulesets, and what address translation makes of them.

use crate::common;

use std::{net::IpAddr, time::Duration};

use abi::Errno;
use common::{
    datagram, ends, equals, expression, extension, hook, load, masquerading, meta, packet, payload,
    tcp, to_port, udp, verdict, Batch, World, ACCEPT, ACK, CONTINUE, DROP, GOTO, INSIDE, JUMP,
    OUTSIDE, RETURN, ROUTER, RST, SYN,
};
use filter::{
    context::{family, Hook, Host, Meta, Reject, Socket, State, Whole},
    hooks::Outcome,
    wire::Put,
};
use net::ip::Datagram;

const FILTER: i32 = 0;
const DESTINATION_NAT: i32 = -100;

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

fn client(port: u16) -> (IpAddr, u16) {
    (ip("10.0.0.5"), port)
}

fn server(port: u16) -> (IpAddr, u16) {
    (ip("198.51.100.9"), port)
}

fn with(mut first: Vec<Vec<u8>>, then: Vec<u8>) -> Vec<Vec<u8>> {
    first.push(then);
    first
}

/// What becomes of a UDP packet to a port on its way out.
fn fate(world: &World, port: u16) -> Outcome {
    let mut packet = datagram(udp(client(1000), server(port), b"hello"));
    world.forward(&mut packet, &INSIDE, &OUTSIDE)
}

#[test]
fn no_rules_have_no_hooks() {
    let mut world = World::new();
    assert!(world.ruleset.hooks.is_empty());
    world.load(&Batch::new(family::INET).table().chain("c").end());
    assert!(world.ruleset.hooks.is_empty());
    assert_eq!(fate(&world, 1), Outcome::Accept);
}

#[test]
fn rules_decide_in_order() {
    let mut world = World::new();
    world.load(
        &Batch::new(family::INET)
            .table()
            .base("f", "filter", (hook::FORWARD, FILTER), DROP)
            .chain("more")
            .chain("last")
            .rule("f", &with(to_port(1), verdict(ACCEPT, None)))
            .rule("f", &with(to_port(2), verdict(JUMP, Some("more"))))
            .rule("f", &with(to_port(3), verdict(GOTO, Some("more"))))
            .rule("f", &with(to_port(2), verdict(ACCEPT, None)))
            .rule("f", &with(to_port(3), verdict(ACCEPT, None)))
            .rule("f", &with(to_port(4), verdict(JUMP, Some("more"))))
            .rule("more", &with(to_port(4), verdict(GOTO, Some("last"))))
            .rule("more", &[verdict(RETURN, None)])
            .rule("more", &[verdict(DROP, None)])
            .rule("last", &with(to_port(4), verdict(CONTINUE, None)))
            .rule("f", &with(to_port(4), verdict(ACCEPT, None)))
            .end(),
    );
    assert_eq!(fate(&world, 1), Outcome::Accept);
    assert_eq!(fate(&world, 2), Outcome::Accept, "a jump comes back");
    assert_eq!(fate(&world, 3), Outcome::Drop, "a goto does not");
    assert_eq!(
        fate(&world, 4),
        Outcome::Accept,
        "a goto comes back to the jump before it"
    );
    assert_eq!(fate(&world, 5), Outcome::Drop, "the policy");
}

#[test]
fn of_chains_with_one_priority_the_newest_goes_first() {
    let mut world = World::new();
    let chain = |name: &str, verdict: Vec<u8>| {
        let mut batch = Batch::new(family::INET);
        batch
            .table()
            .base(name, "filter", (hook::FORWARD, FILTER), ACCEPT)
            .rule(name, &with(to_port(1), verdict));
        batch.end()
    };
    let reject = expression("reject", |out| {
        out.be32(1, 0);
        out.bytes(2, &[3]);
    });
    world.load(&chain("old", verdict(DROP, None)));
    world.load(&chain("new", reject));
    assert!(matches!(fate(&world, 1), Outcome::Reject(_)));
    assert_eq!(fate(&world, 2), Outcome::Accept);
}

#[test]
fn a_batch_works_whole_or_not_at_all() {
    let mut world = World::new();
    let batch = Batch::new(family::INET)
        .table()
        .chain("c")
        .rule("nowhere", &[verdict(DROP, None)])
        .end();
    let acks = world.run(&batch);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].error, Some(Errno::ENOENT));
    assert!(world.ruleset.is_empty());
    assert_eq!(world.ruleset.generation, 1);
}

#[test]
fn chains_do_not_jump_in_circles() {
    let mut world = World::new();
    let mut batch = Batch::new(family::INET);
    batch
        .table()
        .base("f", "filter", (hook::FORWARD, FILTER), ACCEPT)
        .chain("a")
        .chain("b")
        .rule("f", &[verdict(JUMP, Some("a"))])
        .rule("a", &[verdict(JUMP, Some("b"))])
        .rule("b", &[verdict(JUMP, Some("a"))]);
    let acks = world.run(&batch.end());
    assert_eq!(acks[0].error, Some(Errno::EMLINK));
    assert!(world.ruleset.is_empty());
}

#[test]
fn chains_jump_only_so_deep() {
    for (depth, works) in [(15, true), (17, false), (200, false)] {
        let mut world = World::new();
        let mut batch = Batch::new(family::INET);
        batch
            .table()
            .base("c0", "filter", (hook::FORWARD, FILTER), ACCEPT);
        for index in 1..=depth {
            batch.chain(&format!("c{index}"));
        }
        for index in 0..depth {
            let next = format!("c{}", index + 1);
            batch.rule(&format!("c{index}"), &[verdict(JUMP, Some(&next))]);
        }
        batch.rule(&format!("c{depth}"), &[verdict(DROP, None)]);
        let refused = world
            .run(&batch.end())
            .iter()
            .any(|ack| ack.error.is_some());
        assert_eq!(!refused, works, "{depth} jumps");
        let outcome = if works {
            Outcome::Drop
        } else {
            Outcome::Accept
        };
        assert_eq!(fate(&world, 1), outcome);
    }
}

fn set(batch: &mut Batch, name: &str, flags: u32, id: u32, key: u32, more: &[(u16, u32)]) {
    batch.message(9, net::netlink::flags::CREATE, |out| {
        out.string(1, b"t");
        out.string(2, name.as_bytes());
        out.be32(3, flags);
        out.be32(4, 0);
        out.be32(5, key);
        out.be32(10, id);
        for &(kind, value) in more {
            out.be32(kind, value);
        }
    });
}

fn elements(batch: &mut Batch, name: &str, list: &[(&[u8], bool, Option<i32>)]) {
    batch.message(12, net::netlink::flags::CREATE, |out| {
        out.string(1, b"t");
        out.string(2, name.as_bytes());
        out.nested(3, |out| {
            for (key, end, verdict) in list {
                out.nested(1, |out| {
                    out.nested(1, |out| out.bytes(1, key));
                    if *end {
                        out.be32(3, 1);
                    }
                    if let Some(code) = verdict {
                        out.nested(2, |out| {
                            out.nested(2, |out| out.be32(1, *code as u32));
                        });
                    }
                });
            }
        });
    });
}

/// Adds an element to a verdict map, which jumps to a chain.
fn leads_to(batch: &mut Batch, name: &str, key: &[u8], chain: &str) {
    batch.message(12, net::netlink::flags::CREATE, |out| {
        out.string(1, b"t");
        out.string(2, name.as_bytes());
        out.nested(3, |out| {
            out.nested(1, |out| {
                out.nested(1, |out| out.bytes(1, key));
                out.nested(2, |out| {
                    out.nested(2, |out| {
                        out.be32(1, JUMP as u32);
                        out.string(2, chain.as_bytes());
                    });
                });
            });
        });
    });
}

fn lookup(name: &str, to_verdict: bool) -> Vec<u8> {
    expression("lookup", |out| {
        out.string(1, name.as_bytes());
        out.be32(2, 1);
        if to_verdict {
            out.be32(3, 0);
        }
    })
}

/// Whether a namespace takes a ruleset when a packet may go through `steps`
/// rules.
fn fits(ruleset: &[u8], steps: u64) -> bool {
    let mut world = World::new();
    world.limits.steps = steps;
    let acks = world.run(ruleset);
    match acks.iter().find_map(|ack| ack.error) {
        None => true,
        Some(error) => {
            assert_eq!(error, Errno::EMLINK);
            assert!(world.ruleset.is_empty());
            false
        }
    }
}

/// Fails unless the longest way through a ruleset has so many rules.
fn has_steps(ruleset: &[u8], steps: u64) {
    assert!(fits(ruleset, steps), "{steps} are too few");
    assert!(!fits(ruleset, steps - 1), "{steps} are too many");
}

#[test]
fn a_way_through_the_chains_has_a_bound() {
    /// The jumps from the base chain to the last.
    const DEEP: usize = 15;
    let chains = |each: usize, code: i32| {
        let mut batch = Batch::new(family::INET);
        batch
            .table()
            .base("c0", "filter", (hook::FORWARD, FILTER), ACCEPT);
        for index in 1..=DEEP {
            batch.chain(&format!("c{index}"));
        }
        for index in 0..DEEP {
            let next = format!("c{}", index + 1);
            for _ in 0..each {
                batch.rule(&format!("c{index}"), &[verdict(code, Some(&next))]);
            }
        }
        batch.rule(&format!("c{DEEP}"), &[verdict(DROP, None)]);
        batch.end()
    };
    // Of n rules, each takes a step and those of the next chain.
    let steps = |each: u64| (0..DEEP).fold(1, |next, _| each * (1 + next));
    has_steps(&chains(1, JUMP), steps(1));
    has_steps(&chains(2, JUMP), steps(2));
    has_steps(&chains(2, GOTO), steps(2));
    let most = common::LIMITS.steps;
    assert!(steps(2) < most && steps(3) > most);
    assert!(fits(&chains(2, JUMP), most));
    assert!(!fits(&chains(3, JUMP), most));
    assert!(fits(&chains(3, JUMP), u64::MAX));
}

/// The rules of `nft` in the test of what Linux answers.
#[test]
fn the_way_through_a_usual_ruleset_is_short() {
    let ruleset = include_bytes!("data/rules.batch");
    assert!(fits(ruleset, common::LIMITS.steps / 1000));
}

#[test]
fn of_a_verdict_map_the_longest_way_counts() {
    const MAP: u32 = 8;
    const VERDICT: u32 = 0xffff_ff00;
    let mut batch = Batch::new(family::INET);
    batch
        .table()
        .base("f", "filter", (hook::FORWARD, FILTER), DROP)
        .chain("short")
        .chain("long")
        .rule("short", &[verdict(ACCEPT, None)]);
    for _ in 0..5 {
        batch.rule("long", &[verdict(CONTINUE, None)]);
    }
    set(&mut batch, "ports", MAP, 1, 2, &[(6, VERDICT), (7, 4)]);
    for (port, chain) in [(80_u16, "short"), (81, "long"), (82, "long")] {
        leads_to(&mut batch, "ports", &port.to_be_bytes(), chain);
    }
    for _ in 0..2 {
        batch.rule("f", &[payload(2, 2, 2), lookup("ports", true)]);
    }
    has_steps(&batch.end(), 2 * (1 + 5));
}

#[test]
fn maps_and_intervals_find_their_elements() {
    const INTERVAL: u32 = 4;
    const MAP: u32 = 8;
    const VERDICT: u32 = 0xffff_ff00;
    let mut world = World::new();
    let mut batch = Batch::new(family::INET);
    batch
        .table()
        .base("f", "filter", (hook::FORWARD, FILTER), DROP);
    set(&mut batch, "ports", MAP, 1, 2, &[(6, VERDICT), (7, 4)]);
    let port = u16::to_be_bytes;
    elements(
        &mut batch,
        "ports",
        &[
            (&port(80), false, Some(ACCEPT)),
            (&port(81), false, Some(DROP)),
        ],
    );
    set(&mut batch, "ranges", INTERVAL, 2, 2, &[]);
    elements(
        &mut batch,
        "ranges",
        &[
            (&port(0), true, None),
            (&port(100), false, None),
            (&port(200), true, None),
            (&port(65535), false, None),
        ],
    );
    batch
        .rule("f", &[payload(2, 2, 2), lookup("ports", true)])
        .rule(
            "f",
            &[
                payload(2, 2, 2),
                lookup("ranges", false),
                verdict(ACCEPT, None),
            ],
        );
    world.load(&batch.end());
    for (port, passes) in [
        (80, true),
        (81, false),
        (82, false),
        (99, false),
        (100, true),
        (199, true),
        (200, false),
        (65534, false),
        (65535, true),
    ] {
        let passed = fate(&world, port) == Outcome::Accept;
        assert_eq!(passed, passes, "port {port}");
    }
}

#[test]
fn intervals_do_not_overlap() {
    let mut world = World::new();
    let mut batch = Batch::new(family::INET);
    batch.table();
    set(&mut batch, "s", 4, 1, 2, &[]);
    let port = u16::to_be_bytes;
    elements(
        &mut batch,
        "s",
        &[(&port(10), false, None), (&port(20), true, None)],
    );
    world.load(&batch.end());
    let mut batch = Batch::new(family::INET);
    elements(
        &mut batch,
        "s",
        &[(&port(15), false, None), (&port(25), true, None)],
    );
    let acks = world.run(&batch.end());
    assert_eq!(acks[0].error, Some(Errno::EEXIST));
}

fn out(world: &World, bytes: Vec<u8>) -> Datagram {
    let mut packet = datagram(bytes);
    assert_eq!(
        world.forward(&mut packet, &INSIDE, &OUTSIDE),
        Outcome::Accept
    );
    packet
}

fn back(world: &World, bytes: Vec<u8>) -> Datagram {
    let mut packet = datagram(bytes);
    assert_eq!(
        world.forward(&mut packet, &OUTSIDE, &INSIDE),
        Outcome::Accept
    );
    packet
}

#[test]
fn masquerading_goes_both_ways() {
    let world = masquerading(family::INET);
    let there = out(&world, udp(client(1000), server(53), b"a question"));
    let router = (ROUTER.into(), 1000);
    assert_eq!(ends(&there), (router, server(53)));
    let answer = back(&world, udp(server(53), router, b"an answer"));
    assert_eq!(ends(&answer), (server(53), client(1000)));
    assert_eq!(world.space.count(), 1);
}

#[test]
fn masquerading_gives_each_client_a_port() {
    let world = masquerading(family::IPV4);
    let other = (ip("10.0.0.6"), 2000);
    let first = out(&world, udp(client(2000), server(53), b"1"));
    let second = out(&world, udp(other, server(53), b"2"));
    let (first, second) = (ends(&first).0, ends(&second).0);
    assert_eq!(first, (ROUTER.into(), 2000));
    assert_eq!(second.0, IpAddr::from(ROUTER));
    assert_ne!(second.1, 2000);
    assert_eq!(
        world
            .space
            .statistics
            .own()
            .found
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    let answer = back(&world, udp(server(53), second, b"3"));
    assert_eq!(ends(&answer), (server(53), other));
}

#[test]
fn masquerading_works_for_tcp_and_ipv6() {
    let world = masquerading(family::INET);
    let client = (ip("fd00::5"), 3000);
    let server = (ip("2001:db8:9::9"), 443);
    let router = (common::ROUTER6.into(), 3000);
    let there = out(&world, tcp(client, server, SYN, 100, 0));
    assert_eq!(ends(&there), (router, server));
    let answer = back(&world, tcp(server, router, SYN | ACK, 500, 101));
    assert_eq!(ends(&answer), (server, client));
    let there = out(&world, tcp(client, server, ACK, 101, 501));
    assert_eq!(ends(&there), (router, server));
}

/// `dnat to 10.0.0.5:8080` for a port of the router.
fn publishing() -> World {
    let mut world = World::new();
    let nat = expression("nat", |out| {
        out.be32(1, 1);
        out.be32(2, family::IPV4.into());
        out.be32(3, 1);
        out.be32(5, 2);
    });
    let mut rule = to_port(80);
    rule.extend([
        load(1, &[10, 0, 0, 5]),
        load(2, &8080_u16.to_be_bytes()),
        nat,
    ]);
    world.load(
        &Batch::new(family::IPV4)
            .table()
            .base("pre", "nat", (hook::PREROUTING, DESTINATION_NAT), ACCEPT)
            .rule("pre", &rule)
            .end(),
    );
    world
}

#[test]
fn a_published_port_leads_inside() {
    let world = publishing();
    let visitor = server(40000);
    let router = (ROUTER.into(), 80);
    let there = back(&world, tcp(visitor, router, SYN, 1, 0));
    assert_eq!(ends(&there), (visitor, client(8080)));
    let answer = out(&world, tcp(client(8080), visitor, SYN | ACK, 9, 2));
    assert_eq!(ends(&answer), (router, visitor));
    let refused = out(&world, tcp(client(8080), visitor, RST, 10, 0));
    assert_eq!(ends(&refused).0, router);
}

#[test]
fn an_error_is_translated_with_what_it_quotes() {
    let world = masquerading(family::INET);
    let there = out(
        &world,
        udp(client(1000), server(53), b"too long a question"),
    );
    let mut error = vec![3, 4, 0, 0, 0, 0, 5, 0];
    error.extend(&common::checked(&there)[..28]);
    let gateway = ip("203.0.113.1");
    let answer = back(&world, packet(gateway, ROUTER.into(), 1, &error, 2));
    assert_eq!((answer.src, answer.dst), (gateway, client(0).0));
    let quoted = &common::checked(&answer)[28..];
    assert_eq!(quoted[12..16], [10, 0, 0, 5]);
    assert_eq!(quoted[16..20], [198, 51, 100, 9]);
    assert_eq!(quoted[20..22], 1000_u16.to_be_bytes());
}

#[test]
fn pings_are_masqueraded_by_their_identifier() {
    let world = masquerading(family::INET);
    let echo = |kind: u8, id: u16| {
        let id = id.to_be_bytes();
        vec![kind, 0, 0, 0, id[0], id[1], 0, 1, 1, 2, 3]
    };
    let server = server(0).0;
    let there = out(&world, packet(client(0).0, server, 1, &echo(8, 77), 2));
    assert_eq!(there.src, IpAddr::from(ROUTER));
    common::checked(&there);
    let answer = back(&world, packet(server, ROUTER.into(), 1, &echo(0, 77), 2));
    assert_eq!(answer.dst, client(0).0);
    common::checked(&answer);
}

#[test]
fn connections_have_states_and_end() {
    let world = masquerading(family::INET);
    let state = |bytes: Vec<u8>, from, to| {
        let mut meta = Meta::default();
        let mut packet = datagram(bytes);
        world.hook(Hook::Prerouting, &mut packet, &mut meta, Some(from), None);
        world.hook(Hook::Postrouting, &mut packet, &mut meta, None, Some(to));
        meta.track.state
    };
    let question = || udp(client(1000), server(53), b"?");
    let answer = || udp(server(53), (ROUTER.into(), 1000), b"!");
    assert_eq!(state(question(), &INSIDE, &OUTSIDE), State::New);
    assert_eq!(state(question(), &INSIDE, &OUTSIDE), State::New);
    assert_eq!(state(answer(), &OUTSIDE, &INSIDE), State::Established);
    assert_eq!(state(question(), &INSIDE, &OUTSIDE), State::Established);
    world.machine.wait(Duration::from_secs(31));
    for share in 0..16 {
        world
            .space
            .sweep(filter::context::Host::now(&world.machine), share);
    }
    assert_eq!(world.space.count(), 0);
    assert_eq!(state(question(), &INSIDE, &OUTSIDE), State::New);
}

#[test]
fn the_first_connection_starts_the_sweep() {
    let world = masquerading(family::INET);
    assert_eq!(world.machine.sweeps.get(), 0);
    for round in 1..=2 {
        for port in 1000..1003 {
            out(&world, udp(client(port), server(53), b"?"));
            assert_eq!(world.machine.sweeps.get(), round);
        }
        world.machine.wait(Duration::from_secs(31));
        for share in 0..16 {
            world.space.sweep(Host::now(&world.machine), share);
        }
        assert_eq!(world.space.count(), 0);
    }
}

#[test]
fn a_full_table_drops_new_connections() {
    use filter::conntrack::settings::Setting;
    let world = masquerading(family::INET);
    world.space.settings.set(Setting::Max, 10);
    for port in 1..=10 {
        out(&world, udp(client(port), server(53), b"?"));
        back(&world, udp(server(53), (ROUTER.into(), port), b"!"));
    }
    assert_eq!(world.space.count(), 10);
    for port in 11..200 {
        fate(&world, port);
        assert!(world.space.count() <= 10);
    }
}

/// Whether a timer comes or not, and with one look at the table in a second.
#[test]
fn a_connection_that_timed_out_makes_room_in_a_full_table() {
    use filter::conntrack::settings::Setting;
    const MOST: u16 = 40;
    let world = masquerading(family::INET);
    let allow = |most: u16| world.space.settings.set(Setting::Max, most.into());
    let wait = |millis| world.machine.wait(Duration::from_millis(millis));
    let ask = |port: u16| {
        let mut packet = datagram(udp(client(port), server(53), b"?"));
        world.forward(&mut packet, &INSIDE, &OUTSIDE);
    };
    let comes_in = |port: u16| {
        ask(port);
        let is_there = world.space.all().any(|conn| conn.original.sport == port);
        // It has no answer, so it would give way to any other.
        world.space.forget(Host::now(&world.machine), |conn| {
            conn.original.sport == port
        });
        is_there
    };
    allow(MOST);
    for port in 1..=MOST {
        ask(port);
        back(&world, udp(server(53), (ROUTER.into(), port), b"!"));
    }
    // With this they have 120 seconds each, half a second apart, and none
    // gives way before.
    wait(3000);
    for port in 1..=MOST {
        ask(port);
        wait(500);
    }
    assert!(!comes_in(1000));
    wait(120_100 - 500 * u64::from(MOST));
    assert!(comes_in(1001));
    allow(MOST - 1);
    wait(500);
    assert!(!comes_in(1002), "a second look within a second");
    wait(500);
    assert!(comes_in(1003));
    assert_eq!(usize::from(MOST) - 3, world.space.count());
}

/// `struct xt_tcp` for a range of ports to go to.
fn xt_tcp(first: u16, last: u16) -> Vec<u8> {
    let mut info = Vec::new();
    for port in [0, u16::MAX, first, last] {
        info.extend(port.to_ne_bytes());
    }
    info.extend([0; 4]);
    info
}

#[test]
fn rules_of_iptables_work() {
    const IP_PROTOCOL: u32 = 9;
    let mut world = World::new();
    let message = |names: &[u8]| names.to_vec();
    let mut multiport = message(&[1, 3]);
    for port in [5000_u16, 6000, 6010] {
        multiport.extend(port.to_ne_bytes());
    }
    multiport.resize(48, 0);
    multiport[33] = 1;
    // `REJECT` works only in a table of this name.
    let mut batch = Batch::named(family::IPV4, "filter");
    batch
        .table()
        .base("f", "filter", (hook::FORWARD, FILTER), DROP);
    for expressions in [
        vec![
            payload(1, IP_PROTOCOL, 1),
            equals(&[6]),
            extension("match", "tcp", 0, &xt_tcp(100, 110)),
            verdict(ACCEPT, None),
        ],
        vec![
            payload(1, IP_PROTOCOL, 1),
            equals(&[6]),
            extension("match", "multiport", 1, &multiport),
            verdict(ACCEPT, None),
        ],
        vec![
            payload(1, IP_PROTOCOL, 1),
            equals(&[6]),
            extension("target", "REJECT", 0, &[7, 0, 0, 0, 0, 0, 0, 0]),
        ],
    ] {
        batch.rule_for("f", 6, &expressions);
    }
    world.load(&batch.end());
    let fate = |port| {
        let mut packet = datagram(tcp(client(1), server(port), SYN, 1, 0));
        world.forward(&mut packet, &INSIDE, &OUTSIDE)
    };
    for port in [100, 110, 5000, 6000, 6010] {
        assert_eq!(fate(port), Outcome::Accept, "port {port}");
    }
    for port in [99, 111, 5001, 5999, 6011] {
        assert_eq!(fate(port), Outcome::Reject(Reject::Reset), "port {port}");
    }
}

#[test]
fn statistic_wraps_the_packet_count() {
    let mut world = World::new();
    let mut info = [0; 24];
    info[..2].copy_from_slice(&1_u16.to_ne_bytes());
    info[4..8].copy_from_slice(&1_u32.to_ne_bytes());
    info[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
    world.load(
        &Batch::new(family::IPV4)
            .table()
            .base("f", "filter", (hook::FORWARD, FILTER), ACCEPT)
            .rule(
                "f",
                &[
                    extension("match", "statistic", 0, &info),
                    verdict(DROP, None),
                ],
            )
            .end(),
    );
    assert_eq!(fate(&world, 1), Outcome::Drop);
    assert_eq!(fate(&world, 1), Outcome::Accept);
}

#[test]
fn writing_an_odd_byte_keeps_the_checksum() {
    let mut world = World::new();
    let tos = expression("payload", |out| {
        out.be32(5, 1);
        out.be32(2, 1);
        out.be32(3, 1);
        out.be32(4, 1);
        out.be32(6, 1);
        out.be32(7, 10);
    });
    world.load(
        &Batch::new(family::IPV4)
            .table()
            .base("f", "filter", (hook::FORWARD, FILTER), ACCEPT)
            .rule("f", &[load(1, &[0x28]), tos])
            .end(),
    );
    let packet = out(&world, udp(client(1000), server(53), b"?"));
    assert_eq!(common::checked(&packet)[1], 0x28);
}

#[test]
fn an_error_keeps_both_checksums() {
    for (src, dst, router, protocol, kind) in [
        (client(0).0, server(0).0, ROUTER.into(), 1, 3),
        (
            ip("fd00::5"),
            ip("2001:db8:9::9"),
            common::ROUTER6.into(),
            58,
            2,
        ),
    ] {
        let world = masquerading(family::INET);
        let echo = if protocol == 1 { 8 } else { 128 };
        let ports = [4, 0, 0, 53, 0, 8, 0, 0, 0, 0, 0, 0];
        for original in [
            tcp((src, 1000), (dst, 80), SYN, 100, 0),
            udp((src, 1000), (dst, 53), b"?"),
            packet(src, dst, 136, &ports, 6),
            packet(src, dst, 33, &ports, 6),
            packet(src, dst, protocol, &[echo, 0, 0, 0, 0, 7, 0, 1], 2),
        ] {
            let there = out(&world, original.clone());
            assert_eq!(there.src, router);
            let mut error = vec![kind, 0, 0, 0, 0, 0, 5, 0];
            error.extend(there.packet.to_wire());
            let answer = back(&world, packet(dst, router, protocol, &error, 2));
            assert_eq!(answer.dst, src);
            assert_eq!(&common::checked(&answer)[answer.upper + 8..], original);
        }
    }
}

#[test]
fn an_expired_connection_releases_its_port() {
    let world = masquerading(family::IPV4);
    out(&world, udp(client(2000), server(53), b"1"));
    world.machine.wait(Duration::from_secs(31));
    let other = (ip("10.0.0.6"), 2000);
    let second = out(&world, udp(other, server(53), b"2"));
    assert_eq!(ends(&second).0, (ROUTER.into(), 2000));
}

#[test]
fn a_zero_limit_tracks_no_connections() {
    let world = masquerading(family::INET);
    world
        .space
        .settings
        .set(filter::conntrack::settings::Setting::Max, 0);
    fate(&world, 53);
    assert_eq!(world.space.count(), 0);
}

#[test]
fn an_old_fin_still_belongs_to_the_connection() {
    let world = masquerading(family::IPV4);
    let router = (ROUTER.into(), 1000);
    out(&world, tcp(client(1000), server(80), SYN, 100_000, 0));
    back(&world, tcp(server(80), router, SYN | ACK, 500, 100_001));
    out(&world, tcp(client(1000), server(80), ACK, 100_001, 501));
    let conn = world.space.all().next().unwrap();
    let mut old = datagram(tcp(client(1000), server(80), ACK | 1, 1, 501));
    let mut meta = Meta::default();
    world.hook(Hook::Prerouting, &mut old, &mut meta, Some(&INSIDE), None);
    assert_eq!(meta.track.state, State::Established);
    assert_eq!(meta.track.conn.as_ref().unwrap().id, conn.id);
    assert_eq!(
        conn.tcp.lock().state,
        filter::conntrack::tcp::State::Established
    );
    assert_eq!(
        world
            .space
            .statistics
            .own()
            .invalid
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[test]
fn a_named_connection_limit_starts_tracking() {
    let mut world = World::new();
    let mut batch = Batch::new(family::IPV4);
    batch
        .table()
        .message(18, net::netlink::flags::CREATE, |out| {
            out.string(1, b"t");
            out.string(2, b"limit");
            out.be32(3, 5);
            out.nested(4, |out| out.be32(1, 1));
        });
    let object = expression("objref", |out| {
        out.be32(1, 5);
        out.string(2, b"limit");
    });
    batch
        .base("f", "filter", (hook::FORWARD, FILTER), DROP)
        .rule("f", &[object, verdict(ACCEPT, None)]);
    world.load(&batch.end());
    assert_eq!(fate(&world, 1), Outcome::Accept);
    assert_eq!(fate(&world, 2), Outcome::Drop);
}

#[test]
fn a_quota_cannot_start_past_its_limit() {
    let mut world = World::new();
    let quota = expression("quota", |out| {
        out.be64(1, 100);
        out.be64(4, 101);
    });
    let batch = Batch::new(family::IPV4)
        .table()
        .chain("c")
        .rule("c", &[quota])
        .end();
    assert_eq!(
        world.run(&batch).first().and_then(|ack| ack.error),
        Some(Errno::EINVAL)
    );
}

#[test]
fn concurrent_quota_resets_count_each_byte_once() {
    use filter::wire::Attrs;
    const COUNT: usize = 10_000;
    let mut world = World::new();
    let quota = expression("quota", |out| out.be64(1, 1_000_000));
    world.load(
        &Batch::new(family::IPV4)
            .table()
            .base("f", "filter", (hook::FORWARD, FILTER), ACCEPT)
            .rule("f", &[quota])
            .end(),
    );
    let table = world.ruleset.table(0).unwrap();
    let quota = &table.chain(0).unwrap().rules[0].expressions[0];
    let reset = || {
        let bytes = common::attributes(|out| quota.write(out, table, true));
        Attrs::new(&bytes).be64(4).unwrap().unwrap()
    };
    let read = || (0..COUNT).map(|_| reset()).sum::<u64>();
    let mut packet = datagram(udp(client(1000), server(53), b"?"));
    let total = std::thread::scope(|scope| {
        let first = scope.spawn(read);
        let second = scope.spawn(read);
        for _ in 0..COUNT {
            world.forward(&mut packet, &INSIDE, &OUTSIDE);
        }
        first.join().unwrap() + second.join().unwrap() + reset()
    });
    assert_eq!(usize::try_from(total).unwrap(), COUNT * packet.packet.len());
}

#[test]
fn only_netlink_insertions_count_as_inserts() {
    use filter::conntrack::{netlink, settings::Setting, Event};
    use std::sync::atomic::Ordering::Relaxed;
    let world = masquerading(family::IPV4);
    world.space.listen(1 << Event::New.group());
    fate(&world, 53);
    assert_eq!(world.space.statistics.own().insert.load(Relaxed), 0);
    let (_, bytes) = world.space.events().pop_front().unwrap();
    let message = net::netlink::messages(&bytes).next().unwrap();
    let other = World::new();
    let insert = || netlink::request(&other.space, &common::ASKER, &message, &other.machine);
    other.space.settings.set(Setting::Max, 0);
    assert_eq!(insert().err().map(|error| error.errno), Some(Errno::ENOMEM));
    other.space.settings.set(Setting::Max, 1);
    assert!(insert().is_ok());
    assert_eq!(other.space.statistics.own().insert.load(Relaxed), 1);
}

#[test]
fn a_mark_goes_to_the_connection_and_back() {
    const MARK: u32 = 3;
    const SAVE: u8 = 1;
    const RESTORE: u8 = 2;
    let mark = |value: u32| {
        let mut info = value.to_ne_bytes().to_vec();
        info.extend(u32::MAX.to_ne_bytes());
        extension("target", "MARK", 2, &info)
    };
    // The direction and width of the shift come before the mode in revision 2.
    let connmark = |mode| {
        let mut info = [0; 16];
        info[4..12].fill(0xff);
        info[14] = mode;
        extension("target", "CONNMARK", 2, &info)
    };
    let mut world = World::new();
    world.load(
        &Batch::new(family::IPV4)
            .table()
            .base("f", "filter", (hook::FORWARD, FILTER), DROP)
            .rule(
                "f",
                &[mark(0x42), connmark(SAVE), mark(7), connmark(RESTORE)],
            )
            .rule(
                "f",
                &[
                    meta(MARK),
                    equals(&0x42_u32.to_ne_bytes()),
                    verdict(ACCEPT, None),
                ],
            )
            .end(),
    );
    let mut packet = datagram(udp(client(1000), server(53), b"a"));
    assert_eq!(
        world.forward(&mut packet, &INSIDE, &OUTSIDE),
        Outcome::Accept
    );
}

#[test]
fn a_socket_is_looked_up_only_for_what_came_by_an_interface() {
    const MARK: u32 = 1;
    let mark = expression("socket", |out| {
        out.be32(1, MARK);
        out.be32(2, 1);
    });
    let rule = [mark, equals(&7u32.to_ne_bytes()), verdict(DROP, None)];
    let mut world = World::new();
    world.load(
        &Batch::new(family::IPV4)
            .table()
            .base("in", "filter", (hook::INPUT, 0), ACCEPT)
            .rule("in", &rule)
            .base("out", "filter", (hook::OUTPUT, 0), ACCEPT)
            .rule("out", &rule)
            .end(),
    );
    let marked = |mark, whole: bool| Socket {
        transparent: false,
        whole: whole.then_some(Whole {
            mark,
            wildcard: false,
        }),
    };
    let passes = |hook, iif, oif| {
        let mut packet = datagram(udp(client(1000), server(53), b"a"));
        world.hook(hook, &mut packet, &mut Meta::default(), iif, oif) == Outcome::Accept
    };
    let arrives = || passes(Hook::Input, Some(&INSIDE), None);
    let leaves = || passes(Hook::Output, None, Some(&OUTSIDE));

    world.machine.receiver.set(Some(marked(7, true)));
    assert!(!arrives());
    assert!(leaves(), "the receiver's socket is not the sender's");
    world.machine.sender.set(Some(marked(7, true)));
    assert!(!leaves());
    world.machine.sender.set(Some(marked(7, false)));
    assert!(leaves(), "a connection in its handshake has no mark");
}
