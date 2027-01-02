//! The match `recent` of iptables: which rules Linux takes, what they say of
//! a packet, and the lists that they leave behind.

use crate::common;

use std::{net::IpAddr, time::Duration};

use abi::Errno;
use common::{datagram, extension, hook, udp, verdict, Batch, World, ACCEPT, DROP};
use filter::{
    context::{
        family::{IPV4, IPV6},
        Hook, Meta,
    },
    hooks::Outcome,
    recent::{Reader, MOST},
    ruleset::Limits,
};
use net::netlink::flags;

const CHECK: u8 = 1;
const SET: u8 = 2;
const UPDATE: u8 = 4;
const REMOVE: u8 = 8;
const TTL: u8 = 16;
const REAP: u8 = 32;

/// `struct xt_recent_mtinfo_v1`
#[derive(Clone, Copy)]
struct Recent {
    flags: u8,
    seconds: u32,
    hits: u32,
    inverted: bool,
    name: &'static str,
    destination: bool,
    mask: [u8; 16],
}

const RECENT: Recent = Recent {
    flags: 0,
    seconds: 0,
    hits: 0,
    inverted: false,
    name: "DEFAULT",
    destination: false,
    mask: [0xff; 16],
};

/// `--set`
const REMEMBER: Recent = Recent {
    flags: SET,
    ..RECENT
};

impl Recent {
    fn expression(&self) -> Vec<u8> {
        let mut info = [0; 228];
        info[..4].copy_from_slice(&self.seconds.to_ne_bytes());
        info[4..8].copy_from_slice(&self.hits.to_ne_bytes());
        info[8] = self.flags;
        info[9] = self.inverted.into();
        info[10..][..self.name.len()].copy_from_slice(self.name.as_bytes());
        info[210] = self.destination.into();
        info[212..].copy_from_slice(&self.mask);
        extension("match", "recent", 1, &info)
    }
}

/// A ruleset with a rule for each of `matches`, in the hook that has its
/// number, which drops what it holds for.
fn world(family: u8, matches: &[Recent]) -> World {
    let mut world = World::new();
    world.load(&batch(family, matches));
    world
}

const HOOKS: [Hook; 3] = [Hook::Input, Hook::Output, Hook::Forward];

fn batch(family: u8, matches: &[Recent]) -> Vec<u8> {
    let mut batch = Batch::new(family);
    batch.table();
    let hooks = [hook::INPUT, hook::OUTPUT, hook::FORWARD];
    for ((recent, hook), name) in matches.iter().zip(hooks).zip(["a", "b", "c"]) {
        batch
            .base(name, "filter", (hook, 0), ACCEPT)
            .rule(name, &[recent.expression(), verdict(DROP, None)]);
    }
    batch.end()
}

fn sent(world: &World, rule: usize, src: IpAddr, ttl: u8) -> Outcome {
    let dst: IpAddr = match src {
        IpAddr::V4(_) => [198, 51, 100, 1].into(),
        IpAddr::V6(_) => "2001:db8::1".parse().unwrap(),
    };
    let mut packet = datagram(udp((src, 1000), (dst, 53), b"a"));
    packet.ttl = ttl;
    world.hook(HOOKS[rule], &mut packet, &mut Meta::default(), None, None)
}

/// Whether a rule holds for a packet.
fn holds(world: &World, rule: usize, src: impl Into<IpAddr>) -> bool {
    sent(world, rule, src.into(), 64) == Outcome::Drop
}

const FIRST: [u8; 4] = [203, 0, 113, 1];
const SECOND: [u8; 4] = [203, 0, 113, 2];

fn text(world: &World, name: &str) -> String {
    let lists = &world.machine.recent;
    let number = lists.number(name.as_bytes()).expect("a list");
    let list = lists.numbered(number).unwrap();
    let (mut text, mut reader) = (String::new(), Reader::default());
    while reader.read(&list, &mut text) {}
    text
}

fn write(world: &World, name: &str, command: &str) -> Result<usize, Errno> {
    use filter::context::Host;
    let lists = &world.machine.recent;
    let list = lists.numbered(lists.number(name.as_bytes()).unwrap());
    let now = world.machine.now();
    list.unwrap().command(command.as_bytes(), now)
}

/// The addresses in a list, each with how many times it has.
fn addresses(world: &World, name: &str) -> Vec<(String, usize)> {
    let text = text(world, name);
    let lines = text.lines().map(|line| {
        let (address, rest) = line.strip_prefix("src=").unwrap().split_once(' ').unwrap();
        let times = rest.split("oldest_pkt: ").nth(1).unwrap();
        (
            address.into(),
            times.split_once(' ').unwrap().1.split(',').count(),
        )
    });
    lines.collect()
}

#[test]
fn linux_takes_only_some_questions() {
    let refusal = |recent: Recent| {
        let acks = World::new().run(&batch(IPV4, &[recent]));
        acks.iter().find_map(|ack| ack.error)
    };
    let asks = |flags, seconds, hits| {
        refusal(Recent {
            flags,
            seconds,
            hits,
            ..RECENT
        })
    };
    let no = Some(Errno::EINVAL);
    for (flags, seconds, hits, want) in [
        (SET, 0, 0, None),
        (REMOVE, 0, 0, None),
        (CHECK, 0, 0, None),
        (UPDATE | REAP | TTL, 1, 65535, None),
        (0, 0, 0, no),
        (SET | CHECK, 0, 0, no),
        (SET, 1, 0, no),
        (REMOVE, 0, 1, no),
        (SET | TTL, 0, 0, no),
        (CHECK | REAP, 0, 1, no),
        (CHECK, 0, 65536, no),
        (CHECK | 64, 0, 0, no),
    ] {
        assert_eq!(asks(flags, seconds, hits), want, "{flags} {seconds} {hits}");
    }
    let named = |name| {
        refusal(Recent {
            flags: SET,
            name,
            ..RECENT
        })
    };
    for name in ["", ".", "..", "a/b"] {
        assert_eq!(named(name), no, "{name:?}");
    }
    let longest: &'static str = "a".repeat(200).leak();
    assert_eq!(named(longest), Some(Errno::ENAMETOOLONG));
    assert_eq!(named(&longest[1..]), None);
}

#[test]
fn an_address_is_known_for_as_long_as_a_rule_says() {
    let within = Recent {
        flags: CHECK,
        seconds: 10,
        ..RECENT
    };
    let not = Recent {
        inverted: true,
        ..within
    };
    let world = world(IPV4, &[REMEMBER, within, not]);
    assert!(!holds(&world, 1, FIRST) && holds(&world, 2, FIRST));
    assert!(holds(&world, 0, FIRST), "a new address");
    assert!(holds(&world, 0, FIRST), "a known one");
    world.machine.wait(Duration::from_secs(10));
    assert!(holds(&world, 1, FIRST) && !holds(&world, 2, FIRST));
    assert!(!holds(&world, 1, SECOND));
    world.machine.wait(Duration::from_millis(1));
    assert!(!holds(&world, 1, FIRST) && holds(&world, 2, FIRST));
}

#[test]
fn packets_are_counted_up_to_what_a_rule_asks() {
    let update = Recent {
        flags: UPDATE,
        seconds: 60,
        hits: 3,
        ..RECENT
    };
    let remove = Recent {
        flags: REMOVE,
        ..RECENT
    };
    let world = world(IPV4, &[REMEMBER, update, remove]);
    assert!(!holds(&world, 1, FIRST), "an update adds no address");
    holds(&world, 0, FIRST);
    holds(&world, 0, FIRST);
    assert!(!holds(&world, 1, FIRST), "two of three");
    holds(&world, 0, FIRST);
    // What matches counts too, and so goes on matching.
    for _ in 0..5 {
        world.machine.wait(Duration::from_secs(25));
        assert!(holds(&world, 1, FIRST));
        holds(&world, 0, FIRST);
    }
    assert_eq!(addresses(&world, "DEFAULT"), [("203.0.113.1".into(), 13)]);
    assert!(holds(&world, 2, FIRST), "it is there to remove");
    assert!(!holds(&world, 2, FIRST));
    assert_eq!(addresses(&world, "DEFAULT"), []);
}

#[test]
fn a_list_has_room_for_what_its_rules_count() {
    let counts = |hits| Recent {
        flags: CHECK,
        hits,
        ..RECENT
    };
    for (first, second, want) in [(0, 0, 32), (3, 1, 4), (3, 0, 32), (0, 3, 32), (0, 33, 64)] {
        let world = world(IPV4, &[counts(first), counts(second)]);
        for _ in 0..100 {
            write(&world, "DEFAULT", "+203.0.113.1").unwrap();
        }
        let left = addresses(&world, "DEFAULT");
        assert_eq!(left, [("203.0.113.1".into(), want)], "{first} {second}");
    }
}

#[test]
fn a_time_to_live_tells_senders_apart() {
    let check = Recent {
        flags: CHECK | TTL,
        ..RECENT
    };
    let world = world(IPV4, &[REMEMBER, check, check]);
    sent(&world, 0, FIRST.into(), 64);
    let checked = |rule, ttl| sent(&world, rule, FIRST.into(), ttl) == Outcome::Drop;
    assert!(checked(1, 64) && !checked(1, 63));
    // A router has taken one off.
    assert!(checked(2, 63) && !checked(2, 64));
    write(&world, "DEFAULT", "/").unwrap();
    write(&world, "DEFAULT", "+203.0.113.1").unwrap();
    assert!(checked(1, 7), "what a program adds has none");
}

#[test]
fn a_rule_reaps_the_address_that_was_not_seen_for_longest() {
    let reap = Recent {
        flags: CHECK | REAP,
        seconds: 10,
        ..RECENT
    };
    let world = world(IPV4, &[REMEMBER, reap]);
    let third = [203, 0, 113, 3];
    for address in [FIRST, SECOND, third] {
        holds(&world, 0, address);
    }
    world.machine.wait(Duration::from_secs(20));
    holds(&world, 0, FIRST);
    let left = |world| -> Vec<String> {
        let mut left = addresses(world, "DEFAULT");
        left.sort();
        left.into_iter().map(|(address, _)| address).collect()
    };
    assert!(holds(&world, 1, FIRST));
    assert_eq!(left(&world), ["203.0.113.1", "203.0.113.3"]);
    assert!(!holds(&world, 1, SECOND), "it is no longer there");
    assert_eq!(left(&world).len(), 2, "nor does it reap");
    // One that is too old itself goes with its own packet.
    assert!(!holds(&world, 1, third));
    assert_eq!(left(&world), ["203.0.113.1"]);
}

#[test]
fn a_mask_makes_one_of_a_network() {
    let mut mask = [0; 16];
    mask[..3].fill(0xff);
    let set = Recent { mask, ..REMEMBER };
    let to = Recent {
        name: "to",
        destination: true,
        ..set
    };
    // The list has the mask of the first rule.
    let check = Recent {
        flags: CHECK,
        ..RECENT
    };
    let world = world(IPV4, &[set, check, to]);
    holds(&world, 0, FIRST);
    assert!(holds(&world, 1, SECOND) && !holds(&world, 1, [203, 0, 114, 1]));
    holds(&world, 2, FIRST);
    assert_eq!(addresses(&world, "DEFAULT"), [("203.0.113.0".into(), 1)]);
    assert_eq!(addresses(&world, "to"), [("198.51.100.0".into(), 1)]);
}

#[test]
fn a_full_list_forgets_who_was_not_seen_for_longest() {
    let world = world(IPV4, &[REMEMBER]);
    let address = |number: usize| [10, 1, 0, number as u8];
    for number in 0..MOST {
        holds(&world, 0, address(number));
    }
    // This one is no longer the oldest.
    holds(&world, 0, address(0));
    for number in MOST..MOST + 50 {
        holds(&world, 0, address(number));
    }
    let left = addresses(&world, "DEFAULT");
    let is_left = |number: usize| left.contains(&(format!("10.1.0.{number}"), 1));
    assert_eq!(left.len(), MOST);
    assert!(left.contains(&("10.1.0.0".into(), 2)));
    assert!((1..=50).all(|number| !is_left(number)));
    assert!((51..MOST + 50).all(is_left));
}

#[test]
fn a_file_shows_a_list_and_changes_it() {
    let set = Recent {
        name: "seen",
        ..REMEMBER
    };
    let six = world(IPV6, &[set]);
    let address: IpAddr = "fd00::1:2".parse().unwrap();
    holds(&six, 0, address);
    six.machine.wait(Duration::from_millis(1500));
    holds(&six, 0, address);
    assert_eq!(
        text(&six, "seen"),
        "src=fd00:0000:0000:0000:0000:0000:0001:0002 ttl: 64 \
         last_seen: 101500 oldest_pkt: 2 100000, 101500\n"
    );
    assert_eq!(write(&six, "seen", "-fd00::1:2\n"), Ok(11));
    assert_eq!(text(&six, "seen"), "");
    let four = world(IPV4, &[set]);
    assert_eq!(write(&four, "seen", "+192.0.2.7\n"), Ok(11));
    assert_eq!(write(&four, "seen", "+192.0.2.7"), Ok(10));
    assert_eq!(
        text(&four, "seen"),
        "src=192.0.2.7 ttl: 0 last_seen: 100000 oldest_pkt: 2 100000, 100000\n"
    );
    for bad in ["192.0.2.8", "+192.0.2", "+192.0.2.8 ", "+", "x"] {
        assert_eq!(write(&four, "seen", bad), Err(Errno::EINVAL), "{bad:?}");
    }
    assert_eq!(write(&four, "seen", "/\n"), Ok(2));
    assert_eq!(text(&four, "seen"), "");
}

#[test]
fn long_lines_are_read_in_pieces() {
    let recent = Recent {
        flags: UPDATE,
        hits: 1000,
        ..RECENT
    };
    let world = world(IPV4, &[REMEMBER, recent]);
    for _ in 0..1025 {
        holds(&world, 0, FIRST);
    }
    holds(&world, 0, SECOND);
    let mut left = addresses(&world, "DEFAULT");
    left.sort();
    let want = [("203.0.113.1".into(), 1024), ("203.0.113.2".into(), 1)];
    assert_eq!(left, want);
    // An address that goes in between ends its line.
    let lists = &world.machine.recent;
    let list = lists.numbered(lists.number(b"DEFAULT").unwrap()).unwrap();
    let (mut text, mut reader) = (String::new(), Reader::default());
    assert!(reader.read(&list, &mut text));
    write(&world, "DEFAULT", "-203.0.113.1").unwrap();
    while reader.read(&list, &mut text) {}
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[1].starts_with("src=203.0.113.2 "));
}

#[test]
fn a_list_lasts_as_long_as_its_rules() {
    const DEL_RULE: u16 = 8;
    let counts = Recent {
        flags: CHECK,
        hits: 40,
        ..RECENT
    };
    let mut world = world(IPV4, &[REMEMBER]);
    let names = |world: &World| world.machine.recent.names().len();
    holds(&world, 0, FIRST);
    // A rule that shares the list and needs no more room leaves it.
    let load = |world: &mut World, name, recent: Recent| {
        world.load(
            &Batch::new(IPV4)
                .chain(name)
                .rule(name, &[recent.expression()])
                .end(),
        );
    };
    load(&mut world, "more", REMEMBER);
    assert_eq!(addresses(&world, "DEFAULT").len(), 1);
    load(&mut world, "counts", counts);
    assert_eq!(addresses(&world, "DEFAULT").len(), 0);
    let other = Recent {
        name: "other",
        ..REMEMBER
    };
    load(&mut world, "other", other);
    assert_eq!(names(&world), 2);
    let flush = |world: &mut World, chain: &str| {
        let mut batch = Batch::new(IPV4);
        batch.message(DEL_RULE, flags::ACK, |out| {
            out.string(1, b"t");
            out.string(2, chain.as_bytes());
        });
        world.load(&batch.end());
    };
    flush(&mut world, "other");
    assert_eq!(names(&world), 1);
    for chain in ["a", "more"] {
        flush(&mut world, chain);
        assert_eq!(names(&world), 1);
    }
    flush(&mut world, "counts");
    assert_eq!(names(&world), 0);
}

#[test]
fn a_packet_is_dropped_when_its_address_finds_no_memory() {
    // The rules fit, and so does the first address.
    let many = Recent {
        flags: CHECK,
        hits: 65535,
        inverted: true,
        ..RECENT
    };
    let mut world = World::new();
    world.limits = Limits {
        memory: 700 << 10,
        ..common::LIMITS
    };
    let passes = [REMEMBER, many].map(|recent| Recent {
        inverted: !recent.inverted,
        ..recent
    });
    for _ in 0..3 {
        world.load(&batch(IPV4, &passes));
        assert_eq!(sent(&world, 0, FIRST.into(), 64), Outcome::Accept);
        assert_eq!(sent(&world, 0, SECOND.into(), 64), Outcome::Drop);
        assert_eq!(sent(&world, 0, FIRST.into(), 64), Outcome::Accept);
        // Everything is given back with the list.
        const DEL_TABLE: u16 = 2;
        let mut gone = Batch::new(IPV4);
        gone.message(DEL_TABLE, flags::ACK, |out| out.string(1, b"t"));
        world.load(&gone.end());
    }
}
