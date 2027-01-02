//! How much memory the next kernel takes to make a filter, against what the one
//! before says.

#[path = "all/common/mod.rs"]
mod common;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    net::Ipv4Addr,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use common::{
    expression, extension, hook, ipset, ipset_addr, packet, to_port, verdict, Batch, World, ACCEPT,
    DROP, INSIDE, OUTSIDE,
};
use filter::{
    conntrack::{record as connections, settings::Setting, Space},
    context::family::IPV4,
    ipset::Reply,
    ruleset::Limits,
    set::flag,
    wire::Put,
};

/// Counts what there is as the heap of the kernel takes it: in sizes that are
/// at most a quarter apart, or in whole pages.
struct Counting;

static TAKEN: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

fn taken(layout: Layout) -> usize {
    match layout.size() {
        size @ ..=128 => size.next_multiple_of(16),
        size @ ..=3072 => size.next_multiple_of(size.next_power_of_two() / 8),
        // Blocks of pages have a power of two of them.
        size => size.next_power_of_two().max(4096),
    }
}

// SAFETY: all of it is the system's.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = TAKEN.fetch_add(taken(layout), Relaxed) + taken(layout);
        MOST.fetch_max(now, Relaxed);
        // SAFETY: as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        TAKEN.fetch_sub(taken(layout), Relaxed);
        // SAFETY: as the caller's.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Checks that `world` says enough, and not by far too much.
fn measure(what: &str, world: &World) {
    let (pieces, said) = world.record_and_need().expect("a record");
    let before = TAKEN.load(Relaxed);
    MOST.store(before, Relaxed);
    let mut other = World::new();
    other.resume(&pieces).expect("a filter");
    let (most, stays) = (MOST.load(Relaxed) - before, TAKEN.load(Relaxed) - before);
    let bytes: usize = pieces.iter().map(Vec::len).sum();
    println!("{what}: {bytes} bytes of record, {said} said, {most} taken, {stays} kept");
    assert!(most <= said, "{what}: {most} are more than {said}");
    assert!(said <= 3 * most + (256 << 10), "{what}: {said} for {most}");
}

fn add_set(batch: &mut Batch, flags: u32, fields: &[u32]) {
    batch.message(9, 0x400, |out| {
        out.string(1, b"t");
        out.string(2, b"s");
        out.be32(3, flags);
        out.be32(5, fields.iter().sum());
        out.be32(10, 1);
        out.nested(9, |out| {
            if fields.len() > 1 {
                out.nested(2, |out| {
                    for &field in fields {
                        out.nested(1, |out| out.be32(1, field));
                    }
                });
            }
        });
        if flags & flag::EVAL != 0 {
            out.bytes(17, &expression("counter", |_| {}));
        }
    });
}

fn with_elements(flags: u32, fields: &[u32], count: u32) -> World {
    let mut world = World::new();
    world.limits = Limits {
        memory: 1 << 30,
        ..common::LIMITS
    };
    let mut batch = Batch::new(IPV4);
    batch.table();
    add_set(&mut batch, flags, fields);
    let numbers: Vec<u32> = (0..count).collect();
    for some in numbers.chunks(500) {
        batch.message(12, 0x400, |out| {
            out.string(1, b"t");
            out.string(2, b"s");
            out.nested(3, |out| {
                for number in some {
                    let key: Vec<u8> = fields
                        .iter()
                        .flat_map(|_| (number * 4).to_be_bytes())
                        .collect();
                    let last: Vec<u8> = fields
                        .iter()
                        .flat_map(|_| (number * 4 + 1).to_be_bytes())
                        .collect();
                    out.nested(1, |out| {
                        out.nested(1, |out| out.bytes(1, &key));
                        if fields.len() > 1 && flags & flag::INTERVAL != 0 {
                            out.nested(10, |out| out.bytes(1, &last));
                        } else if flags & flag::INTERVAL != 0 && number % 2 == 1 {
                            out.be32(3, 1);
                        }
                    });
                }
            });
        });
    }
    let (_, leaving, acks) = world.begin(&batch.end());
    leaving.leave();
    assert!(acks.iter().all(|ack| ack.error.is_none()));
    world
}

fn with_rules(count: u32) -> World {
    let mut world = World::new();
    world.limits = Limits {
        memory: 1 << 30,
        ..common::LIMITS
    };
    let mut batch = Batch::new(IPV4);
    batch.table().base("f", "filter", (hook::FORWARD, 0), DROP);
    for number in 0..count {
        let mut rule = to_port(number as u16);
        rule.extend([expression("counter", |_| {}), verdict(ACCEPT, None)]);
        batch.rule("f", &rule);
    }
    let (_, leaving, acks) = world.begin(&batch.end());
    leaving.leave();
    assert!(acks.iter().all(|ack| ack.error.is_none()));
    world
}

fn with_ipset(flags: u32, count: u32) -> World {
    let mut world = World::new();
    world.limits = Limits {
        memory: 1 << 30,
        ..common::LIMITS
    };
    let request = |request: &[u8]| assert!(matches!(world.ipset(request), Reply::Done));
    request(&ipset(2, 7, b"s", |out| {
        out.string(3, b"hash:ip");
        out.u8(4, 0);
        out.u8(5, 2);
        out.nested(0x8007, |out| out.be32(0x4008, flags));
    }));
    let numbers: Vec<u32> = (1..=count).collect();
    for some in numbers.chunks(500) {
        request(&ipset(9, 7, b"s", |out| {
            out.be32(0x4009, 1);
            out.nested(0x8008, |out| {
                for &number in some {
                    out.nested(0x8007, |out| {
                        ipset_addr(out, 1, number);
                        out.be32(0x4009, 1);
                    });
                }
            });
        }));
    }
    world
}

/// As many tables with a chain, a set and an element each.
fn with_small_things(count: usize) -> World {
    let mut world = World::new();
    world.limits = Limits {
        memory: 1 << 30,
        ..common::LIMITS
    };
    for number in 0..count {
        let name: &'static str = format!("table{number}").leak();
        let mut batch = Batch::named(IPV4, name);
        batch.table().chain("c");
        batch.message(9, 0x400, |out| {
            out.string(1, name.as_bytes());
            out.string(2, b"s");
            out.be32(3, flag::TIMEOUT);
            out.be32(5, 4);
            out.be32(10, 1);
        });
        batch.message(12, 0x400, |out| {
            out.string(1, name.as_bytes());
            out.string(2, b"s");
            out.nested(3, |out| {
                out.nested(1, |out| {
                    out.nested(1, |out| out.bytes(1, &[1, 2, 3, 4]));
                });
            });
        });
        let (_, leaving, acks) = world.begin(&batch.end());
        leaving.leave();
        assert!(acks.iter().all(|ack| ack.error.is_none()));
    }
    world
}

/// Connections, which some rules count.
fn with_connections(count: u32, counted: usize) -> World {
    let mut world = World::new();
    world.space.settings.set(Setting::Max, u32::MAX);
    let mut batch = Batch::new(IPV4);
    batch.table();
    batch.base("f", "filter", (hook::FORWARD, 0), ACCEPT);
    let state = expression("ct", |out| {
        out.be32(1, 1);
        out.be32(2, 0);
    });
    batch.rule("f", &[state]);
    for _ in 0..counted {
        // Of an address each.
        let mut info = [0xff; 32];
        info[20..].fill(0);
        batch.rule("f", &[extension("match", "connlimit", 1, &info)]);
    }
    world.load(&batch.end());
    for number in 0..count {
        let from = Ipv4Addr::from_bits(0x0a00_0000 + number).into();
        let bytes = packet(from, [192, 0, 2, 5].into(), 17, &[0; 8], 6);
        world.forward(&mut common::datagram(bytes), &INSIDE, &OUTSIDE);
    }
    assert_eq!(world.space.count(), count as usize);
    world
}

/// The same as [`measure`] for the connections of `world`.
fn measure_connections(what: &str, mut world: World) {
    let (pieces, said) = world.connections_and_need();
    // With empty lists.
    let rules = world.record().expect("a record");
    world.resume(&rules).expect("a filter");
    let before = TAKEN.load(Relaxed);
    MOST.store(before, Relaxed);
    let space = Space::default();
    let pieces = pieces.iter().map(Vec::as_slice);
    connections::read(pieces, &space, &world.ruleset).expect("connections");
    let most = MOST.load(Relaxed) - before;
    println!("{what}: {said} said, {most} taken");
    assert!(most <= said, "{what}: {most} are more than {said}");
    assert!(said <= 3 * most + (256 << 10), "{what}: {said} for {most}");
}

/// A full list of `recent`, with room for many times of each address.
fn with_list() -> World {
    let mut world = World::new();
    let mut info = [0; 228];
    info[4..8].copy_from_slice(&1000_u32.to_ne_bytes());
    info[8] = 1;
    info[10] = b'r';
    info[212..].fill(0xff);
    let count = extension("match", "recent", 1, &info);
    info[4..8].fill(0);
    info[8] = 2;
    let remember = extension("match", "recent", 1, &info);
    let mut batch = Batch::new(IPV4);
    batch.table().base("f", "filter", (hook::FORWARD, 0), DROP);
    batch.rule("f", &[remember]).rule("f", &[count]);
    world.load(&batch.end());
    for last in 0..=255 {
        let bytes = packet(
            [10, 0, 0, last].into(),
            [192, 0, 2, 5].into(),
            17,
            &[0; 8],
            6,
        );
        world.forward(&mut common::datagram(bytes), &INSIDE, &OUTSIDE);
    }
    world
}

#[test]
fn a_kernel_says_how_much_the_next_one_needs() {
    measure("nothing", &World::new());
    measure("a rule", &with_rules(1));
    measure("10,000 rules", &with_rules(10_000));
    const COUNT: u32 = 60_000;
    for (what, flags, fields) in [
        ("addresses", 0, &[4][..]),
        ("addresses with timeouts", flag::TIMEOUT, &[4]),
        ("addresses that count", flag::EVAL, &[4]),
        ("ranges", flag::INTERVAL, &[4]),
        ("pairs of ranges", flag::INTERVAL | flag::CONCAT, &[4, 4]),
    ] {
        measure(what, &with_elements(flags, fields, COUNT));
    }
    measure("sets of ipset", &with_ipset(0, 60_000));
    measure("sets of ipset with counters", &with_ipset(8 | 16, 60_000));
    measure("many small things", &with_small_things(1000));
    measure("a list of addresses", &with_list());
    measure_connections("no connections", with_connections(0, 0));
    for count in [1, 1000, 33_000, 65_536] {
        measure_connections("connections", with_connections(count, 0));
    }
    measure_connections("counted connections", with_connections(20_000, 1));
    measure_connections("connections that many count", with_connections(5000, 10));
}
