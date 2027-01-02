//! Batches for which there is no memory at one point or another.

#[path = "all/common/mod.rs"]
mod common;

use std::{alloc::Layout, ptr::NonNull};

use abi::Errno;
use common::{
    equals, expression, is_refused, packet, payload, verdict, Batch, World, ACCEPT, DROP, INSIDE,
    OUTSIDE, UNTIL_REFUSED,
};
use filter::{context::family, hooks::Outcome, set::flag, wire::Put};

const CREATE: u16 = 0x400;
const NEW_SET: u16 = 9;
const NEW_ELEMENTS: u16 = 12;
const DELETE_ELEMENTS: u16 = 14;

/// The sets, with the lengths of the fields of their keys.
const SETS: [(&str, u32, &[u32]); 5] = [
    ("short", 0, &[4]),
    ("long", 0, &[16]),
    ("ranges", flag::INTERVAL, &[4]),
    ("boxes", flag::INTERVAL | flag::CONCAT, &[4, 4]),
    ("live", flag::EVAL, &[4]),
];

fn source(layout: Layout) -> Option<NonNull<u8>> {
    if is_refused() {
        return None;
    }
    // SAFETY: the layout has a size.
    NonNull::new(unsafe { std::alloc::alloc(layout) })
}

fn add_sets(batch: &mut Batch) {
    for (id, (name, flags, fields)) in (1..).zip(SETS) {
        batch.message(NEW_SET, CREATE, |out| {
            out.string(1, b"t");
            out.string(2, name.as_bytes());
            out.be32(3, flags);
            out.be32(5, fields.iter().sum());
            out.be32(10, id);
            out.nested(9, |out| {
                if fields.len() > 1 {
                    out.nested(2, |out| {
                        for &field in fields {
                            out.nested(1, |out| out.be32(1, field));
                        }
                    });
                }
            });
        });
    }
}

/// Adds the elements with these numbers to every set.
fn add_elements(batch: &mut Batch, numbers: std::ops::Range<u32>) {
    for (name, flags, fields) in SETS {
        let of = |number: u32| {
            let first = number.to_be_bytes();
            let mut key = first.to_vec();
            key.resize(fields.iter().sum::<u32>() as usize, 0);
            key
        };
        batch.message(NEW_ELEMENTS, CREATE, |out| {
            out.string(1, b"t");
            out.string(2, name.as_bytes());
            out.nested(3, |out| {
                for number in numbers.clone() {
                    let key = of(2 * number);
                    out.nested(1, |out| {
                        out.nested(1, |out| out.bytes(1, &key));
                        if fields.len() > 1 {
                            out.nested(10, |out| out.bytes(1, &key));
                        }
                    });
                    if flags == flag::INTERVAL {
                        // Where the interval ends.
                        out.nested(1, |out| {
                            out.nested(1, |out| out.bytes(1, &of(2 * number + 1)));
                            out.be32(3, 1);
                        });
                    }
                }
            });
        });
    }
}

fn lookup(set: &str) -> Vec<u8> {
    expression("lookup", |out| {
        out.string(1, set.as_bytes());
        out.be32(2, 1);
    })
}

/// Whether a packet from the address with this number passes.
fn passes(world: &World, number: u32) -> bool {
    let (src, dst) = ((2 * number).to_be_bytes(), [10, 0, 1, 1]);
    let bytes = packet(src.into(), dst.into(), 17, &[0; 8], 6);
    let fate = world.forward(&mut common::datagram(bytes), &INSIDE, &OUTSIDE);
    fate == Outcome::Accept
}

/// Runs `batch` with nothing for its first request and those after it, then from
/// the second on, and so on, until it works. The last requests may be for larger
/// arrays of live sets, which are only faster. Says how many it needs.
fn refuse_each(world: &mut World, batch: &[u8], passing: [(u32, bool); 2]) -> usize {
    let before = (world.ruleset.generation, world.record().unwrap());
    for refused in 0.. {
        world.machine.is_short.set(false);
        UNTIL_REFUSED.set(Some(refused));
        let (_, leaving, acks) = world.begin(batch);
        UNTIL_REFUSED.set(None);
        leaving.leave();
        let error = acks.iter().find_map(|ack| ack.error);
        if error.is_none() {
            assert!(!world.machine.is_short.get());
            return refused;
        }
        assert_eq!(error, Some(Errno::ENOMEM), "request {refused}");
        assert!(world.machine.is_short.get(), "request {refused}");
        let after = (world.ruleset.generation, world.record().unwrap());
        assert!(before == after, "request {refused} left something");
        for (number, wanted) in passing {
            assert_eq!(passes(world, number), wanted, "request {refused}");
        }
    }
    unreachable!()
}

#[test]
fn a_batch_without_memory_changes_nothing() {
    const SOME: u32 = 600;
    // SAFETY: the memory is the global allocator's.
    unsafe { asked::set_source(source) };
    let mut world = World::new();
    let mut batch = Batch::new(family::IPV4);
    batch.table();
    add_sets(&mut batch);
    batch.base("f", "filter", (2, 0), DROP).rule(
        "f",
        &[payload(1, 12, 4), lookup("short"), verdict(ACCEPT, None)],
    );
    add_elements(&mut batch, 1..SOME);
    world.load(&batch.end());
    assert!(passes(&world, 1) && !passes(&world, SOME));

    // More elements for each set, and a chain that is as long as it takes.
    let mut batch = Batch::new(family::IPV4);
    add_elements(&mut batch, SOME..2 * SOME);
    batch.chain("long");
    for number in 0..SOME {
        batch.rule("long", &[payload(1, 12, 4), equals(&number.to_be_bytes())]);
    }
    let asked = refuse_each(&mut world, &batch.end(), [(1, true), (SOME, false)]);
    // At least two lists for each set that has any, and one for the chain.
    assert!(asked > 9, "{asked} requests");
    assert!(passes(&world, 1) && passes(&world, SOME));

    // One alone, and then none at all.
    let mut batch = Batch::new(family::IPV4);
    add_elements(&mut batch, 2 * SOME..2 * SOME + 1);
    let asked = refuse_each(&mut world, &batch.end(), [(1, true), (2 * SOME, false)]);
    assert!(asked > 8, "{asked} requests");
    let mut batch = Batch::new(family::IPV4);
    for (name, ..) in SETS {
        batch.message(DELETE_ELEMENTS, 0, |out| {
            out.string(1, b"t");
            out.string(2, name.as_bytes());
        });
    }
    refuse_each(&mut world, &batch.end(), [(1, true), (SOME, true)]);
    assert!(!passes(&world, 1));
}
