//! Sets that change with packets, batches and time.

use crate::common;

use std::{
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Duration,
};

use abi::Errno;
use common::{Batch, World};
use filter::{
    context::{family, Host},
    data::Value,
    ruleset::Ruleset,
    set::{element, flag, Element, Elements, Set, View},
    wire::Put,
};
use net::{
    netlink::{flags, AttributeWriter},
    Instant,
};

fn set(batch: &mut Batch, bits: u32, more: impl FnOnce(&mut AttributeWriter)) {
    batch.table().message(9, flags::CREATE, |out| {
        out.string(1, b"t");
        out.string(2, b"s");
        out.be32(3, bits);
        out.be32(5, 1);
        out.be32(10, 1);
        more(out);
    });
}

fn timed(bits: u32, size: u32) -> Batch {
    let mut batch = Batch::new(family::IPV4);
    set(&mut batch, bits | flag::TIMEOUT, |out| {
        out.nested(9, |out| out.be32(1, size));
        out.be64(11, 5000);
    });
    batch
}

fn elements(batch: &mut Batch, kind: u16, flags: u16, fill: impl FnOnce(&mut AttributeWriter)) {
    batch.message(kind, flags, |out| {
        out.string(1, b"t");
        out.string(2, b"s");
        out.nested(3, fill);
    });
}

fn key(out: &mut AttributeWriter, byte: u8) {
    out.nested(1, |out| out.bytes(1, &[byte]));
}

fn current(world: &World) -> &Set {
    world.ruleset.table(0).unwrap().set(0).unwrap()
}

fn contains(world: &World, byte: u8) -> bool {
    let key = Value::new(&[byte]).unwrap();
    current(world).get(&key, world.machine.now()).is_some()
}

#[test]
fn a_failed_batch_cannot_renew_an_interval() {
    let mut world = World::new();
    let mut batch = timed(flag::INTERVAL, 1);
    elements(&mut batch, 12, flags::CREATE, |out| {
        out.nested(1, |out| key(out, 10))
    });
    world.load(&batch.end());
    let renewal = || {
        let mut batch = Batch::new(family::IPV4);
        elements(&mut batch, 12, flags::CREATE, |out| {
            out.nested(1, |out| {
                key(out, 10);
                out.be64(4, 1000);
            });
        });
        batch
    };
    let failed = renewal().rule("missing", &[]).end();
    assert_eq!(world.run(&failed)[0].error, Some(Errno::ENOENT));
    world.machine.wait(Duration::from_secs(2));
    assert!(contains(&world, 10));
    world.load(&renewal().end());
    world.machine.wait(Duration::from_secs(2));
    assert!(!contains(&world, 10));
}

#[test]
fn expired_intervals_make_room_for_both_ends() {
    let mut world = World::new();
    world.limits.memory = 512 + 1024 + 2 * 320;
    let add = |batch: &mut Batch, start| {
        elements(batch, 12, flags::CREATE | flags::EXCL, |out| {
            out.nested(1, |out| key(out, start));
            out.nested(1, |out| {
                key(out, 20);
                out.be32(3, element::END);
            });
        });
    };
    let mut batch = timed(flag::INTERVAL, 1);
    add(&mut batch, 10);
    world.load(&batch.end());
    for start in [10, 11] {
        world.machine.wait(Duration::from_secs(6));
        let mut batch = Batch::new(family::IPV4);
        add(&mut batch, start);
        world.load(&batch.end());
        assert_eq!(current(&world).len(), 2);
        assert!(contains(&world, start));
        assert!(!contains(&world, 20));
    }
}

#[test]
fn a_sweep_frees_the_catch_all() {
    let mut world = World::new();
    let mut batch = timed(0, 1);
    elements(&mut batch, 12, flags::CREATE, |out| {
        out.nested(1, |out| out.be32(3, element::CATCH_ALL));
    });
    world.load(&batch.end());
    assert!(contains(&world, 1));
    world.machine.wait(Duration::from_secs(6));
    world.ruleset.sweep(world.machine.now());
    assert!(current(&world).is_empty());
}

fn change(batch: &mut Batch, kind: u16, byte: u8) {
    elements(batch, kind, flags::CREATE, |out| {
        out.nested(1, |out| key(out, byte))
    });
}

/// The keys from 1 to 9 that a packet finds, with how long each stays, and
/// those that a dump shows.
fn seen(set: &Set, now: Instant) -> (Vec<(u8, u64)>, Vec<u8>) {
    let found = (1..10).filter_map(|byte| {
        let found = set.get(&Value::new(&[byte]).unwrap(), now)?;
        Some((byte, found.timeout.load(Relaxed) / 1_000_000))
    });
    let mut dumped: Vec<u8> = set.all().map(|one| one.key.as_slice()[0]).collect();
    dumped.sort_unstable();
    (found.collect(), dumped)
}

fn of(ruleset: &Ruleset) -> &Set {
    ruleset.table(0).unwrap().set(0).unwrap()
}

#[test]
fn a_ruleset_keeps_its_elements_until_no_packet_goes_through_it() {
    const NEW: u16 = 12;
    const DELETE: u16 = 14;
    let mut world = World::new();
    let mut batch = timed(flag::EVAL, 8);
    for byte in [1, 2, 3] {
        change(&mut batch, NEW, byte);
    }
    world.load(&batch.end());
    let now = world.machine.now();
    let mut batch = Batch::new(family::IPV4);
    // One goes, one comes, one comes back and one gets another time.
    change(&mut batch, DELETE, 1);
    change(&mut batch, NEW, 4);
    change(&mut batch, DELETE, 2);
    for byte in [2, 3] {
        elements(&mut batch, NEW, flags::CREATE, |out| {
            out.nested(1, |out| {
                key(out, byte);
                out.be64(4, 1000);
            });
        });
    }
    let (old, leaving, _) = world.begin(&batch.end());
    let before = (vec![(1, 5000), (2, 5000), (3, 5000)], vec![1, 2, 3]);
    let after = (vec![(2, 1000), (3, 1000), (4, 5000)], vec![2, 3, 4]);
    assert_eq!(seen(of(&old), now), before);
    assert_eq!(seen(current(&world), now), after);

    // A packet at the old rules adds what the new ones have, and at the new
    // ones what they have no more.
    let Elements::Live(first) = &of(&old).elements else {
        panic!("a fixed set");
    };
    let Elements::Live(second) = &current(&world).elements else {
        panic!("a fixed set");
    };
    let add = |view: &View, byte| {
        let key = Value::new(&[byte]).unwrap();
        let made = view.get_or_add(&key, now, 16, &world.machine, || {
            Arc::new(Element::new(key))
        });
        made.unwrap().1
    };
    assert!(add(first, 4));
    assert!(!add(second, 1));
    assert!(!add(first, 5));
    let after = (
        vec![(1, 0), (2, 1000), (3, 1000), (4, 5000), (5, 0)],
        vec![1, 2, 3, 4, 5],
    );
    assert_eq!(seen(of(&world.ruleset), now), after);
    assert_eq!(second.len(), 8);
    leaving.leave();
    assert_eq!(seen(current(&world), now), after);
    assert_eq!(second.len(), 5);
    assert_eq!(seen(of(&old), now).1, [1, 5]);
}

#[test]
fn a_set_changes_its_catch_all_for_new_packets_only() {
    let mut world = World::new();
    let catch_all = |batch: &mut Batch, kind, time: u64| {
        elements(batch, kind, flags::CREATE, |out| {
            out.nested(1, |out| {
                out.be32(3, element::CATCH_ALL);
                out.be64(4, time);
            });
        });
    };
    let mut batch = timed(0, 4);
    catch_all(&mut batch, 12, 1000);
    world.load(&batch.end());
    let now = world.machine.now();
    let time = |set: &Set| {
        let found = set.get(&Value::new(&[1]).unwrap(), now);
        found.map(|found| found.timeout.load(Relaxed) / 1_000_000)
    };
    for (kind, before, after) in [(12, Some(1000), Some(2000)), (14, Some(2000), None)] {
        let mut batch = Batch::new(family::IPV4);
        catch_all(&mut batch, kind, 2000);
        let (old, leaving, _) = world.begin(&batch.end());
        assert_eq!((time(of(&old)), time(current(&world))), (before, after));
        leaving.leave();
        assert_eq!((time(of(&old)), time(current(&world))), (None, after));
        assert_eq!(current(&world).len(), usize::from(after.is_some()));
    }
}

#[test]
fn a_flush_skips_expired_and_deleted_elements() {
    for expired in [true, false] {
        let mut world = World::new();
        let mut batch = timed(0, 2);
        change(&mut batch, 12, 1);
        world.load(&batch.end());
        let mut batch = Batch::new(family::IPV4);
        if expired {
            world.machine.wait(Duration::from_secs(6));
        } else {
            change(&mut batch, 14, 1);
        }
        change(&mut batch, 12, 2);
        batch.message(14, 0, |out| {
            out.string(1, b"t");
            out.string(2, b"s");
        });
        world.load(&batch.end());
        assert!(current(&world).is_empty());
    }
}

#[test]
fn deleting_an_element_makes_room_in_the_same_batch() {
    let mut world = World::new();
    let mut batch = timed(0, 1);
    change(&mut batch, 12, 1);
    world.load(&batch.end());
    let mut batch = Batch::new(family::IPV4);
    change(&mut batch, 14, 1);
    change(&mut batch, 12, 2);
    change(&mut batch, 14, 2);
    change(&mut batch, 12, 3);
    world.load(&batch.end());
    assert_eq!(current(&world).len(), 1);
    assert!(contains(&world, 3));
    let mut batch = Batch::new(family::IPV4);
    change(&mut batch, 12, 4);
    assert_eq!(world.run(&batch.end())[0].error, Some(Errno::ENFILE));
}

#[test]
fn dynset_uses_the_set_timeout_for_zero() {
    use common::{datagram, expression, hook, load, udp, ACCEPT, INSIDE, OUTSIDE};
    for operation in [0, 1] {
        let mut world = World::new();
        let mut batch = timed(flag::EVAL, 1);
        let update = expression("dynset", |out| {
            out.string(1, b"s");
            out.be32(3, operation);
            out.be32(4, 1);
            out.be64(6, 0);
        });
        batch
            .base("f", "filter", (hook::FORWARD, 0), ACCEPT)
            .rule("f", &[load(1, &[1]), update]);
        world.load(&batch.end());
        let mut packet = datagram(udp(
            ([10, 0, 0, 5].into(), 1000),
            ([192, 0, 2, 1].into(), 53),
            b"?",
        ));
        world.forward(&mut packet, &INSIDE, &OUTSIDE);
        world.machine.wait(Duration::from_secs(3));
        world.forward(&mut packet, &INSIDE, &OUTSIDE);
        world.machine.wait(Duration::from_secs(3));
        assert_eq!(contains(&world, 1), operation == 1);
        world.machine.wait(Duration::from_secs(3));
        assert!(!contains(&world, 1));
    }
}

#[test]
fn the_first_timed_element_starts_the_sweep() {
    use common::{datagram, expression, hook, load, udp, ACCEPT, INSIDE, OUTSIDE};
    for bits in [0, flag::TIMEOUT] {
        let mut world = World::new();
        let mut batch = Batch::new(family::IPV4);
        set(&mut batch, bits | flag::EVAL, |_| {});
        let update = expression("dynset", |out| {
            out.string(1, b"s");
            out.be32(3, 1);
            out.be32(4, 1);
            if bits != 0 {
                out.be64(6, 3000);
            }
        });
        batch
            .base("f", "filter", (hook::FORWARD, 0), ACCEPT)
            .rule("f", &[load(1, &[1]), update.clone()])
            .rule("f", &[load(1, &[2]), update]);
        world.load(&batch.end());
        assert!(!world.ruleset.is_timed());
        let is_timed = bits != 0;
        for round in 1..=2 {
            for _ in 0..2 {
                let mut packet = datagram(udp(
                    ([10, 0, 0, 5].into(), 1000),
                    ([192, 0, 2, 1].into(), 53),
                    b"?",
                ));
                world.forward(&mut packet, &INSIDE, &OUTSIDE);
            }
            assert_eq!(current(&world).count(), 2);
            assert_eq!(world.ruleset.is_timed(), is_timed);
            let sweeps = if is_timed { round } else { 0 };
            assert_eq!(world.machine.sweeps.get(), sweeps);
            world.machine.wait(Duration::from_secs(4));
            world.ruleset.sweep(world.machine.now());
            assert!(!world.ruleset.is_timed());
        }
    }
}

#[test]
fn elements_of_a_batch_are_known_to_time_out() {
    let mut world = World::new();
    let mut batch = timed(0, 4);
    elements(&mut batch, 12, flags::CREATE, |out| {
        out.nested(1, |out| {
            key(out, 1);
            out.be64(4, 0);
        });
    });
    world.load(&batch.end());
    assert!(!world.ruleset.is_timed());
    for catch_all in [false, true] {
        for kind in [12, 14] {
            let mut batch = Batch::new(family::IPV4);
            elements(&mut batch, kind, flags::CREATE, |out| {
                out.nested(1, |out| match catch_all {
                    true => out.be32(3, element::CATCH_ALL),
                    false => key(out, 2),
                });
            });
            world.load(&batch.end());
            assert_eq!(world.ruleset.is_timed(), kind == 12);
        }
    }
}

#[test]
fn an_update_moves_the_end_of_an_element() {
    use common::{datagram, expression, hook, load, udp, ACCEPT, INSIDE, OUTSIDE};
    let mut world = World::new();
    let mut batch = Batch::new(family::IPV4);
    set(&mut batch, flag::TIMEOUT | flag::EVAL, |_| {});
    elements(&mut batch, 12, flags::CREATE, |out| {
        out.nested(1, |out| key(out, 1));
        out.nested(1, |out| {
            key(out, 2);
            out.be64(4, 1000);
        });
    });
    batch.base("f", "filter", (hook::FORWARD, 0), ACCEPT);
    for byte in [1, 2] {
        let update = expression("dynset", |out| {
            out.string(1, b"s");
            out.be32(3, 1);
            out.be32(4, 1);
            out.be64(6, 3000);
        });
        batch.rule("f", &[load(1, &[byte]), update]);
    }
    world.load(&batch.end());
    let mut packet = datagram(udp(
        ([10, 0, 0, 5].into(), 1000),
        ([192, 0, 2, 1].into(), 53),
        b"?",
    ));
    world.forward(&mut packet, &INSIDE, &OUTSIDE);
    world.machine.wait(Duration::from_secs(2));
    assert!(contains(&world, 1) && contains(&world, 2));
    world.machine.wait(Duration::from_secs(2));
    // One that was added for good stays so.
    assert!(contains(&world, 1) && !contains(&world, 2));
}

/// Puts byte 1 in the live map `s` or takes it out: a jump to chain `to`, or
/// the counter `to` if `object`.
fn lead(batch: &mut Batch, kind: u16, to: &str, object: bool) {
    elements(batch, kind, flags::CREATE, |out| {
        out.nested(1, |out| {
            key(out, 1);
            if object {
                out.string(9, to.as_bytes());
            } else {
                out.nested(2, |out| {
                    out.nested(2, |out| {
                        const JUMP: i32 = -3;
                        out.be32(1, JUMP as u32);
                        out.string(2, to.as_bytes());
                    })
                });
            }
        })
    });
}

fn delete(batch: &mut Batch, name: &str, object: bool) {
    batch.message(if object { 20 } else { 5 }, 0, |out| {
        out.string(1, b"t");
        if object {
            out.string(2, name.as_bytes());
            out.be32(3, 1);
        } else {
            out.string(3, name.as_bytes());
        }
    });
}

/// A table with chains or counters `a` and `b`, and a map with timeouts that
/// leads to them.
fn led(object: bool) -> World {
    let mut world = World::new();
    let mut batch = Batch::new(family::IPV4);
    batch.table();
    for name in ["a", "b"] {
        if object {
            batch.message(18, flags::CREATE, |out| {
                out.string(1, b"t");
                out.string(2, name.as_bytes());
                out.be32(3, 1);
                out.nested(4, |_| {});
            });
        } else {
            batch.chain(name);
        }
    }
    let of = if object { flag::OBJECT } else { flag::MAP };
    set(&mut batch, of | flag::TIMEOUT, |out| {
        if object {
            out.be32(15, 1);
        } else {
            out.be32(6, 0xffff_ff00);
            out.be32(7, 16);
        }
    });
    world.load(&batch.end());
    world
}

#[test]
fn what_a_new_element_names_is_in_use() {
    for object in [false, true] {
        let mut world = led(object);
        let mut batch = Batch::new(family::IPV4);
        lead(&mut batch, 12, "a", object);
        delete(&mut batch, "a", object);
        let acks = world.run(&batch.end());
        let errors: Vec<_> = acks.iter().filter_map(|ack| ack.error).collect();
        assert_eq!(errors, [Errno::EBUSY], "of an object: {object}");
        assert!(current(&world).is_empty());
    }
}

#[test]
fn what_only_a_deleted_element_names_is_free() {
    for object in [false, true] {
        let mut world = led(object);
        let mut batch = Batch::new(family::IPV4);
        lead(&mut batch, 12, "a", object);
        world.load(&batch.end());
        let mut batch = Batch::new(family::IPV4);
        delete(&mut batch, "a", object);
        let acks = world.run(&batch.end());
        assert_eq!(acks[0].error, Some(Errno::EBUSY), "of an object: {object}");
        let mut batch = Batch::new(family::IPV4);
        lead(&mut batch, 14, "a", object);
        delete(&mut batch, "a", object);
        world.load(&batch.end());
        assert!(current(&world).is_empty());
    }
}

#[test]
fn only_one_rule_can_bind_an_anonymous_object_map() {
    let mut world = World::new();
    let mut batch = Batch::new(family::IPV4);
    set(&mut batch, flag::ANONYMOUS | flag::OBJECT, |out| {
        out.be32(15, 1)
    });
    let object = common::expression("objref", |out| {
        out.be32(3, 1);
        out.be32(5, 1);
    });
    let rule = [common::load(1, &[1]), object];
    batch.chain("c").rule("c", &rule).rule("c", &rule);
    assert_eq!(
        world.run(&batch.end()).first().and_then(|ack| ack.error),
        Some(Errno::EBUSY)
    );
}

#[test]
fn connection_limits_in_sets_start_tracking() {
    let limit = common::expression("connlimit", |out| out.be32(1, 1));
    for bits in [0, flag::TIMEOUT] {
        for template in [true, false] {
            let mut world = World::new();
            let mut batch = Batch::new(family::IPV4);
            set(&mut batch, bits, |out| {
                if template {
                    out.bytes(17, &limit);
                }
            });
            let lookup = common::expression("lookup", |out| {
                out.string(1, b"s");
                out.be32(2, 1);
            });
            batch.chain("c").rule("c", &[common::load(1, &[1]), lookup]);
            world.load(&batch.end());
            let mut batch = Batch::new(family::IPV4);
            elements(&mut batch, 12, flags::CREATE, |out| {
                out.nested(1, |out| {
                    key(out, 1);
                    if !template {
                        out.bytes(7, &limit);
                    }
                });
            });
            world.load(&batch.end());
            assert!(world.ruleset.hooks.tracks());
        }
    }
}
