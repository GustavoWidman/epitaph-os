//! Sets that change with packets, batches and time.

mod common;

use std::time::Duration;

use abi::Errno;
use common::{Batch, World};
use filter::{
    context::{family, Host},
    data::Value,
    set::{element, flag, Set},
    wire::Put,
};
use net::netlink::{flags, AttributeWriter};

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
