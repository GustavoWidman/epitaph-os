//! Sets and batches as large as blocklists are, and what keeps them from
//! taking all memory or time.

mod common;

use abi::Errno;
use common::{packet, payload, verdict, Batch, World, ACCEPT, DROP, INSIDE, JUMP, OUTSIDE};
use filter::{context::family, hooks::Outcome, ruleset::Limits, set::flag, wire::Put};

const CREATE: u16 = 0x400;
const NEW_SET: u16 = 9;
const NEW_ELEMENTS: u16 = 12;
const DELETE_ELEMENTS: u16 = 14;
const IPV4: u8 = family::IPV4;

/// The first key and the last one, if it has many.
type Element = (Vec<u8>, Option<Vec<u8>>);

/// SplitMix64.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: u32) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = self.0;
        word = (word ^ word >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ word >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((word ^ word >> 31) % u64::from(limit)) as u32
    }
}

fn add_set(batch: &mut Batch, flags: u32, fields: &[u32], size: u32) {
    batch.message(NEW_SET, CREATE, |out| {
        out.string(1, b"t");
        out.string(2, b"s");
        out.be32(3, flags);
        out.be32(5, fields.iter().sum());
        out.be32(10, 1);
        out.nested(9, |out| {
            if size != 0 {
                out.be32(1, size);
            }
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

fn change(batch: &mut Batch, kind: u16, elements: &[Element]) {
    for some in elements.chunks(500) {
        batch.message(kind, CREATE, |out| {
            out.string(1, b"t");
            out.string(2, b"s");
            out.nested(3, |out| {
                for (key, end) in some {
                    out.nested(1, |out| {
                        out.nested(1, |out| out.bytes(1, key));
                        if let Some(end) = end {
                            out.nested(10, |out| out.bytes(1, end));
                        }
                    });
                }
            });
        });
    }
}

fn changed(world: &mut World, kind: u16, elements: &[Element]) -> Option<Errno> {
    let mut batch = Batch::new(IPV4);
    change(&mut batch, kind, elements);
    let acks = world.run(&batch.end());
    acks.iter().find_map(|ack| ack.error)
}

fn with_set(flags: u32, fields: &[u32], size: u32) -> World {
    let mut world = World::new();
    let mut batch = Batch::new(IPV4);
    batch.table();
    add_set(&mut batch, flags, fields, size);
    world.load(&batch.end());
    world
}

/// An element for what is from `first` to `last` in each field.
fn of_box(first: &[u32], last: &[u32]) -> Element {
    let key = |fields: &[u32]| {
        fields
            .iter()
            .flat_map(|field| field.to_be_bytes())
            .collect()
    };
    (key(first), Some(key(last)))
}

#[test]
fn boxes_are_refused_when_they_overlap() {
    let mut random = Random(1);
    let mut world = with_set(flag::INTERVAL | flag::CONCAT, &[4, 4], 0);
    let mut there: Vec<[[u32; 2]; 2]> = Vec::new();
    let mut refused = 0;
    for _ in 0..4000 {
        if random.below(3) == 0 && !there.is_empty() {
            let at = random.below(there.len() as u32) as usize;
            let [first, last] = there.swap_remove(at);
            let gone = changed(&mut world, DELETE_ELEMENTS, &[of_box(&first, &last)]);
            assert_eq!(gone, None);
            continue;
        }
        let first = [random.below(200), random.below(200)];
        let last = first.map(|first| first + random.below(12));
        // Linux looks whether one of two corners is in another box.
        let taken = there.iter().any(|[from, to]| {
            [first, last]
                .iter()
                .any(|corner| (0..2).all(|at| (from[at]..=to[at]).contains(&corner[at])))
        });
        let result = changed(&mut world, NEW_ELEMENTS, &[of_box(&first, &last)]);
        let same = there.contains(&[first, last]);
        match taken && !same {
            true => assert_eq!(result, Some(Errno::EEXIST), "{first:?} to {last:?}"),
            false => assert_eq!(result, None, "{first:?} to {last:?}"),
        }
        refused += u32::from(taken);
        if !taken {
            there.push([first, last]);
        }
    }
    assert!(refused > 100 && there.len() > 100);
}

#[test]
fn large_sets_load() {
    const COUNT: u32 = 20_000;
    let key = |at: u32| (at * 4).to_be_bytes().to_vec();
    for flags in [0, flag::TIMEOUT] {
        let mut world = with_set(flags, &[4], COUNT);
        let all: Vec<_> = (0..COUNT).map(|at| (key(at), None)).collect();
        assert_eq!(changed(&mut world, NEW_ELEMENTS, &all), None);
        let more = changed(&mut world, NEW_ELEMENTS, &[(key(COUNT), None)]);
        assert_eq!(more, Some(Errno::ENFILE));
        assert_eq!(changed(&mut world, DELETE_ELEMENTS, &all), None);
        assert_eq!(changed(&mut world, NEW_ELEMENTS, &all), None);
    }
    let mut world = with_set(flag::INTERVAL | flag::CONCAT, &[4, 4], COUNT);
    let all: Vec<_> = (0..COUNT)
        .map(|at| of_box(&[at * 4, 80], &[at * 4 + 2, 90]))
        .collect();
    assert_eq!(changed(&mut world, NEW_ELEMENTS, &all), None);
}

#[test]
fn elements_that_time_out_count_for_the_limit() {
    const COUNT: u32 = 1000;
    let mut world = with_set(flag::TIMEOUT, &[4], 0);
    world.limits = Limits { memory: 512 << 10 };
    let all = |from: u32| -> Vec<Element> {
        (from..from + COUNT)
            .map(|at| (at.to_be_bytes().to_vec(), None))
            .collect()
    };
    assert_eq!(changed(&mut world, NEW_ELEMENTS, &all(0)), None);
    let more = changed(&mut world, NEW_ELEMENTS, &all(COUNT));
    assert_eq!(more, Some(Errno::ENOMEM));
    // What went makes room, however often.
    for _ in 0..5 {
        assert_eq!(changed(&mut world, DELETE_ELEMENTS, &all(0)), None);
        assert_eq!(changed(&mut world, NEW_ELEMENTS, &all(0)), None);
    }
}

/// Of many messages that work one by one, the one is blamed that closes a
/// circle, and all after it.
#[test]
fn the_message_to_blame_is_found() {
    const AROUND: usize = 3000;
    let mut batch = Batch::new(family::INET);
    batch
        .table()
        .base("f", "filter", (2, 0), ACCEPT)
        .chain("a")
        .chain("b")
        .rule("f", &[verdict(JUMP, Some("a"))])
        .rule("a", &[verdict(JUMP, Some("b"))]);
    for _ in 0..AROUND {
        batch.rule("f", &[payload(2, 2, 2)]);
    }
    batch.rule("b", &[verdict(JUMP, Some("a"))]);
    for _ in 0..AROUND {
        batch.rule("f", &[payload(2, 2, 2)]);
    }
    let mut world = World::new();
    let acks = world.run(&batch.end());
    assert_eq!(acks.len(), 1 + AROUND);
    assert!(acks.iter().all(|ack| ack.error == Some(Errno::EMLINK)));
    assert!(world.ruleset.is_empty());
}

/// Packets fill a set up to its size, and then what they add goes nowhere.
#[test]
fn packets_add_no_more_than_fits() {
    let mut world = with_set(flag::EVAL, &[4], 5);
    let dynset = common::expression("dynset", |out| {
        out.string(1, b"s");
        out.be32(3, 0);
        out.be32(4, 1);
    });
    let mut batch = Batch::new(IPV4);
    batch
        .base("f", "filter", (2, 0), DROP)
        .rule("f", &[payload(1, 12, 4), dynset, verdict(ACCEPT, None)]);
    world.load(&batch.end());
    let passed = (1..10u8).filter(|&last| {
        let (src, dst) = ([10, 0, 0, last].into(), [10, 0, 1, 1].into());
        let mut datagram = common::datagram(packet(src, dst, 17, &[0; 8], 6));
        let fate = world.forward(&mut datagram, &INSIDE, &OUTSIDE);
        fate == Outcome::Accept
    });
    assert_eq!(passed.count(), 5);
}

#[test]
fn a_batch_without_room_changes_nothing() {
    type Kind<'a> = (u32, &'a [u32], &'a dyn Fn(u32) -> Element);
    let element = |n: u32| (n.to_be_bytes().to_vec(), None);
    let boxed = |n: u32| of_box(&[2 * n, 0], &[2 * n, 9]);
    let kinds: [Kind; 3] = [
        (0, &[4], &element),
        (flag::EVAL, &[4], &element),
        (flag::INTERVAL | flag::CONCAT, &[4, 4], &boxed),
    ];
    for (flags, fields, element) in kinds {
        let mut world = with_set(flags, fields, 4000);
        let some: Vec<Element> = (0..1000).map(element).collect();
        let more: Vec<Element> = (1000..2000).map(element).collect();
        assert_eq!(changed(&mut world, NEW_ELEMENTS, &some), None);
        // Some come, one comes, and all go, which somebody hears of.
        let mut flush = Batch::new(IPV4);
        flush.message(DELETE_ELEMENTS, 0, |out| {
            out.string(1, b"t");
            out.string(2, b"s");
        });
        let flush = flush.end();
        let mut batches = [(&more[..], 2000), (&[element(2000)][..], 2001)]
            .map(|(some, count)| {
                let mut batch = Batch::new(IPV4);
                change(&mut batch, NEW_ELEMENTS, some);
                (batch.end(), count)
            })
            .to_vec();
        batches.push((flush, 0));
        for (batch, wanted) in batches {
            let count = |world: &World| world.ruleset.table(0).unwrap().set(0).unwrap().len();
            let (before, mut room, mut refused) = (count(&world), 0, 0);
            loop {
                world.machine.room.set(room);
                let acks = world.run(&batch);
                let Some(errno) = acks.iter().find_map(|ack| ack.error) else {
                    break;
                };
                assert_eq!((errno, count(&world)), (Errno::ENOMEM, before));
                refused += 1;
                room = 128 << refused;
            }
            assert!(refused > 0, "there was room");
            assert_eq!(count(&world), wanted);
        }
    }
}
