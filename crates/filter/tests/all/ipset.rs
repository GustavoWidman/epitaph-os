//! ipset's protocol, and the references that rules take to live sets.

use crate::common;

use common::{
    datagram, extension, hook, ipset, ipset_addr, udp, verdict, Batch, World, ACCEPT, DROP, INSIDE,
    OUTSIDE,
};
use filter::{
    context::Host,
    hooks::Outcome,
    ipset::Reply,
    wire::{Attrs, Generic, Put},
};
use net::netlink::{flags, messages, Writer};
use std::time::Duration;

fn status(reply: Reply) -> i32 {
    match reply {
        Reply::Done => 0,
        Reply::Error(data) => i32::from_ne_bytes(data[16..20].try_into().unwrap()),
        _ => panic!("expected NLMSG_ERROR or success"),
    }
}

fn create(world: &World, name: &[u8], kind: &[u8], flags: u32) {
    let request = ipset(2, 7, name, |o| {
        o.string(3, kind);
        o.u8(4, 0);
        o.u8(5, 2);
        o.nested(0x8007, |d| d.be32(0x4008, flags));
    });
    assert_eq!(status(world.ipset(&request)), 0);
}

fn ip(world: &World, cmd: u8, name: &[u8], addr: u32) -> i32 {
    status(world.ipset(&ipset(cmd, 7, name, |o| {
        o.nested(0x8007, |d| ipset_addr(d, 1, addr))
    })))
}

#[test]
fn dumped_headers_and_socket_indices() {
    let world = World::new();
    create(&world, b"one", b"hash:ip", 0);
    create(&world, b"two", b"hash:ip", 0);
    let mut option = [0; 44];
    option[0] = 8;
    option[4] = 6;
    option[12..15].copy_from_slice(b"two");
    world.machine.ipsets.sockopt(&mut option).unwrap();
    assert_eq!(option[8], 2);
    assert_eq!(option[12], 1);
    for n in 1..=2000 {
        assert_eq!(ip(&world, 9, b"two", n), 0);
    }
    for proto in [6, 7] {
        let Reply::Dump(mut dump) = world.ipset(&ipset(8, proto, b"two", |_| {})) else {
            panic!()
        };
        let swap = ipset(6, 7, b"one", |o| o.string(3, b"two"));
        assert_eq!(status(world.ipset(&swap)), -(abi::Errno::EBUSY as i32));
        let mut addresses = Vec::new();
        loop {
            let mut writer = Writer::new(1024);
            let end = dump.fill(&mut writer);
            for message in messages(&writer.into_bytes()) {
                let (_, data) = message.parse::<Generic>().unwrap();
                let a = Attrs::new(data);
                assert_eq!(a.u8(1).unwrap(), Some(proto));
                assert_eq!(a.has(7), addresses.is_empty());
                assert_eq!(a.has(11), addresses.is_empty() && proto == 7);
                for (_, d) in a.nested(8).unwrap().iter() {
                    addresses.push(Attrs::new(d).nested(1).unwrap().need32(1).unwrap());
                }
            }
            if end {
                break;
            }
        }
        addresses.sort();
        assert_eq!(addresses, (1..=2000).collect::<Vec<_>>());
    }
    assert_eq!(
        status(world.ipset(&ipset(5, 7, b"two", |o| o.string(3, b"new")))),
        0
    );
    option[0] = 7;
    option[8] = 1;
    world.machine.ipsets.sockopt(&mut option[..40]).unwrap();
    assert_eq!(&option[8..12], b"new\0");
    let Reply::Message(data) = world.ipset(&ipset(14, 7, b"new", |_| {})) else {
        panic!()
    };
    assert_eq!(Attrs::new(&data[20..]).be16(11).unwrap(), Some(1));
    let Reply::Message(data) = world.ipset(&ipset(15, 7, b"", |o| o.be16(0x400b, 1))) else {
        panic!()
    };
    assert_eq!(
        Attrs::new(&data[20..]).string(2, 32).unwrap(),
        Some(&b"new"[..])
    );
}

#[test]
fn restore_points_at_the_first_bad_line() {
    let world = World::new();
    create(&world, b"s", b"hash:ip", 0);
    let req = ipset(9, 7, b"s", |o| {
        o.be32(0x4009, 15);
        o.nested(0x8008, |adt| {
            for (line, addr) in [(15, 1), (17, 1), (18, 2)] {
                adt.nested(0x8007, |d| {
                    ipset_addr(d, 1, addr);
                    d.be32(0x4009, line);
                });
            }
        });
    });
    let Reply::Error(error) = world.ipset(&req) else {
        panic!()
    };
    assert_eq!(Attrs::new(&error[40..]).need32(9).unwrap(), 17);
    assert_eq!(status(Reply::Error(error)), -4103);
    assert_eq!(ip(&world, 11, b"s", 1), 0);
    assert_eq!(ip(&world, 11, b"s", 2), -4103);
}

#[test]
fn network_exceptions_and_expiry() {
    let world = World::new();
    let req = ipset(2, 7, b"n", |o| {
        o.string(3, b"hash:net");
        o.u8(4, 7);
        o.u8(5, 2);
        o.nested(0x8007, |d| d.be32(0x4006, 0));
    });
    assert_eq!(status(world.ipset(&req)), 0);
    for (bits, flags, seconds) in [(8, 0, 0), (24, 4, 5)] {
        let req = ipset(9, 7, b"n", |o| {
            o.nested(0x8007, |d| {
                ipset_addr(d, 1, 0x0a000011);
                d.u8(3, bits);
                d.be32(0x4008, flags);
                d.be32(0x4006, seconds);
            })
        });
        assert_eq!(status(world.ipset(&req)), 0);
    }
    let absent = ipset(11, 7, b"n", |o| {
        o.nested(0x8007, |d| {
            ipset_addr(d, 1, 0x0a010000);
            d.u8(3, 16);
        })
    });
    assert_eq!(status(world.ipset(&absent)), -4103);
    assert_eq!(ip(&world, 11, b"n", 0x0a000012), -4103);
    assert_eq!(ip(&world, 11, b"n", 0x0aff0012), 0);
    world.machine.wait(Duration::from_secs(6));
    assert_eq!(ip(&world, 11, b"n", 0x0a000012), 0);
}

/// Makes a set whose elements stay unless they say how long.
fn create_timed(world: &World, name: &[u8]) {
    let req = ipset(2, 7, name, |o| {
        o.string(3, b"hash:ip");
        o.u8(4, 0);
        o.u8(5, 2);
        o.nested(0x8007, |d| d.be32(0x4006, 0));
    });
    assert_eq!(status(world.ipset(&req)), 0);
}

/// Adds an address that goes after so many seconds, or stays with none.
fn ip_for(world: &World, name: &[u8], addr: u32, seconds: u32) {
    let mut req = ipset(9, 7, name, |o| {
        o.nested(0x8007, |d| {
            ipset_addr(d, 1, addr);
            d.be32(0x4006, seconds);
        })
    });
    // Without `NLM_F_EXCL` it takes the place of the one there is.
    req[6..8].copy_from_slice(&flags::REQUEST.to_ne_bytes());
    assert_eq!(status(world.ipset(&req)), 0);
}

#[test]
fn only_elements_that_time_out_need_a_sweep() {
    let world = World::new();
    let timed = || world.machine.ipsets.timed() != 0;
    create_timed(&world, b"a");
    create_timed(&world, b"b");
    ip_for(&world, b"a", 1, 0);
    assert!(!timed());
    ip_for(&world, b"a", 2, 5);
    assert!(timed());
    // The same one again, but for good.
    ip_for(&world, b"a", 2, 0);
    assert!(!timed());
    ip_for(&world, b"a", 2, 5);
    ip_for(&world, b"b", 2, 9);
    assert_eq!(ip(&world, 10, b"a", 2), 0);
    assert!(timed());
    world.machine.wait(Duration::from_secs(10));
    for turn in 0..16 {
        world.machine.ipsets.sweep(world.machine.now(), turn);
    }
    assert!(!timed());
    ip_for(&world, b"b", 3, 9);
    assert!(timed());
    let destroy = ipset(3, 7, b"b", |_| {});
    assert_eq!(status(world.ipset(&destroy)), 0);
    assert!(!timed());
    assert_eq!(world.machine.sweeps.get(), 0);
}

#[test]
fn a_member_of_a_list_may_time_out() {
    let world = World::new();
    create(&world, b"s", b"hash:ip", 0);
    let list = ipset(2, 7, b"all", |o| {
        o.string(3, b"list:set");
        o.u8(4, 3);
        o.u8(5, 0);
        o.nested(0x8007, |d| d.be32(0x4006, 0));
    });
    assert_eq!(status(world.ipset(&list)), 0);
    // The later ones take the place of the one before.
    for seconds in [0, 5, 7, 0, 5] {
        let mut request = ipset(9, 7, b"all", |o| {
            o.nested(0x8007, |d| {
                d.string(18, b"s");
                d.be32(0x4006, seconds);
            })
        });
        request[6..8].copy_from_slice(&flags::REQUEST.to_ne_bytes());
        assert_eq!(status(world.ipset(&request)), 0);
        assert_eq!(world.machine.ipsets.timed(), usize::from(seconds != 0));
    }
    world.machine.wait(Duration::from_secs(6));
    for turn in 0..16 {
        world.machine.ipsets.sweep(world.machine.now(), turn);
    }
    assert_eq!(world.machine.ipsets.timed(), 0);
}

#[test]
fn the_first_address_that_a_rule_adds_starts_the_sweep() {
    for (seconds, sweeps) in [(0u32, 0), (5, 1)] {
        let mut world = World::new();
        create_timed(&world, b"s");
        // Adds the source to the first set, and takes nothing out.
        let mut info = [0, 0, 1, 2, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        info[12..].copy_from_slice(&seconds.to_ne_bytes());
        world.load(
            &Batch::new(2)
                .table()
                .base("f", "filter", (hook::FORWARD, 0), ACCEPT)
                .rule("f", &[extension("target", "SET", 2, &info)])
                .end(),
        );
        for _ in 0..2 {
            assert_eq!(fate(&world), Outcome::Accept);
        }
        assert_eq!(ip(&world, 11, b"s", 0x0a000005), 0);
        assert_eq!(world.machine.ipsets.timed(), usize::from(seconds != 0));
        assert_eq!(world.machine.sweeps.get(), sweeps);
    }
}

fn fate(world: &World) -> Outcome {
    let mut packet = datagram(udp(
        ([10, 0, 0, 5].into(), 1000),
        ([192, 0, 2, 5].into(), 2000),
        b"hello",
    ));
    world.forward(&mut packet, &INSIDE, &OUTSIDE)
}

#[test]
fn revisions_follow_a_swap_and_invalidate_cached_hits_and_misses() {
    for revision in 0..=4 {
        let mut world = World::new();
        create(&world, b"s", b"hash:ip", 0);
        create(&world, b"t", b"hash:ip", 0);
        let mut info = vec![0; [32, 8, 8, 48, 48][revision as usize]];
        if revision == 0 {
            info[4] = 1;
        } else {
            info[2] = 1;
            info[3] = 2;
        }
        world.load(
            &Batch::new(2)
                .table()
                .base("f", "filter", (hook::FORWARD, 0), DROP)
                .rule(
                    "f",
                    &[
                        extension("match", "set", revision, &info),
                        verdict(ACCEPT, None),
                    ],
                )
                .end(),
        );
        assert_eq!(fate(&world), Outcome::Drop);
        assert_eq!(status(world.ipset(&ipset(3, 7, b"s", |_| {}))), -4100);
        assert_eq!(ip(&world, 9, b"s", 0x0a000005), 0);
        assert_eq!(fate(&world), Outcome::Accept);
        assert_eq!(ip(&world, 10, b"s", 0x0a000005), 0);
        assert_eq!(fate(&world), Outcome::Drop);
        assert_eq!(ip(&world, 9, b"t", 0x0a000005), 0);
        assert_eq!(
            status(world.ipset(&ipset(6, 7, b"s", |o| o.string(3, b"t")))),
            0
        );
        assert_eq!(fate(&world), Outcome::Accept);
    }
}

#[test]
fn released_memory_can_be_reused() {
    let mut world = World::new();
    world.limits.memory = 8192;
    create(&world, b"s", b"hash:ip", 0);
    assert_eq!(ip(&world, 9, b"s", 1), 0);
    assert!((2..100).any(|n| ip(&world, 9, b"s", n) == -(abi::Errno::ENOMEM as i32)));
    let table = Batch::new(2).table().end();
    assert!(world
        .run(&table)
        .iter()
        .any(|ack| ack.error == Some(abi::Errno::ENOMEM)));
    assert_eq!(status(world.ipset(&ipset(4, 7, b"", |_| {}))), 0);
    world.load(&table);
}

#[test]
fn counter_comparisons_see_the_current_packet_unless_updates_are_disabled() {
    for revision in [3, 4] {
        for (flags, wanted, second) in [(0u32, 1u64, Outcome::Drop), (8, 0, Outcome::Accept)] {
            let mut world = World::new();
            create(&world, b"s", b"hash:ip", 8);
            assert_eq!(ip(&world, 9, b"s", 0x0a000005), 0);
            let mut info = [0; 48];
            info[2] = 1;
            info[3] = 2;
            let (op, value) = if revision == 3 { (8, 16) } else { (16, 8) };
            info[op] = 1;
            info[value..value + 8].copy_from_slice(&wanted.to_ne_bytes());
            info[40..44].copy_from_slice(&flags.to_ne_bytes());
            world.load(
                &Batch::new(2)
                    .table()
                    .base("f", "filter", (hook::FORWARD, 0), DROP)
                    .rule(
                        "f",
                        &[
                            extension("match", "set", revision, &info),
                            verdict(ACCEPT, None),
                        ],
                    )
                    .end(),
            );
            assert_eq!(fate(&world), Outcome::Accept);
            assert_eq!(fate(&world), second);
        }
    }
}

#[test]
fn target_revisions_add_the_source_and_delete_the_destination() {
    for revision in 0..=3 {
        let mut world = World::new();
        create(&world, b"s", b"hash:ip", 0);
        assert_eq!(ip(&world, 9, b"s", 0xc0000205), 0);
        let mut info = vec![0; [64, 8, 16, 24][revision as usize]];
        if revision == 0 {
            info[4] = 1;
            info[36] = 2;
        } else {
            info[2] = 1;
            info[3] = 2;
            info[6] = 1;
        }
        if revision == 3 {
            info[8..10].fill(0xff);
        }
        world.load(
            &Batch::new(2)
                .table()
                .base("f", "filter", (hook::FORWARD, 0), ACCEPT)
                .rule("f", &[extension("target", "SET", revision, &info)])
                .end(),
        );
        assert_eq!(fate(&world), Outcome::Accept);
        assert_eq!(ip(&world, 11, b"s", 0x0a000005), 0);
        assert_eq!(ip(&world, 11, b"s", 0xc0000205), -4103);
    }
}

#[test]
fn a_list_of_many_sets_keeps_their_order() {
    const SETS: usize = 300;
    let world = World::new();
    let name = |n: usize| format!("s{n}").into_bytes();
    let list = ipset(2, 7, b"all", |o| {
        o.string(3, b"list:set");
        o.u8(4, 3);
        o.u8(5, 0);
        o.nested(0x8007, |d| d.be32(0x4017, SETS as u32));
    });
    assert_eq!(status(world.ipset(&list)), 0);
    let member = |cmd, n: usize, before: Option<usize>| {
        let request = ipset(cmd, 7, b"all", |o| {
            o.nested(0x8007, |d| {
                d.string(18, &name(n));
                if let Some(before) = before {
                    d.string(19, &name(before));
                    d.be32(0x4008, 1);
                }
            })
        });
        assert_eq!(status(world.ipset(&request)), 0);
    };
    let mut wanted = Vec::new();
    for n in 0..SETS {
        create(&world, &name(n), b"hash:ip", 0);
        let before = (n % 3 == 2).then_some(n / 2);
        member(9, n, before);
        let at = before.and_then(|before| wanted.iter().position(|&n| n == before));
        wanted.insert(at.unwrap_or(wanted.len()), n);
    }
    for n in (0..SETS).step_by(5) {
        member(10, n, None);
    }
    wanted.retain(|n| n % 5 != 0);

    world.machine.room.set(1000);
    let all = ipset(7, 7, b"", |_| {});
    assert_eq!(status(world.ipset(&all)), -(abi::Errno::ENOMEM as i32));
    world.machine.room.set(usize::MAX);
    let Reply::Dump(mut dump) = world.ipset(&all) else {
        panic!()
    };
    let (mut sets, mut members) = (Vec::new(), Vec::new());
    loop {
        let mut writer = Writer::new(1024);
        let end = dump.fill(&mut writer);
        for message in messages(&writer.into_bytes()) {
            let (_, data) = message.parse::<Generic>().unwrap();
            let a = Attrs::new(data);
            sets.push(a.string(2, 32).unwrap().unwrap().to_vec());
            for (_, one) in a.nested(8).unwrap().iter() {
                members.push(Attrs::new(one).string(18, 32).unwrap().unwrap().to_vec());
            }
        }
        if end {
            break;
        }
    }
    sets.dedup();
    let names: Vec<_> = (0..SETS).map(name).chain([b"all".to_vec()]).collect();
    assert_eq!(sets, names);
    let wanted: Vec<_> = wanted.into_iter().map(name).collect();
    assert_eq!(members, wanted);
}
