//! Input that nobody well-meaning sends: whatever it is, the filter answers
//! and goes on.

use crate::common;

use common::{packet, tcp, udp, World, ASKER, INSIDE, LIMITS, OUTSIDE};
use filter::{
    conntrack,
    context::{Hook, Meta},
    ruleset,
};
use net::{
    bytes::{Bytes, Packet},
    ip,
    netlink::messages,
};

/// SplitMix64.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = self.0;
        word = (word ^ word >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ word >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^ word >> 31
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    /// Changes a few bytes, with a liking for values at an edge.
    fn spoil(&mut self, bytes: &mut [u8], changes: usize) {
        for _ in 0..changes {
            let at = self.below(bytes.len());
            bytes[at] = match self.below(4) {
                0 => 0,
                1 => 0xff,
                2 => bytes[at] ^ 1 << self.below(8),
                _ => self.next() as u8,
            };
        }
    }
}

static RULES: &[u8] = include_bytes!("data/rules.batch");
static REQUESTS: &[u8] = include_bytes!("data/rules.requests");

fn ask_everything(world: &World) {
    for request in messages(REQUESTS) {
        let _ = world.ask(request.whole);
    }
}

#[test]
fn spoiled_batches() {
    let mut random = Random(1);
    let headers: Vec<usize> = messages(RULES)
        .map(|message| message.whole.as_ptr() as usize - RULES.as_ptr() as usize)
        .collect();
    for round in 0..3000 {
        let mut world = World::new();
        let mut batch = RULES.to_vec();
        let changes = 1 + random.below(3);
        random.spoil(&mut batch, changes);
        // The lengths of the messages stay, or little of the batch is left.
        for &at in &headers {
            batch[at..at + 8].copy_from_slice(&RULES[at..at + 8]);
        }
        world.run(&batch);
        if round % 10 == 0 {
            ask_everything(&world);
            send_some(&world, &mut random, 20);
            world.run(&batch);
        }
    }
}

#[test]
fn messages_in_any_order() {
    let mut random = Random(2);
    let all: Vec<&[u8]> = messages(RULES).map(|message| message.whole).collect();
    let (first, last) = (all[0], all[all.len() - 1]);
    let kinds = 34;
    for _ in 0..1500 {
        let mut world = World::new();
        world.load(RULES);
        for _ in 0..3 {
            let mut batch = first.to_vec();
            for _ in 0..1 + random.below(6) {
                let mut message = all[1 + random.below(all.len() - 2)].to_vec();
                // Another thing to do with the same names.
                message[4] = random.below(kinds) as u8;
                if random.below(3) == 0 {
                    random.spoil(&mut message[16..], 1);
                }
                batch.extend(message);
            }
            batch.extend(last);
            world.run(&batch);
        }
        ask_everything(&world);
        send_some(&world, &mut random, 10);
    }
}

#[test]
fn spoiled_requests() {
    let mut random = Random(3);
    let mut world = World::new();
    world.load(RULES);
    let all: Vec<&[u8]> = messages(REQUESTS).map(|message| message.whole).collect();
    for _ in 0..20_000 {
        let mut request = all[random.below(all.len())].to_vec();
        random.spoil(&mut request[4..], 2);
        let _ = world.ask(&request);
    }
}

#[test]
fn spoiled_connections() {
    let mut random = Random(4);
    let world = World::new();
    send_some(&world, &mut random, 10);
    // Tuples, a mark, a status and a timeout of `conntrack -I`.
    let request = common::attributes(|out| {
        for (tuple, reply) in [(1, false), (2, true)] {
            out.nested(tuple, |out| {
                out.nested(1, |out| {
                    let (a, b) = if reply { (2, 1) } else { (1, 2) };
                    out.bytes(a, &[10, 0, 0, 1]);
                    out.bytes(b, &[10, 0, 0, 2]);
                });
                out.nested(2, |out| {
                    out.u8(1, 6);
                    let (a, b) = if reply { (3, 2) } else { (2, 3) };
                    out.bytes(a, &[0, 80]);
                    out.bytes(b, &[1, 0]);
                });
            });
        }
        out.nested(6, |out| out.nested(1, |out| out.bytes(1, &[1, 0, 0])));
        out.bytes(7, &[0, 0, 0, 100]);
        out.bytes(3, &[0, 0, 0, 14]);
        out.bytes(8, &[0, 0, 0, 1]);
    });
    for round in 0..20_000 {
        let mut message = Vec::new();
        message.extend((request.len() as u32 + 20).to_ne_bytes());
        message.extend([random.below(10) as u8, 1]);
        message.extend([0x505_u16, 0x105, 0x301, 5][random.below(4)].to_ne_bytes());
        message.extend([0; 8]);
        message.extend([2, 0, 0, 0]);
        message.extend(&request);
        if round % 4 != 0 {
            random.spoil(&mut message[20..], 2);
        }
        let parsed = messages(&message).next().expect("a message");
        let _ = conntrack::netlink::request(&world.space, &ASKER, &parsed, &world.machine);
    }
}

/// Packets of all kinds, some of them damaged.
fn send_some(world: &World, random: &mut Random, count: usize) {
    let hosts = ["10.0.0.5", "1.2.3.4", "192.0.2.1", "198.51.100.9"];
    let hosts6 = ["fd00::5", "fe80::1", "2001:db8:2::1", "2001:db8:9::9"];
    for _ in 0..count {
        let from = if random.below(2) == 0 {
            &hosts
        } else {
            &hosts6
        };
        let mut end = || {
            let host = from[random.below(4)].parse().expect("an address");
            (host, [0, 22, 80, 1024, 8080][random.below(5)])
        };
        let (src, dst) = (end(), end());
        let mut bytes = match random.below(4) {
            0 => udp(src, dst, &[1; 30]),
            1 => tcp(src, dst, random.next() as u8, 1, 1),
            2 => {
                let mut error = vec![3, 1, 0, 0, 0, 0, 0, 0];
                error.extend(udp(dst, src, &[]));
                let protocol = if src.0.is_ipv4() { 1 } else { 58 };
                packet(src.0, dst.0, protocol, &error, 2)
            }
            _ => packet(
                src.0,
                dst.0,
                random.next() as u8,
                &[random.next() as u8; 40],
                2,
            ),
        };
        if random.below(2) == 0 {
            random.spoil(&mut bytes, 2);
        }
        let length = bytes.len() - random.below(8);
        bytes.truncate(length);
        let Ok(mut packet) = ip::parse(Packet::from_wire(Bytes::from_vec(bytes))) else {
            continue;
        };
        let mut meta = Meta::default();
        if random.below(2) == 0 {
            world.forward(&mut packet, &INSIDE, &OUTSIDE);
        } else {
            for hook in Hook::ALL {
                world.hook(hook, &mut packet, &mut meta, Some(&OUTSIDE), Some(&INSIDE));
            }
        }
    }
}

#[test]
fn packets_of_all_kinds() {
    let mut random = Random(5);
    let mut rules = World::new();
    rules.load(RULES);
    let router = common::masquerading(1);
    for world in [&rules, &router] {
        for _ in 0..200 {
            send_some(world, &mut random, 500);
            world.machine.wait(std::time::Duration::from_secs(1));
        }
    }
    assert!(router.space.count() > 0);
}

#[test]
fn a_namespace_gets_only_so_much_memory() {
    let mut world = World::new();
    let mut batch = common::Batch::new(1);
    batch.table();
    for index in 0..60_000 {
        batch.chain(&format!("chain{index}"));
    }
    let acks = world.run(&batch.end());
    assert_eq!(
        acks.last().and_then(|ack| ack.error),
        Some(abi::Errno::ENOMEM)
    );
    assert!(world.ruleset.is_empty());
}

#[test]
fn a_batch_may_be_cut_anywhere() {
    for length in (0..RULES.len()).step_by(37) {
        let world = World::new();
        let batch = &RULES[..length];
        let outcome =
            ruleset::run_batch(&world.ruleset, batch, &ASKER, &world.machine, LIMITS, false);
        assert!(outcome.ruleset.is_none(), "there is no end at {length}");
    }
}

/// Who is to end for the memory that its batch takes needs no more of it.
#[test]
fn a_batch_ends_with_who_sent_it() {
    let run = |steps| {
        let world = World::new();
        world.machine.steps.set(steps);
        ruleset::run_batch(&world.ruleset, RULES, &ASKER, &world.machine, LIMITS, false)
    };
    assert!(run(usize::MAX).ruleset.is_some());
    for steps in 0..5 {
        let outcome = run(steps);
        assert!(outcome.ruleset.is_none());
        let last = outcome.acks.back().and_then(|ack| ack.error);
        assert_eq!(last, Some(abi::Errno::EINTR), "after {steps} steps");
    }
}

#[test]
fn only_the_owner_can_delete_a_table_by_handle() {
    use filter::wire::{Asker, Put};
    let mut world = World::new();
    let mut batch = common::Batch::new(1);
    batch.message(0, net::netlink::flags::CREATE, |out| {
        out.string(1, b"t");
        out.be32(2, ruleset::table_flag::OWNER);
    });
    world.load(&batch.end());
    let other = Asker { port: 99, ..ASKER };
    let mut batch = common::Batch::new(1);
    batch.message(2, 0, |out| out.be64(4, 1));
    let outcome = ruleset::run_batch(
        &world.ruleset,
        &batch.end(),
        &other,
        &world.machine,
        LIMITS,
        false,
    );
    assert_eq!(
        outcome.acks.front().and_then(|ack| ack.error),
        Some(abi::Errno::EPERM)
    );
    assert!(outcome.ruleset.is_none());
}

#[test]
fn flushing_a_chain_releases_all_bound_chains() {
    use filter::wire::Put;
    const COUNT: u32 = 1024;
    let mut batch = common::Batch::new(1);
    batch.table().chain("root");
    for id in 1..=COUNT {
        batch.message(3, net::netlink::flags::CREATE, |out| {
            out.string(1, b"t");
            out.be32(10, 4);
            out.be32(11, id);
        });
    }
    let name = |id| format!("__chain{}", id + 1);
    for id in (1..COUNT).rev() {
        batch.rule(
            &name(id),
            &[common::verdict(common::JUMP, Some(&name(id + 1)))],
        );
    }
    batch.rule("root", &[common::verdict(common::JUMP, Some(&name(1)))]);
    batch.message(8, 0, |out| {
        out.string(1, b"t");
        out.string(2, b"root");
    });
    let bytes = batch.end();
    std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut world = World::new();
            world.load(&bytes);
            assert_eq!(world.ruleset.tables(1).front().unwrap().1.chains().len(), 1);
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn spoiled_ipset_commands_and_options() {
    use common::{ipset, ipset_addr};
    use filter::wire::Put;
    let mut random = Random(11);
    let create = ipset(2, 7, b"test", |o| {
        o.string(3, b"hash:net,port");
        o.u8(4, 8);
        o.u8(5, 2);
        o.nested(0x8007, |d| {
            d.be32(0x4008, 88);
            d.be32(0x4013, 32);
            d.be32(0x4006, 5);
        });
    });
    let add = ipset(9, 7, b"test", |o| {
        o.be32(0x4009, 1);
        o.nested(0x8008, |list| {
            list.nested(0x8007, |d| {
                ipset_addr(d, 1, 0x0a000001);
                ipset_addr(d, 2, 0x0a000003);
                d.be16(0x4004, 80);
                d.u8(7, 6);
                d.string(26, b"entry");
                d.be64(0x4018, 25);
                d.be32(0x4009, 2);
            })
        });
    });
    let mut world = World::new();
    world.limits.memory = 32768;
    for round in 0..5000 {
        if round % 20 == 0 {
            world.machine.ipsets.clear();
            let _ = world.ipset(&create);
        }
        let mut request = if round % 2 == 0 {
            create.clone()
        } else {
            add.clone()
        };
        if round % 3 == 0 {
            request[4] = random.below(16) as u8;
        }
        random.spoil(&mut request[16..], 2);
        let _ = world.ipset(&request);
        let mut option = [0; 48];
        option[0] = [6, 7, 8][random.below(3)];
        option[4] = 7;
        random.spoil(&mut option, 2);
        let _ = world
            .machine
            .ipsets
            .sockopt(&mut option[..random.below(49)]);
    }
}
