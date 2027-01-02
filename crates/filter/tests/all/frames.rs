//! Link-layer hook numbering, device bindings and the order of chains.
use crate::common;

use abi::Errno;
use common::{datagram, equals, meta, payload, udp, verdict, Batch, Link, World, ACCEPT, DROP};
use filter::{
    context::{family, Bridge, Context, Hook, Meta, Origin},
    hooks::{self, Outcome},
    wire::Put,
};
use net::netlink::flags;

fn device(family: u8, number: u32, priority: i32, bindings: &[(u16, &str)]) -> Batch {
    let mut batch = Batch::new(family);
    batch.table().message(3, flags::CREATE, |out| {
        out.string(1, b"t");
        out.string(3, b"ports");
        out.nested(4, |out| {
            out.be32(1, number);
            out.be32(2, priority as u32);
            out.nested(4, |out| {
                for (kind, name) in bindings {
                    out.string(*kind, name.as_bytes());
                }
            });
        });
        out.be32(5, DROP as u32);
    });
    batch
}

fn frame(world: &World, family: u8, hook: Hook, link: &Link) -> Outcome {
    let mut packet = datagram(udp(
        ([10, 0, 0, 1].into(), 11),
        ([10, 0, 0, 2].into(), 12),
        b"",
    ));
    let mut header = [0; 18];
    header[12..].copy_from_slice(&[0x81, 0, 0, 42, 8, 0]);
    let mut context = Context {
        hook,
        ethertype: 0x800,
        datagram: &mut packet,
        ethernet: Some(&mut header),
        bridge: Some(Bridge {
            index: 11,
            name: common::padded("br0"),
            mac: [0; 6],
            vlan: Some((42, 0x8100)),
        }),
        packet_type: Some(filter::context::packet_type::OTHERHOST),
        iif: Some(link),
        oif: None,
        meta: &mut Meta::default(),
        origin: Origin::Nobody,
        groups: &[],
        host: &world.machine,
        space: &world.space,
        nfproto: 0,
        reject: None,
    };
    world.ruleset.hooks.frame(family, &mut context)
}

#[test]
fn names_follow_links_and_prefixes() {
    for (family, hook) in [(family::NETDEV, 0), (family::INET, 5)] {
        let mut world = World::new();
        world.load(&device(family, hook, 0, &[(1, "eth0"), (2, "veth")]).end());
        assert_eq!(world.ruleset.hooks.active(), hooks::INGRESS);
        let pass = |link| frame(&world, family::NETDEV, Hook::Ingress, &link);
        assert_eq!(pass(Link(4, "eth0")), Outcome::Drop);
        assert_eq!(pass(Link(4, "eth01")), Outcome::Accept);
        assert_eq!(pass(Link(6, "eth0")), Outcome::Drop);
        assert_eq!(pass(Link(7, "veth12")), Outcome::Drop);
    }
}

#[test]
fn bridge_sees_both_headers_and_vlan_settings() {
    let mut world = World::new();
    world.load(
        &Batch::new(family::BRIDGE)
            .table()
            .base("f", "filter", (2, -200), ACCEPT)
            .rule(
                "f",
                &[
                    meta(17),
                    equals(b"br0\0"),
                    meta(28),
                    equals(&42u16.to_ne_bytes()),
                    meta(29),
                    equals(&[0x81, 0]),
                    meta(19),
                    equals(&[3]),
                    payload(0, 12, 4),
                    equals(&[0x81, 0, 0, 42]),
                    payload(1, 16, 4),
                    equals(&[10, 0, 0, 2]),
                    verdict(DROP, None),
                ],
            )
            .end(),
    );
    assert_eq!(world.ruleset.hooks.active(), Hook::Forward.bit() << 16);
    assert_eq!(
        frame(&world, family::BRIDGE, Hook::Forward, &Link(2, "in")),
        Outcome::Drop
    );
    assert_eq!(
        frame(&world, family::BRIDGE, Hook::Input, &Link(2, "in")),
        Outcome::Accept
    );
}

#[test]
fn arp_has_its_own_hook_numbers() {
    let mut world = World::new();
    world.load(
        &Batch::new(family::ARP)
            .table()
            .base("i", "filter", (0, 0), DROP)
            .base("o", "filter", (1, 0), ACCEPT)
            .end(),
    );
    assert_eq!(
        world.ruleset.hooks.active(),
        hooks::ARP_INPUT | hooks::ARP_OUTPUT
    );
    assert_eq!(
        frame(&world, family::ARP, Hook::Input, &Link(2, "in")),
        Outcome::Drop
    );
    assert_eq!(
        frame(&world, family::ARP, Hook::Output, &Link(2, "in")),
        Outcome::Accept
    );
}

#[test]
fn bad_bindings_and_hooks_leave_no_chain() {
    let mut world = World::new();
    for (mut batch, error) in [
        (
            device(family::NETDEV, 0, 0, &[(1, "port"), (2, "po")]),
            Errno::EEXIST,
        ),
        (
            device(family::NETDEV, 0, 0, &[(1, "1234567890123456")]),
            Errno::EINVAL,
        ),
        (device(family::NETDEV, 0, 0, &[(3, "eth0")]), Errno::EINVAL),
        (device(family::NETDEV, 0, 0, &[]), Errno::EINVAL),
        (
            device(family::NETDEV, 2, 0, &[(1, "ok")]),
            Errno::EOPNOTSUPP,
        ),
        (device(family::IPV4, 5, 0, &[(1, "ok")]), Errno::EOPNOTSUPP),
        (
            device(family::BRIDGE, 0, 0, &[(1, "ok")]),
            Errno::EOPNOTSUPP,
        ),
    ] {
        assert!(world
            .run(&batch.end())
            .iter()
            .any(|ack| ack.error == Some(error)));
        assert!(world.ruleset.hooks.is_empty());
    }
    for (family, number, kind) in [
        (family::ARP, 2, "filter"),
        (family::BRIDGE, 3, "nat"),
        (family::BRIDGE, 5, "filter"),
        (family::NETDEV, u32::MAX, "filter"),
    ] {
        let batch = Batch::new(family)
            .table()
            .base("bad", kind, (number, 0), ACCEPT)
            .end();
        assert!(world.run(&batch).iter().any(|ack| ack.error.is_some()));
        assert!(world.ruleset.hooks.is_empty());
    }
}

#[test]
fn priorities_cross_families_at_ingress() {
    let mut world = World::new();
    let mut early = device(family::INET, 5, -1, &[(1, "port")]);
    let set_mark = common::expression("meta", |out| {
        out.be32(2, 3);
        out.be32(3, 1);
    });
    early.rule(
        "ports",
        &[
            common::load(1, &42u32.to_ne_bytes()),
            set_mark,
            verdict(ACCEPT, None),
        ],
    );
    let mut late = device(family::NETDEV, 0, 5, &[(2, "po")]);
    late.rule(
        "ports",
        &[meta(3), equals(&42u32.to_ne_bytes()), verdict(ACCEPT, None)],
    );
    world.load(&late.end());
    assert_eq!(
        frame(&world, family::NETDEV, Hook::Ingress, &Link(2, "port")),
        Outcome::Drop
    );
    world.load(&early.end());
    assert_eq!(
        frame(&world, family::NETDEV, Hook::Ingress, &Link(2, "port")),
        Outcome::Accept
    );
}

#[test]
fn log_records_distinguish_ports_from_the_bridge() {
    use filter::{
        nflog,
        wire::{Attrs, Generic},
    };
    use net::netlink::{messages, Header, Writer};
    let groups = nflog::Groups::default();
    let listener = std::sync::Arc::new(12);
    let mut writer = Writer::new(usize::MAX);
    let body = Generic {
        resource: 17,
        ..Generic::default()
    };
    writer.message(
        Header {
            kind: 0x401,
            ..Header::default()
        },
        &body,
        |out| out.u8(1, 1),
    );
    let request = writer.into_bytes();
    let message = messages(&request).next().unwrap();
    groups.configure(&listener, &message).unwrap();
    assert!(groups
        .configure(&std::sync::Arc::new(13), &message)
        .is_err());
    let world = World::new();
    let br = Link(11, "br0");
    let mut packet = datagram(udp(
        ([10, 0, 0, 1].into(), 11),
        ([10, 0, 0, 2].into(), 12),
        b"",
    ));
    let mut meta = Meta {
        physical_in: 2,
        physical_out: 3,
        bridge_input: 11,
        ..Meta::default()
    };
    let context = Context {
        hook: Hook::Forward,
        ethertype: 0x800,
        datagram: &mut packet,
        ethernet: None,
        bridge: None,
        packet_type: None,
        iif: Some(&br),
        oif: Some(&br),
        meta: &mut meta,
        origin: Origin::Nobody,
        groups: &[],
        host: &world.machine,
        space: &world.space,
        nfproto: family::IPV4,
        reject: None,
    };
    let line = filter::log::line(&context, b"", 0);
    assert!(line.starts_with("IN=br0 OUT=br0 PHYSIN=in0 PHYSOUT=out0 "));
    let (port, bytes) = groups.record(&context, 17, b"test", Some(8)).unwrap();
    assert_eq!(*port, 12);
    assert!(std::sync::Arc::ptr_eq(&listener, &port));
    let record = messages(&bytes).next().unwrap();
    let (generic, rest) = record.parse::<Generic>().unwrap();
    assert_eq!(generic.resource, 17);
    let attrs = Attrs::new(rest);
    for (attr, index) in [(4, 11), (5, 11), (6, 2), (7, 3)] {
        assert_eq!(attrs.need32(attr).unwrap(), index);
    }
    assert_eq!(attrs.get(9).unwrap().len(), 8);
    groups.closed(&listener);
    assert!(groups.record(&context, 17, b"", None).is_none());
    let reused = std::sync::Arc::new(12);
    groups.configure(&reused, &message).unwrap();
    groups.closed(&listener);
    assert!(std::sync::Arc::ptr_eq(
        &groups.record(&context, 17, b"", None).unwrap().0,
        &reused
    ));
    drop(reused);
    assert!(groups.record(&context, 17, b"", None).is_none());
}

#[test]
fn malformed_ethernet_extensions_are_rejected_before_publication() {
    let mut world = World::new();
    let mut among = vec![0u8; 12 + 1032];
    among[..4].copy_from_slice(&12u32.to_ne_bytes());
    among[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
    for (name, bytes) in [
        ("among", among),
        ("among", vec![0xff; 12]),
        ("ip", vec![0; 12]),
        ("ip6", vec![0xff; 76]),
        ("stp", vec![0; 72]),
        ("limit", vec![0xff; 32]),
        ("vlan", vec![0xff; 8]),
        ("mark_m", vec![0; 24]),
    ] {
        let batch = Batch::new(family::BRIDGE)
            .table()
            .base("f", "filter", (2, 0), ACCEPT)
            .rule("f", &[common::extension("match", name, 0, &bytes)])
            .end();
        assert!(
            world
                .run(&batch)
                .iter()
                .any(|ack| ack.error == Some(Errno::EINVAL)),
            "{name}"
        );
        assert!(world.ruleset.hooks.is_empty());
    }
}

#[test]
fn ethernet_dnat_reclassifies_the_destination_before_the_next_rule() {
    use filter::context::packet_type::{BROADCAST, HOST, MULTICAST, OTHERHOST};
    for (destination, kind) in [
        ([0; 6], HOST),
        ([0xff; 6], BROADCAST),
        ([1, 0, 94, 1, 2, 3], MULTICAST),
        ([2, 0, 0, 0, 0, 1], OTHERHOST),
    ] {
        let mut world = World::new();
        let mut dnat = [0; 12];
        dnat[..6].copy_from_slice(&destination);
        dnat[8..].copy_from_slice(&(-3i32).to_ne_bytes());
        world.load(
            &Batch::named(family::BRIDGE, "nat")
                .table()
                .base("pre", "filter", (0, -300), ACCEPT)
                .rule("pre", &[common::extension("target", "dnat", 0, &dnat)])
                .rule(
                    "pre",
                    &[
                        meta(19),
                        equals(&[kind]),
                        payload(0, 0, 6),
                        equals(&destination),
                        verdict(DROP, None),
                    ],
                )
                .end(),
        );
        assert_eq!(
            frame(&world, family::BRIDGE, Hook::Prerouting, &Link(2, "in")),
            Outcome::Drop
        );
    }
}

#[test]
fn ethernet_nflog_leaves_the_copy_limit_to_the_listener() {
    let mut world = World::new();
    let mut info = [0; 76];
    info[..4].copy_from_slice(&1u32.to_ne_bytes());
    info[4..6].copy_from_slice(&17u16.to_ne_bytes());
    world.load(
        &Batch::new(family::BRIDGE)
            .table()
            .base("forward", "filter", (2, 0), ACCEPT)
            .rule("forward", &[common::extension("target", "nflog", 0, &info)])
            .end(),
    );
    assert_eq!(
        frame(&world, family::BRIDGE, Hook::Forward, &Link(2, "in")),
        Outcome::Accept
    );
    assert_eq!(&*world.machine.copies.borrow(), &[(17, None)]);
}

#[test]
fn ethernet_address_and_ip_port_must_both_match() {
    let mut world = World::new();
    let mut ip = [0u8; 28];
    ip[17] = 17;
    ip[18] = 8 | 32;
    ip[24..26].copy_from_slice(&12u16.to_ne_bytes());
    ip[26..28].copy_from_slice(&12u16.to_ne_bytes());
    world.load(
        &Batch::new(family::BRIDGE)
            .table()
            .base("f", "filter", (2, 0), ACCEPT)
            .rule_for(
                "f",
                // The EtherType of IPv4, in network order.
                0x0800_u16.to_be(),
                &[
                    payload(0, 0, 6),
                    equals(&[0; 6]),
                    common::extension("match", "ip", 0, &ip),
                    verdict(DROP, None),
                ],
            )
            .end(),
    );
    assert_eq!(
        frame(&world, family::BRIDGE, Hook::Forward, &Link(2, "in")),
        Outcome::Drop
    );
}

#[test]
fn physical_port_names_have_to_fit() {
    for (flags, offset) in [(1, 0), (2, 32)] {
        for (byte, error) in [(0, Errno::EINVAL), (b'a', Errno::ENAMETOOLONG)] {
            let mut world = World::new();
            let mut info = [0; 66];
            info[65] = flags;
            info[offset..offset + 16].fill(byte);
            let batch = Batch::new(family::IPV4)
                .table()
                .base("f", "filter", (2, 0), ACCEPT)
                .rule("f", &[common::extension("match", "physdev", 0, &info)])
                .end();
            assert!(world.run(&batch).iter().any(|ack| ack.error == Some(error)));
            assert!(world.ruleset.hooks.is_empty());
        }
    }
}

#[test]
fn bridge_priorities_straddle_ip_hooks() {
    let mut world = World::new();
    world.load(
        &Batch::new(family::BRIDGE)
            .table()
            .base("before", "filter", (0, -300), ACCEPT)
            .base("after", "filter", (2, 200), ACCEPT)
            .base("last", "filter", (4, 300), ACCEPT)
            .end(),
    );
    let hooks = &world.ruleset.hooks;
    for (hook, before) in [
        (Hook::Prerouting, true),
        (Hook::Forward, false),
        (Hook::Postrouting, true),
    ] {
        assert!(hooks.has_bridge(hook, None));
        assert_eq!(hooks.has_bridge(hook, Some(false)), before);
        assert_eq!(hooks.has_bridge(hook, Some(true)), !before);
    }
}

#[test]
fn bridge_can_skip_only_when_every_rule_misses_before_any_effect() {
    for (policy, count, skipped) in [
        (ACCEPT, false, true),
        (DROP, false, false),
        (ACCEPT, true, false),
    ] {
        let mut batch = Batch::new(family::BRIDGE);
        batch.table().base("across", "filter", (2, 0), policy);
        for last in [1, 2] {
            let mut conditions = vec![meta(1), equals(&[8, 0])];
            if count {
                conditions.push(common::expression("counter", |_| {}));
            }
            conditions.extend([
                payload(1, 16, 4),
                equals(&[192, 0, 2, last]),
                verdict(DROP, None),
            ]);
            batch.rule("across", &conditions);
        }
        let mut world = World::new();
        world.load(&batch.end());
        let misses = |bytes: &[u8]| world.ruleset.hooks.misses_bridge(Hook::Forward, bytes);
        let mut front = [0; 20];
        assert_eq!(misses(&front), skipped);
        assert!(!misses(&front[..19]));
        for last in [1, 2] {
            front[16..].copy_from_slice(&[192, 0, 2, last]);
            assert!(!misses(&front));
        }
    }
}

/// What Linux registers for any family is there for bridges as well, behind
/// what they have of that name.
#[test]
fn bridges_have_the_matches_of_any_family() {
    let mark = |value: u32| [value.to_ne_bytes(), u32::MAX.to_ne_bytes(), [0; 4]].concat();
    // `ebt_pkttype` has a byte for the type, and `xt_pkttype` a word.
    let other_host = [3, 0, 0, 0, 0, 0, 0, 0];
    for (name, revision, info, matches) in [
        ("mark", 1, mark(0), true),
        ("mark", 1, mark(7), false),
        ("comment", 0, vec![0; 256], true),
        ("pkttype", 0, other_host.to_vec(), true),
    ] {
        let mut world = World::new();
        world.load(
            &Batch::new(family::BRIDGE)
                .table()
                .base("f", "filter", (2, 0), ACCEPT)
                .rule(
                    "f",
                    &[
                        common::extension("match", name, revision, &info),
                        verdict(DROP, None),
                    ],
                )
                .end(),
        );
        let outcome = frame(&world, family::BRIDGE, Hook::Forward, &Link(2, "in"));
        assert_eq!(outcome == Outcome::Drop, matches, "{name}");
    }
}

#[test]
fn arp_and_bridges_take_what_works_there() {
    let mark = [7u32.to_ne_bytes(), u32::MAX.to_ne_bytes()].concat();
    let zero = [0; 12];
    for (of, kind, name, revision, info, error) in [
        (family::ARP, "target", "MARK", 2, &mark[..], None),
        (family::ARP, "match", "mark", 1, &zero, Some(Errno::EINVAL)),
        (
            family::BRIDGE,
            "target",
            "MARK",
            2,
            &mark,
            Some(Errno::ENOENT),
        ),
        (
            family::BRIDGE,
            "match",
            "length",
            0,
            &zero,
            Some(Errno::ENOENT),
        ),
    ] {
        let batch = Batch::new(of)
            .table()
            .base("o", "filter", (1, 0), ACCEPT)
            .rule("o", &[common::extension(kind, name, revision, info)])
            .end();
        let errors = World::new().run(&batch);
        let found = errors.iter().find_map(|ack| ack.error);
        assert_eq!(found, error, "{name} in {of}");
    }
}

#[test]
fn arp_packets_take_a_mark() {
    let mut world = World::new();
    let mark = [7u32.to_ne_bytes(), u32::MAX.to_ne_bytes()].concat();
    world.load(
        &Batch::new(family::ARP)
            .table()
            .base("o", "filter", (1, 0), ACCEPT)
            .rule("o", &[common::extension("target", "MARK", 2, &mark)])
            .rule(
                "o",
                &[meta(3), equals(&7u32.to_ne_bytes()), verdict(DROP, None)],
            )
            .end(),
    );
    let outcome = frame(&world, family::ARP, Hook::Output, &Link(2, "in"));
    assert_eq!(outcome, Outcome::Drop);
}

#[test]
fn a_program_decides_about_no_frame_of_a_device() {
    let mut world = World::new();
    let mut batch = device(family::NETDEV, 0, 0, &[(1, "port")]);
    batch.rule(
        "ports",
        &[common::expression("queue", |out| out.be16(1, 5))],
    );
    let acks = world.run(&batch.end());
    let refused = acks.iter().find_map(|ack| ack.error);
    assert_eq!(refused, Some(Errno::EOPNOTSUPP));
}
