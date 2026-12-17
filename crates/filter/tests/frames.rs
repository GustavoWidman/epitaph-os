//! Link-layer hook numbering, device bindings and the order of chains.
mod common;

use abi::Errno;
use common::{datagram, equals, meta, payload, udp, verdict, Batch, Link, World, ACCEPT, DROP};
use filter::{
    context::{family, Bridge, Context, Hook, Meta},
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
            name: common::padded("br0"),
            mac: [0; 6],
            vlan: Some((42, 0x8100)),
        }),
        packet_type: Some(3),
        iif: Some(link),
        oif: None,
        meta: &mut Meta::default(),
        owner: None,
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
