//! Which rules Linux takes with the matches and targets of iptables: what
//! each asks of the table, the hooks and the protocol of its rule.

use crate::common;

use std::net::IpAddr;

use abi::Errno;
use common::{
    datagram, equals, extension, hook, sum, udp, verdict, Batch, World, ACCEPT, DROP, JUMP,
};
use filter::{
    context::{
        family::{INET, IPV4, IPV6},
        Hook, Meta,
    },
    hooks::Outcome,
};

const TCP: u16 = 6;
const UDP: u16 = 17;

/// A base chain: the name of its table, its type, hook and priority.
type Chain = (&'static str, &'static str, u32, i32);

const INPUT: Chain = ("filter", "filter", hook::INPUT, 0);
const OUTPUT: Chain = ("filter", "filter", hook::OUTPUT, 0);
const FORWARD: Chain = ("filter", "filter", hook::FORWARD, 0);
const PREROUTING: Chain = ("filter", "filter", hook::PREROUTING, 0);
const RAW: Chain = ("raw", "filter", hook::PREROUTING, -300);
const NAT: Chain = ("nat", "nat", hook::PREROUTING, -100);

/// The error of a rule, in a base chain and in a chain that one jumps to.
/// Both have the same.
fn refusal(
    family: u8,
    (table, kind, at, priority): Chain,
    protocol: Option<u16>,
    expression: &[u8],
) -> Option<Errno> {
    let [direct, jumped] = [false, true].map(|jumped| {
        let mut batch = Batch::named(family, table);
        batch
            .table()
            .base("base", kind, (at, priority), ACCEPT)
            .chain("other");
        let chain = if jumped { "other" } else { "base" };
        match protocol {
            Some(protocol) => batch.rule_for(chain, protocol, &[expression.to_vec()]),
            None => batch.rule(chain, &[expression.to_vec()]),
        };
        if jumped {
            batch.rule("base", &[verdict(JUMP, Some("other"))]);
        }
        let acks = World::new().run(&batch.end());
        acks.iter().find_map(|ack| ack.error)
    });
    assert_eq!(direct, jumped, "{table} {at} {protocol:?}");
    direct
}

fn reject(with: u32) -> Vec<u8> {
    extension("target", "REJECT", 0, &with.to_ne_bytes())
}

#[test]
fn reject_is_of_filter_tables_and_resets_tcp_only() {
    const PORT_UNREACHABLE: u32 = 3;
    const RESET: u32 = 7;
    let unreachable = reject(PORT_UNREACHABLE);
    let reset = reject(RESET);
    let no = Some(Errno::EINVAL);
    assert_eq!(refusal(IPV4, FORWARD, None, &unreachable), None);
    assert_eq!(refusal(IPV4, FORWARD, Some(TCP), &reset), None);
    assert_eq!(refusal(IPV4, FORWARD, None, &reset), no);
    assert_eq!(refusal(IPV4, FORWARD, Some(UDP), &reset), no);
    assert_eq!(refusal(IPV4, FORWARD, None, &reject(4)), no);
    // A value that means nothing only drops.
    assert_eq!(refusal(IPV4, FORWARD, None, &reject(200)), None);
    assert_eq!(refusal(IPV4, PREROUTING, None, &unreachable), no);
    let mangle = ("mangle", "filter", hook::INPUT, -150);
    assert_eq!(refusal(IPV6, mangle, Some(UDP), &unreachable), no);
    assert_eq!(refusal(IPV6, INPUT, None, &reject(6)), no);
    assert_eq!(refusal(IPV6, INPUT, Some(TCP), &reject(6)), None);
    assert_eq!(refusal(IPV6, INPUT, None, &reject(5)), no);
    assert_eq!(
        refusal(INET, FORWARD, None, &unreachable),
        Some(Errno::ENOENT)
    );
}

#[test]
fn clamping_takes_tcp_and_a_known_route() {
    let clamp = extension("target", "TCPMSS", 0, &u16::MAX.to_ne_bytes());
    let set = extension("target", "TCPMSS", 0, &1000_u16.to_ne_bytes());
    let no = Some(Errno::EINVAL);
    assert_eq!(refusal(IPV4, FORWARD, Some(TCP), &clamp), None);
    assert_eq!(refusal(IPV4, FORWARD, None, &clamp), no);
    assert_eq!(refusal(IPV4, FORWARD, Some(UDP), &clamp), no);
    assert_eq!(refusal(IPV4, INPUT, Some(TCP), &clamp), no);
    assert_eq!(refusal(IPV4, INPUT, Some(TCP), &set), None);
}

#[test]
fn an_interface_limits_addresses_only_where_there_is_one() {
    // The destination is local, on the interface in or out.
    let limited = |limit: u32| {
        let mut info = [0; 8];
        info[2] = 1 << 2;
        info[4..].copy_from_slice(&limit.to_ne_bytes());
        extension("match", "addrtype", 1, &info)
    };
    let (by_input, by_output) = (limited(4), limited(8));
    let no = Some(Errno::EINVAL);
    assert_eq!(refusal(IPV4, INPUT, None, &by_input), None);
    assert_eq!(refusal(IPV4, OUTPUT, None, &by_input), no);
    assert_eq!(refusal(IPV4, OUTPUT, None, &by_output), None);
    assert_eq!(refusal(IPV4, INPUT, None, &by_output), no);
    assert_eq!(refusal(IPV4, FORWARD, None, &limited(12)), no);
}

#[test]
fn extensions_keep_to_their_tables_and_hooks() {
    let no = Some(Errno::EINVAL);
    let mac = extension("match", "mac", 0, &[0; 12]);
    assert_eq!(refusal(IPV4, INPUT, None, &mac), None);
    assert_eq!(refusal(IPV4, OUTPUT, None, &mac), no);
    let checksum = extension("target", "CHECKSUM", 0, &[1]);
    let mangle = ("mangle", "filter", hook::INPUT, -150);
    assert_eq!(refusal(IPV4, mangle, None, &checksum), None);
    assert_eq!(refusal(IPV4, INPUT, None, &checksum), no);
    let notrack = extension("target", "NOTRACK", 0, &[]);
    assert_eq!(refusal(IPV4, RAW, None, &notrack), None);
    let late = ("raw", "filter", hook::PREROUTING, 0);
    assert_eq!(refusal(IPV4, late, None, &notrack), no);
    assert_eq!(refusal(IPV4, PREROUTING, None, &notrack), no);
    let mut range = [0; 20];
    range[0] = 1;
    let masquerade = extension("target", "MASQUERADE", 0, &range);
    let after = ("nat", "nat", hook::POSTROUTING, 100);
    assert_eq!(refusal(IPV4, after, None, &masquerade), None);
    assert_eq!(refusal(IPV4, NAT, None, &masquerade), no);
    let filtering = ("nat", "filter", hook::POSTROUTING, 100);
    assert_eq!(refusal(IPV4, filtering, None, &masquerade), no);
    assert_eq!(refusal(INET, after, None, &masquerade), Some(Errno::ENOENT));
}

#[test]
fn a_socket_of_the_kernel_exists_without_an_owner() {
    const UID: u8 = 1;
    const GID: u8 = 2;
    const SOCKET: u8 = 4;
    let drops = |flags: u8, inverted: u8, kernel: bool| {
        let mut info = [0; 20];
        info[16] = flags;
        info[17] = inverted;
        let rule = [extension("match", "owner", 1, &info), verdict(DROP, None)];
        let mut world = World::new();
        world.kernel = kernel;
        world.load(
            &Batch::new(IPV4)
                .table()
                .base("base", "filter", (hook::OUTPUT, 0), ACCEPT)
                .rule("base", &rule)
                .end(),
        );
        let local = |port| (IpAddr::from([127, 0, 0, 1]), port);
        let mut packet = datagram(udp(local(1000), local(53), b"a"));
        let mut meta = Meta::default();
        world.hook(Hook::Output, &mut packet, &mut meta, None, None) == Outcome::Drop
    };
    // Flags of the rule, those it inverts, and whether it matches what comes
    // from the kernel and from no socket.
    for (flags, inverted, kernel, nobody) in [
        (SOCKET, 0, true, false),
        (SOCKET, SOCKET, false, true),
        (UID, 0, false, false),
        (UID, UID, true, true),
        (GID, GID, true, true),
        (UID | GID, UID, false, false),
        (SOCKET | UID, UID, true, false),
    ] {
        let found = (drops(flags, inverted, true), drops(flags, inverted, false));
        assert_eq!(found, (kernel, nobody), "{flags:#x} without {inverted:#x}");
    }
}

#[test]
fn supplementary_groups_count_for_the_group_of_an_owner() {
    const UID: u8 = 1;
    const GID: u8 = 2;
    const SUPPLEMENTARY: u8 = 8;
    let owner = |least: u32, most: u32, flags: u8, inverted: u8| {
        let mut info = [0; 20];
        info[8..12].copy_from_slice(&least.to_ne_bytes());
        info[12..16].copy_from_slice(&most.to_ne_bytes());
        info[16] = flags;
        info[17] = inverted;
        extension("match", "owner", 1, &info)
    };
    let load = |expression: Vec<u8>| {
        let mut world = World::new();
        world.load(
            &Batch::new(IPV4)
                .table()
                .base("base", "filter", (hook::OUTPUT, 0), ACCEPT)
                .rule("base", &[expression, verdict(DROP, None)])
                .end(),
        );
        world
    };
    // Whether a rule with it drops a packet of a socket whose group is 100,
    // among the groups 4, 20 and 30.
    let matches = |expression: Vec<u8>, socket: bool| {
        let mut world = load(expression);
        world.owner = socket.then(|| (1000, 100, vec![4, 20, 30]));
        let local = |port| (IpAddr::from([127, 0, 0, 1]), port);
        let mut packet = datagram(udp(local(1000), local(53), b"a"));
        let mut meta = Meta::default();
        world.hook(Hook::Output, &mut packet, &mut meta, None, None) == Outcome::Drop
    };
    let supplementary = GID | SUPPLEMENTARY;
    // Only such a rule makes packets need the groups.
    assert!(!load(owner(20, 20, GID, 0)).ruleset.hooks.asks_groups());
    assert!(load(owner(20, 20, supplementary, 0))
        .ruleset
        .hooks
        .asks_groups());
    assert!(matches(owner(100, 100, GID, 0), true));
    assert!(!matches(owner(20, 20, GID, 0), true));
    for (least, most, among) in [
        (4, 4, true),
        (20, 20, true),
        (30, 30, true),
        (21, 29, false),
        (25, 35, true),
        (0, 3, false),
        (31, 99, false),
        (100, 100, true),
    ] {
        let found = matches(owner(least, most, supplementary, 0), true);
        assert_eq!(found, among, "{least}-{most}");
        let inverted = matches(owner(least, most, supplementary, GID), true);
        assert_eq!(inverted, !among, "not {least}-{most}");
    }
    // The user of the rule has to fit as well.
    assert!(!matches(owner(20, 20, supplementary | UID, 0), true));
    // Without a socket, nothing tells of its groups, inverted or not.
    assert!(!matches(owner(20, 20, supplementary, 0), false));
    assert!(!matches(owner(20, 20, supplementary, GID), false));
}

/// `xt_owner` and `meta skuid` go by the user namespace of the network, and
/// the kernel's log by the first one.
#[test]
fn owners_have_the_numbers_of_their_network() {
    const FIRST: u32 = 100_000;
    const USER: u32 = 10;
    const GROUP: u32 = 11;
    let owner = |flag: u8, least: u32, most: u32| {
        let mut info = [0; 20];
        for at in [0, 8] {
            info[at..at + 4].copy_from_slice(&least.to_ne_bytes());
            info[at + 4..at + 8].copy_from_slice(&most.to_ne_bytes());
        }
        info[16] = flag;
        vec![extension("match", "owner", 1, &info)]
    };
    let is = |key: u32, id: u32| vec![common::meta(key), equals(&id.to_ne_bytes())];
    let run = |rule: &[Vec<u8>], owner: (u32, u32)| {
        let mut world = World::new();
        world.machine.first_id.set(Some(FIRST));
        world.owner = Some((owner.0, owner.1, vec![]));
        let rule = [rule, &[verdict(DROP, None)]].concat();
        world.load(
            &Batch::new(IPV4)
                .table()
                .base("base", "filter", (hook::OUTPUT, 0), ACCEPT)
                .rule("base", &rule)
                .end(),
        );
        let local = |port| (IpAddr::from([127, 0, 0, 1]), port);
        let mut packet = datagram(udp(local(1000), local(53), b"a"));
        let mut meta = Meta::default();
        world.hook(Hook::Output, &mut packet, &mut meta, None, None) == Outcome::Drop
    };
    let root = (FIRST, FIRST + 5);
    let stranger = (3, 5);
    for (rule, of_root, of_stranger) in [
        (owner(1, 0, 0), true, false),
        (owner(1, 3, 3), false, false),
        (owner(1, 0, 999), true, false),
        (owner(2, 5, 5), true, false),
        (is(USER, 0), true, false),
        (is(GROUP, 5), true, false),
        (is(USER, FIRST), false, false),
        (is(USER, 65534), false, true),
    ] {
        assert_eq!(
            (run(&rule, root), run(&rule, stranger)),
            (of_root, of_stranger)
        );
    }

    let refused = |rule: &[Vec<u8>], is_abroad: bool| {
        let mut world = World::new();
        world.machine.first_id.set(Some(FIRST));
        world.machine.is_abroad.set(is_abroad);
        let batch = Batch::new(IPV4)
            .table()
            .base("base", "filter", (hook::OUTPUT, 0), ACCEPT)
            .rule("base", rule)
            .end();
        world.run(&batch).iter().find_map(|ack| ack.error)
    };
    let no = Some(Errno::EINVAL);
    assert_eq!(refused(&owner(1, 0, 999), false), None);
    assert_eq!(
        refused(&owner(1, 0, 1000), false),
        no,
        "a user without a name"
    );
    assert_eq!(
        refused(&owner(2, 0, 1000), false),
        no,
        "a group without one"
    );
    assert_eq!(refused(&owner(1, 0, 0), true), no, "by who has other names");
    assert_eq!(refused(&owner(4, 0, 0), true), None, "of any socket");
    assert_eq!(refused(&is(USER, 0), true), None);
}

#[test]
fn the_type_of_service_is_matched_and_set() {
    const MANGLE: Chain = ("mangle", "filter", hook::PREROUTING, -150);
    let set = |dscp: u8| extension("target", "DSCP", 0, &[dscp]);
    let is = |dscp: u8, inverted: u8| extension("match", "dscp", 0, &[dscp, inverted]);
    let tos = |value: u8, mask: u8| extension("target", "TOS", 1, &[value, mask]);
    let has = |mask, value, inverted| extension("match", "tos", 1, &[mask, value, inverted]);
    let (domain, invalid) = (Some(Errno::EDOM), Some(Errno::EINVAL));
    for (chain, expression, want) in [
        (MANGLE, set(63), None),
        (MANGLE, set(64), domain),
        (MANGLE, tos(0xff, 0xff), None),
        (PREROUTING, set(1), invalid),
        (PREROUTING, tos(1, 1), invalid),
        (PREROUTING, is(63, 1), None),
        (PREROUTING, is(64, 0), domain),
        (PREROUTING, has(0xff, 0xff, 1), None),
        (PREROUTING, has(0xff, 0xff, 2), invalid),
    ] {
        assert_eq!(refusal(IPV4, chain, None, &expression), want);
        assert_eq!(refusal(IPV6, chain, None, &expression), want);
    }

    let ends = |family| match family {
        IPV4 => ["192.0.2.1", "192.0.2.2"],
        _ => ["2001:db8::1", "2001:db8::2"],
    };
    for family in [IPV4, IPV6] {
        let [src, dst] = ends(family).map(|text| text.parse::<IpAddr>().unwrap());
        // Takes a packet that has `before` through a rule.
        let run = |before: u8, rule: &[Vec<u8>]| {
            let mut world = World::new();
            let (table, kind, at, priority) = MANGLE;
            world.load(
                &Batch::named(family, table)
                    .table()
                    .base("a", kind, (at, priority), ACCEPT)
                    .rule("a", rule)
                    .end(),
            );
            let mut bytes = udp((src, 1000), (dst, 53), b"abc");
            match family {
                IPV4 => {
                    bytes[1] = before;
                    bytes[10..12].fill(0);
                    let checksum = !sum(&bytes[..20]);
                    bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
                }
                _ => {
                    bytes[0] |= before >> 4;
                    // With a flow label, which stays.
                    bytes[1] = before << 4 | 0xa;
                }
            }
            let mut packet = datagram(bytes);
            let mut meta = Meta::default();
            let outcome = world.hook(Hook::Prerouting, &mut packet, &mut meta, None, None);
            let bytes = packet.packet.to_wire();
            let after = match family {
                IPV4 => {
                    assert_eq!(sum(&bytes[..20]), 0xffff, "the checksum");
                    bytes[1]
                }
                _ => {
                    assert_eq!((bytes[0] >> 4, bytes[1] & 0xf), (6, 0xa));
                    bytes[0] << 4 | bytes[1] >> 4
                }
            };
            assert_eq!(packet.tos, after, "what later rules see");
            (outcome, after)
        };
        for (before, rule, after) in [
            (0x01, set(46), 0xb9),
            (0xff, set(0), 0x03),
            (0xb9, set(46), 0xb9),
            (0x5a, tos(0x10, 0xff), 0x10),
            (0x5a, tos(0x0f, 0x0c), 0x5d),
            (0x5a, tos(0xff, 0), 0xa5),
        ] {
            assert_eq!(run(before, &[rule]), (Outcome::Accept, after));
        }
        for (before, rule, holds) in [
            (0xb9, is(46, 0), true),
            (0xb9, is(46, 1), false),
            (0xb9, is(45, 0), false),
            (0x5a, has(0xf0, 0x50, 0), true),
            (0x5a, has(0xf0, 0x50, 1), false),
            (0x5a, has(0xf0, 0x5a, 0), false),
        ] {
            let outcome = run(before, &[rule, verdict(DROP, None)]).0;
            assert_eq!(outcome == Outcome::Drop, holds, "{before:x}");
        }
    }
}
