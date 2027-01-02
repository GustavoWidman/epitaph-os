//! What the matches of iptables say about packets, those included of which
//! they cannot tell anything.

use crate::common;

use std::net::IpAddr;

use abi::Errno;
use common::{
    datagram, expression, extension, hook, load, packet, udp, Batch, World, ACCEPT, INSIDE, SYN,
};
use filter::{
    compat,
    context::{
        family::{ARP, BRIDGE, INET, IPV4, IPV6},
        Hook, Meta,
    },
    hooks::Outcome,
    wire::{Answer, Generic, Put},
};
use net::netlink::{attributes, flags, messages, Header, Writer};

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

/// What a match does with a packet.
#[derive(Debug, PartialEq)]
enum Fate {
    Holds,
    Not,
    /// It drops the packet by itself.
    Drops,
}

use Fate::*;

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Two hosts of a family.
fn ends(v6: bool) -> (IpAddr, IpAddr) {
    match v6 {
        false => (address("192.0.2.9"), address("10.0.0.2")),
        true => (address("2001:db8::9"), address("fd00::2")),
    }
}

/// What becomes of a packet at a rule of `protocol` with a match.
fn judge(protocol: u8, rule: Vec<u8>, bytes: Vec<u8>) -> Fate {
    judge_after(vec![], protocol, rule, bytes)
}

/// The same behind a rule that sees the packet before any connection does.
fn judge_after(first: Vec<Vec<u8>>, protocol: u8, rule: Vec<u8>, bytes: Vec<u8>) -> Fate {
    const MARK: u32 = 3;
    let mut packet = datagram(bytes);
    let family = if packet.src.is_ipv4() { IPV4 } else { IPV6 };
    let mark = expression("meta", |out| {
        out.be32(2, MARK);
        out.be32(3, 1);
    });
    let marks = [rule, load(1, &1_u32.to_ne_bytes()), mark];
    let mut world = World::new();
    let mut batch = Batch::named(family, "filter");
    batch
        .table()
        .base("a", "filter", (hook::INPUT, 0), ACCEPT)
        .rule_for("a", protocol.into(), &marks)
        .base("b", "filter", (hook::PREROUTING, -300), ACCEPT)
        .rule("b", &first);
    world.load(&batch.end());
    let mut meta = Meta::default();
    for at in [Hook::Prerouting, Hook::Input] {
        match world.hook(at, &mut packet, &mut meta, Some(&INSIDE), None) {
            Outcome::Accept => {}
            _ => return Drops,
        }
    }
    if meta.mark == 1 {
        Holds
    } else {
        Not
    }
}

/// An IP packet whose upper-layer bytes are `upper`, `offset` bytes into its
/// datagram of which more follows if `more`.
fn fragment(v6: bool, protocol: u8, upper: &[u8], offset: u16, more: bool) -> Vec<u8> {
    const FRAGMENT: u8 = 44;
    let (src, dst) = ends(v6);
    let bare = |protocol, upper: &[u8]| {
        // A checksum has no place in some of these, so it goes behind them.
        let mut bytes = packet(src, dst, protocol, &[upper, &[0; 2]].concat(), upper.len());
        bytes.truncate(bytes.len() - 2);
        let at = if v6 { 4 } else { 2 };
        let length = u16::from_be_bytes([bytes[at], bytes[at + 1]]) - 2;
        bytes[at..at + 2].copy_from_slice(&length.to_be_bytes());
        bytes
    };
    if v6 {
        let field = (offset | u16::from(more)).to_be_bytes();
        let header = [protocol, 0, field[0], field[1], 0, 0, 0, 7];
        return match offset != 0 || more {
            true => bare(FRAGMENT, &[&header, upper].concat()),
            false => bare(protocol, upper),
        };
    }
    let mut bytes = bare(protocol, upper);
    let field = (offset / 8) | (u16::from(more) << 13);
    bytes[6..8].copy_from_slice(&field.to_be_bytes());
    bytes[10..12].fill(0);
    let sum = !common::sum(&bytes[..20]);
    bytes[10..12].copy_from_slice(&sum.to_be_bytes());
    bytes
}

/// `struct xt_tcp` for any ports, with an option or, inverted, without it.
fn with_option(option: u8, inverted: bool) -> Vec<u8> {
    let mut info = [0; 12];
    for most in [2, 6] {
        info[most..most + 2].fill(0xff);
    }
    info[8] = option;
    info[11] = if inverted { 8 } else { 0 };
    extension("match", "tcp", 0, &info)
}

/// `struct xt_udp` for any ports.
fn any_udp() -> Vec<u8> {
    let info = [0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff, 0, 0];
    extension("match", "udp", 0, &info)
}

/// `struct ipt_icmp` or `struct ip6t_icmp` for a type with any code.
fn of_type(v6: bool, kind: u8) -> Vec<u8> {
    let name = if v6 { "icmp6" } else { "icmp" };
    extension("match", name, 0, &[kind, 0, 0xff, 0])
}

/// `struct xt_multiport_v1` for packets to a port.
fn to(port: u16) -> Vec<u8> {
    let mut info = [0; 48];
    info[0] = 1;
    info[1] = 1;
    info[2..4].copy_from_slice(&port.to_ne_bytes());
    extension("match", "multiport", 1, &info)
}

#[test]
fn a_header_that_is_not_all_there_drops_the_packet() {
    let segment = [
        0, 1, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, SYN, 1, 0, 0, 0, 0, 0,
    ];
    for v6 in [false, true] {
        let echo = if v6 { (ICMPV6, 128) } else { (ICMP, 8) };
        for (protocol, rule, upper, least) in [
            (TCP, with_option(0, false), &segment[..], 20),
            (UDP, any_udp(), &[0, 1, 0, 80, 0, 8, 0, 0], 8),
            (
                echo.0,
                of_type(v6, echo.1),
                &[echo.1, 0, 0, 0, 0, 0, 0, 0],
                8,
            ),
            (TCP, to(80), &segment[..4], 4),
        ] {
            for length in 0..=least {
                let packet = fragment(v6, protocol, &upper[..length], 0, false);
                let wanted = if length == least { Holds } else { Drops };
                let fate = judge(protocol, rule.clone(), packet);
                assert_eq!(fate, wanted, "{length} bytes of {protocol}");
            }
            // The first fragment has the header too, the later ones none.
            let packet = fragment(v6, protocol, upper, 0, true);
            assert_eq!(judge(protocol, rule.clone(), packet), Holds);
            let packet = fragment(v6, protocol, &[0; 4], 64, false);
            assert_eq!(judge(protocol, rule.clone(), packet), Not);
        }
        // One that could change the flags of the first.
        let packet = fragment(v6, TCP, &[0; 16], 8, false);
        let wanted = if v6 { Not } else { Drops };
        assert_eq!(judge(TCP, with_option(0, false), packet), wanted);
    }
}

#[test]
fn options_of_a_segment_are_looked_through_to_their_end() {
    const LARGEST: u8 = 2;
    const SCALE: u8 = 3;
    let segment = |words: u8, options: &[u8]| {
        let mut upper = vec![0, 1, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, words << 4, SYN];
        upper.extend([1, 0, 0, 0, 0, 0]);
        upper.extend(options);
        fragment(false, TCP, &upper, 0, false)
    };
    let fate = |option, words, options: &[u8]| {
        [false, true].map(|inverted| {
            let rule = with_option(option, inverted);
            judge(TCP, rule, segment(words, options))
        })
    };
    assert_eq!(fate(LARGEST, 6, &[LARGEST, 4, 5, 0xb4]), [Holds, Not]);
    assert_eq!(fate(SCALE, 6, &[LARGEST, 4, 5, 0xb4]), [Not, Holds]);
    assert_eq!(fate(SCALE, 5, &[]), [Not, Holds]);
    // Behind the end of the list and behind one without a length.
    assert_eq!(fate(SCALE, 6, &[0, SCALE, 3, 7]), [Holds, Not]);
    assert_eq!(fate(SCALE, 6, &[8, 0, SCALE, 3]), [Holds, Not]);
    // The length of the header is too short, or longer than the segment.
    assert_eq!(fate(SCALE, 4, &[]), [Drops, Drops]);
    assert_eq!(fate(SCALE, 6, &[]), [Drops, Drops]);
    // Nobody asks for an option.
    assert_eq!(judge(TCP, with_option(0, false), segment(15, &[])), Holds);
}

/// `struct xt_conntrack_mtinfo3` with flags, the inverted ones of them,
/// states and statuses.
fn connection(flags: u16, inverted: u16, states: u16, statuses: u16) -> Vec<u8> {
    let mut info = [0; 164];
    for (at, value) in [
        (146, flags),
        (148, inverted),
        (150, states),
        (152, statuses),
    ] {
        info[at..at + 2].copy_from_slice(&value.to_ne_bytes());
    }
    info[136] = TCP;
    extension("match", "conntrack", 3, &info)
}

#[test]
fn a_packet_of_no_connection_has_a_state_only() {
    const STATE: u16 = 1;
    const PROTOCOL: u16 = 2;
    const STATUS: u16 = 0x40;
    const UNTRACKED: u16 = 1 << 8;
    const CONFIRMED: u16 = 8;
    let (src, dst) = ends(false);
    let bytes = udp((src, 1), (dst, 2), b"abc");
    let fate = |rule, track| {
        let first = match track {
            true => vec![],
            false => vec![expression("notrack", |_| {})],
        };
        judge_after(first, UDP, rule, bytes.clone())
    };
    assert_eq!(fate(connection(STATE, 0, UNTRACKED, 0), false), Holds);
    assert_eq!(fate(connection(STATE, STATE, UNTRACKED, 0), false), Not);
    // What else the rule wants is of a connection and is not looked at.
    assert_eq!(
        fate(connection(STATE | PROTOCOL, 0, UNTRACKED, 0), false),
        Holds
    );
    for flag in [PROTOCOL, STATUS] {
        assert_eq!(fate(connection(flag, 0, 0, 0), false), Not);
        assert_eq!(fate(connection(flag, flag, 0, 0), false), Not);
    }
    // No status is one that no connection has.
    assert_eq!(fate(connection(STATUS, 0, 0, 0), true), Not);
    assert_eq!(fate(connection(STATUS, STATUS, 0, 0), true), Holds);
    assert_eq!(fate(connection(STATUS, STATUS, 0, CONFIRMED), true), Holds);
}

#[test]
fn an_address_of_ipv6_is_of_all_the_types_that_it_tells() {
    const UNSPECIFIED: u16 = 1;
    const UNICAST: u16 = 1 << 1;
    const LOCAL: u16 = 1 << 2;
    const MULTICAST: u16 = 1 << 5;
    const UNREACHABLE: u16 = 1 << 7;
    let own = common::ROUTER6.to_string();
    let is = |src: &str, types: u16| {
        let bytes = udp((address(src), 1), (address("fd00::2"), 2), b"abc");
        let fate = |flags: u32| {
            let info = [&types.to_ne_bytes()[..], &[0; 2], &flags.to_ne_bytes()].concat();
            let rule = extension("match", "addrtype", 1, &info);
            judge(UDP, rule, bytes.clone())
        };
        let holds = fate(0) == Holds;
        assert_eq!(fate(1) == Holds, !holds, "the opposite for {src}");
        holds
    };
    for (src, unicast, local) in [("2001:db8::9", true, false), (&own, true, true)] {
        assert_eq!(is(src, UNICAST), unicast, "{src}");
        assert_eq!(is(src, LOCAL), local, "{src}");
        assert_eq!(is(src, UNICAST | LOCAL), local, "{src}");
        assert_eq!(is(src, LOCAL | UNREACHABLE), local, "{src}");
        assert!(!is(src, UNSPECIFIED), "{src}");
        assert!(!is(src, MULTICAST), "{src}");
        assert!(!is(src, MULTICAST | UNICAST), "{src}");
    }
    assert!(is("::", UNSPECIFIED));
    assert!(!is("::", UNICAST));
}

/// The revision that answers whether there is one of an extension.
fn revision(family: u8, name: &str, revision: u32, target: u32) -> Result<u32, Errno> {
    const GET: u16 = 11 << 8;
    const REQUEST: u16 = 1;
    let asked = Header {
        kind: GET,
        flags: REQUEST,
        seq: 7,
        port: 0,
    };
    let body = Generic {
        family,
        ..Generic::default()
    };
    let mut writer = Writer::new(usize::MAX);
    writer.message(asked, &body, |out| {
        out.string(1, name.as_bytes());
        out.be32(2, revision);
        out.be32(3, target);
    });
    let bytes = writer.into_bytes();
    let request = messages(&bytes).next().unwrap();
    let answer = match compat::request(&common::ASKER, &request) {
        Ok(Answer::Reply(answer)) => answer,
        Ok(_) => panic!("no answer"),
        Err(refused) => return Err(refused.errno),
    };
    let message = messages(&answer).next().expect("an answer");
    assert_eq!(message.header.flags, flags::MULTI);
    let (_, rest) = message.parse::<Generic>().unwrap();
    let (_, value) = attributes(rest).find(|&(kind, _)| kind == 2).unwrap();
    Ok(u32::from_be_bytes(value.try_into().unwrap()))
}

#[test]
fn the_last_revision_answers_for_each_that_there_is() {
    const MATCH: u32 = 0;
    const TARGET: u32 = 1;
    for (family, name, asked, target, wanted) in [
        (IPV4, "conntrack", 1, MATCH, Ok(3)),
        (IPV4, "conntrack", 3, MATCH, Ok(3)),
        (IPV4, "conntrack", 0, MATCH, Err(Errno::EPROTONOSUPPORT)),
        (IPV4, "nothing", 0, MATCH, Err(Errno::ENOENT)),
        (IPV4, "conntrack", 1, TARGET, Err(Errno::ENOENT)),
        // Only 1 stands for a target.
        (IPV4, "conntrack", 1, 2, Ok(3)),
        (IPV4, "addrtype", 0, MATCH, Ok(1)),
        (IPV6, "addrtype", 0, MATCH, Err(Errno::EPROTONOSUPPORT)),
        // The others are for any family.
        (IPV4, "DNAT", 0, TARGET, Ok(0)),
        (IPV4, "DNAT", 1, TARGET, Ok(2)),
        (BRIDGE, "mark", 1, MATCH, Ok(1)),
        (ARP, "mangle", 0, TARGET, Ok(0)),
        (IPV4, "mangle", 0, TARGET, Err(Errno::ENOENT)),
        (INET, "conntrack", 1, MATCH, Err(Errno::EINVAL)),
        (200, "conntrack", 1, MATCH, Err(Errno::EINVAL)),
    ] {
        let found = revision(family, name, asked, target);
        assert_eq!(found, wanted, "{name} {asked} of {family}");
    }
}
